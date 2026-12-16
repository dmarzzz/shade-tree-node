#!/usr/bin/env python3
"""Exercise the CLI and SDK against a private loopback node, without Tor."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import socket
import socketserver
import subprocess
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
HOST = '127.0.0.1'
EXAMPLE = 'lunarproxy_session_harness'
TOKEN = secrets.token_hex(32)
CLOCK = time.monotonic


def check(ok, detail):
    if not ok:
        raise AssertionError(detail)


def parse_wal_puts(data: bytes) -> list[str]:
    puts = []
    offset = 0
    index = 1
    while offset < len(data):
        check(data[offset] == 0x1e, f'missing WAL separator at {offset}')
        end = data.find(b'\n', offset + 1)
        check(end != -1, 'unterminated WAL frame')
        frame = data[offset + 1:end]
        check(b'\r' not in frame and b'\x1e' not in frame and b' ' in frame, 'invalid WAL framing')
        body, tag = frame.rsplit(b' ', 1)
        check(hashlib.sha3_256(body).hexdigest().encode() == tag, 'invalid WAL checksum')
        seq, change = json.loads(body)
        check(type(seq) is int and seq == index, 'invalid WAL sequence')
        if 'Put' in change:
            puts.append(change['Put'][0])
        offset = end + 1
        index += 1
    return puts


def verify_puts(data, expected):
    puts = parse_wal_puts(data)
    check(len(puts) == len(set(puts)) == expected, f'expected {expected} distinct durable proofs')
    return puts


def build(target):
    packages = re.findall(r'\[profile.release.package.([\w-]+)\]', (ROOT / 'Cargo.toml').read_text())
    flags = [arg for p in packages for arg in ('--config', f'profile.dev.package.{p}.opt-level=3')]
    for args in (['-p', 'shadenet-cli', '-p', 'shadenet-node', '--features', 'shadenet-cli/live', '--bins'],
                 ['-p', 'shadenet', '--example', EXAMPLE]):
        subprocess.run(['cargo', 'build', '--locked', '-q', *flags, *args], cwd=ROOT,
                       env=dict(os.environ, CARGO_TARGET_DIR=str(target)), check=True)


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(30)
        while data := self.request.recv(16384):
            self.request.sendall(data)


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    check(proc.poll() is not None, 'child not reaped')


def stats(values):
    return {f'p{p}_ms': round(sorted(values)[math.ceil(p * len(values) / 100) - 1], 3)
            for p in (50, 95)}


def request(port, target, token=TOKEN, payload=b''):
    local = target.startswith('/')
    head = f'{"GET" if local else "CONNECT"} {target} HTTP/1.1\r\nHost: {HOST}\r\n'
    if token:
        auth = base64.b64encode(f'shadenet:{token}'.encode()).decode()
        head += f'Proxy-Authorization: Basic {auth}\r\n'
    start = CLOCK()
    with socket.create_connection((HOST, port), 30) as sock, sock.makefile('rb') as reader:
        sock.sendall((head + '\r\n').encode() + payload[:128])
        status = int(reader.readline().split()[1])
        while (line := reader.readline()) != b'\r\n':
            check(line, 'incomplete headers')
        elapsed = (CLOCK() - start) * 1000
        if not payload:
            return status, reader.read()
        check(status == 200, f'CONNECT {status}: {reader.read(512) if status != 200 else b""}')
        sock.sendall(payload[128:])
        check(reader.read(len(payload)) == payload, 'echo mismatch')
        return elapsed


def suite(stack, work, binaries, results):
    echo = stack.enter_context(socketserver.ThreadingTCPServer((HOST, 0), Echo))
    thread = threading.Thread(target=echo.serve_forever)
    thread.start()
    stack.callback(thread.join)
    stack.callback(echo.shutdown)
    sink = f'{HOST}:{echo.server_address[1]}'
    harness = binaries / 'examples' / EXAMPLE
    identity = json.loads(subprocess.check_output([harness, '--fixture', '--limit', '16']))
    (work / 'id').write_text(json.dumps(identity))
    (work / 'members').write_text(json.dumps({'members': [identity['leaf']]}))
    # Public Ed25519 test vector from RFC 8032, not an operator key.
    pub = bytes.fromhex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')
    checksum = hashlib.sha3_256(b'.onion checksum' + pub + b'\x03').digest()[:2]
    onion = base64.b32encode(pub + checksum + b'\x03').decode().lower() + '.onion'
    (work / 'gateway').write_text(json.dumps(dict(label='local', onion=onion, pub=pub.hex(),
        seed='9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60')))
    env = {'HOME': str(work), 'SHADE_TREE_BANNER': 'never', 'SHADE_TREE_SLOT_STATE_DIR': str(work / 'slots')}
    wal = work / 'spent.wal'
    epoch = str(int(time.time()) // 120)
    results['Fixture epoch'] = epoch
    common = ['--identity', 'id', '--members', 'members', '--epoch', epoch, '--limit', '16']
    children = []

    def wait(predicate, label):
        end = CLOCK() + 35
        while CLOCK() < end:
            for proc, log in children:
                check(proc.poll() is None, f'{log.name} exited')
            if predicate():
                return
            time.sleep(.02)
        raise TimeoutError(label)

    def start(name, cmd, extra, ready):
        log = work / (name + '.log')
        with log.open('w') as out:
            proc = subprocess.Popen(cmd, env={**env, **extra}, cwd=work, stdout=out, stderr=out)
        stack.callback(stop, proc)
        children.append((proc, log))
        wait(lambda: ready in log.read_text(), ready)
        return proc, log

    def retire(proc):
        children.remove(next(pair for pair in children if pair[0] is proc))
        stop(proc)

    def node(name, port, sessions):
        return start(name, [binaries / 'shadenet-node'], {'SHADE_TREE_GATEWAY_PORT': str(port),
            'SHADE_TREE_ALLOW_PRIVATE_TARGETS': '1', 'SHADE_TREE_EGRESS_ALLOW': sink,
            'SHADE_TREE_MEMBERS_FILE': 'members', 'SHADE_TREE_SPENT_STATE_FILE': str(work / 'spent'),
            'SHADE_TREE_LOG_FORMAT': 'text', 'SHADE_TREE_LOG_LEVEL': 'debug', 'SHADE_TREE_SLOTS': '16',
            'SHADE_TREE_GW_IDENTITY': 'gateway', 'SHADE_TREE_SESSION_TICKETS': str(int(sessions))},
            'gateway up on 127.0.0.1:')

    def addr(log, marker):
        return int(re.search(marker + r' (?:http://)?127\.0\.0\.1:(\d+)', log.read_text())[1])

    def get(path, expected=200):
        code, body = request(port, '/_shadenet/' + path)
        check(code == expected, (path, code, body))
        return body

    def counters(tunnels, slots):
        metrics = get('metrics').decode().splitlines()
        for key, value in [('opened', tunnels), ('failed', 0)]:
            name = f'shadenet_tunnels_{key}_total'
            check(f'# TYPE {name} counter' in metrics and f'{name} {value}' in metrics, metrics)
        cursor, = (work / 'slots').glob('*.json')
        status = json.loads(get('status'))
        check(json.loads(cursor.read_text())['nextSlot'] == status['slotsUsed'] == slots, status)
        wait(lambda: wal.exists() and wal.stat().st_size > 0, 'empty WAL')

    def tunnel(i):
        return request(port, sink, payload=hashlib.shake_256(bytes([i])).digest(16384))

    def burst(n):
        with ThreadPoolExecutor(n) as pool:
            return list(pool.map(tunnel, range(n)))

    gateway, log = node('plain', 0, False)
    gw = addr(log, 'gateway up on')
    proxy, log = start('cli', [binaries / 'shade-tree', 'proxy', '--plain-tcp', f'{HOST}:{gw}',
        '--listen', f'{HOST}:0', *common], {'SHADE_TREE_PROXY_TOKEN': TOKEN}, 'proxy listening on')
    port = addr(log, 'proxy listening on')
    get('health', 204)
    json.loads(get('status'))
    for bad in (None, '0' * 64):
        check(request(port, sink, bad)[0] == 407, 'expected 407')
    cold = [tunnel(0), tunnel(1), *burst(2)]
    results['First proof CONNECT'] = {'ms': round(cold[0], 3)}
    counters(4, 4)
    results['CLI endpoints, auth, proofs and WAL'] = dict(stats(cold), tunnels=4, proofs=4)
    retire(proxy)
    retire(gateway)

    def sdk(name, flag):
        return start(name, [harness, '--token', TOKEN, '--onion', onion, '--tcp-target', f'{HOST}:{gw}',
            '--isolation-log', name + '.jsonl', flag, *common], {}, EXAMPLE + ' listening on')

    def tokens(name):
        rows = [json.loads(line) for line in (work / (name + '.jsonl')).read_text().splitlines()]
        check(all(row['gateway'].startswith(onion + ':') for row in rows), rows)
        return [row['isolation_token'] for row in rows]

    gateway, _ = node('sessions', gw, True)
    proxy, log = sdk('books', '--preopen')
    port = addr(log, EXAMPLE + ' listening on')
    start_time = CLOCK()
    wait(lambda: json.loads(get('status'))['slotsUsed'] == 5 and 'session_books' in log.read_text(), 'preopen')
    counters(0, 5)
    results['Preopen including scheduler delay'] = {'ms': round((CLOCK() - start_time) * 1000, 3)}
    hot = [tunnel(i) for i in range(4)]
    counters(4, 5)

    def standby(count):
        def installed():
            rows = [json.loads(line)['standby_installed'] for line in log.read_bytes().split(b'\n')[:-1]
                    if line.startswith(b'{"standby_installed":')]
            return len(rows) >= count and [left for _, left in rows[count - 1]] == [2]

        wait(installed, f'standby {count}')

    standby(1)
    hot.extend(burst(2))
    # Let the observer see the new book before another burst returns it to two.
    mark = log.stat().st_size
    rollover = tunnel(6)
    wait(lambda: any([left for _, left in json.loads(line)['session_books']] == [5]
                     for line in log.read_bytes()[mark:].split(b'\n')[:-1]
                     if line.startswith(b'{"session_books":')), 'first rollover')
    concurrent = burst(3)
    hot.extend([rollover, *concurrent])
    standby(2)
    hot.extend(burst(2))
    hot.append(tunnel(12))
    counters(13, 7)
    ids = tokens('books')
    # Each refill dials after four spends, before the last two from the older book.
    a, b, c = ids[0], ids[5], ids[12]
    check(len({a, b, c}) == 3 and ids == [a]*5 + [b] + [a]*2 + [b]*4 + [c] + [b]*2 + [c], ids)
    check(stats(hot)['p50_ms'] < stats(cold)['p50_ms'] / 2, 'no warm speedup')
    results['Warm tickets and book isolation'] = dict(stats(hot), proofs=3, tunnels=13)
    results['Concurrent spends'] = stats(concurrent)
    results['Standby rollover'] = {'ms': round(rollover, 3)}
    retire(gateway)
    previous = wal.read_bytes()
    # Rebind the same port so the running SDK can reuse its dial target.
    gateway, _ = node('restart', gw, True)
    recovery = tunnel(13)
    tunnel(14)
    counters(15, 8)
    after = tokens('books')[len(ids):]
    check(len(after) == 4 and after[0] == c and after[1] not in ids and len(set(after[1:])) == 1, after)
    check('session-unknown' in (work / 'restart.log').read_text(), 'missing stale book refusal')
    results['Restart and fresh book'] = {'ms': round(recovery, 3), 'proofs': 4, 'tunnels': 15}
    retire(proxy)
    proxy, log = sdk('strict', '--circuit-per-tunnel')
    port = addr(log, EXAMPLE + ' listening on')
    for i in range(3):
        tunnel(i)
    counters(3, 9)
    ids = tokens('strict')
    check(len(ids) == len(set(ids)) == 4, ids)
    results['Per-tunnel isolation'] = dict(distinct=4, proofs=1, tunnels=3)
    retire(proxy)
    retire(gateway)
    journal = wal.read_bytes()
    check(journal.startswith(previous), 'WAL prefix lost')
    verify_puts(previous, 7)
    puts = verify_puts(journal, 9)
    try:
        parse_wal_puts(journal[:-1])
    except AssertionError:
        pass
    else:
        raise AssertionError('accepted unterminated WAL tail')
    results['WAL continuity'] = dict(nullifiers=len(puts))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target-dir', type=Path, default=Path(os.getenv('CARGO_TARGET_DIR', ROOT / 'target')))
    parser.add_argument('--skip-build', action='store_true')
    parser.add_argument('--json-out', type=Path)
    args = parser.parse_args()
    target = args.target_dir.resolve()
    results = {}
    try:
        if not args.skip_build:
            build(target)
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder)
            try:
                with ExitStack() as stack:
                    suite(stack, work, target / 'debug', results)
            except Exception:
                print('Current epoch:', int(time.time()) // 120)
                for log in work.glob('*.log'):
                    print(log.name, log.read_text()[-450:].replace(TOKEN, '[redacted]'))
                raise
        results['Shutdown'] = 'all children reaped'
    except Exception as exc:
        results['failure'] = str(exc).replace(TOKEN, '[redacted]')
    for name, data in results.items():
        print('FAIL' if name == 'failure' else 'PASS', name, data)
    summary = json.dumps(results, sort_keys=True)
    print(summary)
    if args.json_out:
        args.json_out.write_text(summary + '\n')
    return int('failure' in results)


if __name__ == '__main__':
    raise SystemExit(main())
