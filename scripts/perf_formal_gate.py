#!/usr/bin/env python3
"""Bounded Quint checks, Dafny verification, semantic negative controls and ITF drift gate."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BASE = Path('specs/formal')
SAMPLES, STEPS = 2000, 40
MODELS = {
    'node_admission': (
        'no_unslashed_double_spend slashed_monotonic wal_crash_no_budget_reopen '
        'replay_only_within_window_and_same_share',
        'replayed late conflict expired tornReload'),
    'session_tickets': (
        'single_use_tickets no_new_spend_after_expiry concurrent_stream_cap '
        'pending_connect_cap byte_ceiling active_streams_drain_after_expiry',
        'spent released drained limited full busy denied raced'),
    'client_slot_sync': (
        'slot_never_reused epoch_monotonic slot_within_limit checkpoint_equals_full_scan',
        'rolled removed rejected exhausted crashed'),
    'contracts_lifecycle': (
        'append_only_indices zero_in_place_preserves_other_indices active_count_exact '
        'no_double_withdraw_or_slash',
        'withdrew midExit paidSlash registrySlash stakedSlash'),
}
PROOFS = {
    'incremental_merkle': 'PaddingRoot PathEquivalence Remove Insert',
    'rln_shamir': 'Recover Unique SameSlot',
    'wal_recovery': 'IgnoreTail Split ReplayCorrect Conservation Recovery Crash',
}


def require(condition, message):
    # Never rely on Python asserts: this gate also runs under -O.
    if not condition:
        raise ValueError(message)


def invoke(*args, expected=0):
    result = subprocess.run(args, cwd=ROOT, timeout=180, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    out = result.stdout
    require(result.returncode == expected,
            f'{args[0]} {args[1]} exited {result.returncode}, expected {expected}: {out[-1800:]}')
    return out


def scan(source, name):
    # These proofs need neither attributes nor external declarations. Reject
    # all attributes, including verifier overrides, instead of parsing options.
    forbidden = r'\b(?:assume|expect|include)\b|\{\s*:|\brequires\s*\(*\s*false\b|\bdecreases\s*\*'
    require(not re.search(forbidden, source, re.I), 'forbidden proof construct')
    for lemma in PROOFS[name].split():
        require(re.search(rf'^lemma {lemma}\(', source, re.M), f'missing lemma {lemma}')


def proof(path, target=None):
    source = (ROOT / path).read_text()
    scan(source, path.stem)
    out = invoke('dafny', 'verify', path, expected=4 if target else 0)
    require(not re.search(r'warning:|timed out|timeout|inconclusive|out of resource|internal error',
                          out, re.I), out[-1500:])
    stats = re.search(r'finished with (\d+) verified, (\d+) errors?', out)
    require(stats and int(stats[1]) >= len(PROOFS[path.stem].split()), out[-1500:])
    if target:
        # A syntax error, unrelated assertion, timeout or unsupported feature is not a kill.
        match = re.search(r'\.dfy\((\d+),\d+\): Error: a postcondition could not be proved', out)
        require(match and stats[2] == '1', out[-1500:])
        preceding = '\n'.join(source.splitlines()[:int(match[1])])
        require(re.findall(r'^lemma (\w+)', preceding, re.M)[-1] == target, out[-1500:])
        return {'exit': 4, 'failed_postcondition': target, 'line': int(match[1])}
    require(stats[2] == '0', out[-1500:])
    return {'verified': int(stats[1]), 'errors': 0}


def invariants(name):
    return ['inv_' + inv for inv in MODELS[name][0].split()]


def simulate(path, seed=42, *, target=None, export=None, init='init'):
    name = path.stem
    inv = target or ' and '.join(invariants(name))
    args = ['quint', 'run', path, '--backend=rust', '--n-threads=1', '--verbosity=1',
            f'--seed={seed}', f'--init={init}', f'--invariant={inv}', f'--max-steps={STEPS}',
            f'--max-samples={1 if export else SAMPLES}']
    witnesses = MODELS[name][1].split()
    if export:
        args.append(f'--out-itf={export}')
    elif not target:
        args.extend(['--witnesses', *witnesses])
    out = invoke(*args, expected=1 if target else 0)
    if target:
        require('[violation]' in out and 'Invariant violated' in out, out[-1500:])
        return {'exit': 1, 'violated': target}
    require('[ok] No violation found' in out, out[-1500:])
    counts = {}
    if not export:
        for w in witnesses:
            m = re.search(rf'\b{w} was witnessed in ([1-9]\d*) trace\(s\) out of {SAMPLES} explored', out)
            require(m, f'missing witness or incomplete simulation: {w}: {out[-1200:]}')
            counts[w] = int(m[1])
    return {'witnesses': counts}


def mutant(path, patch, scratch):
    source = (ROOT / path).read_text()
    old, new, target = patch['from'], patch['to'], patch['detect']
    require(old != new and source.count(old) == 1, 'mutant substitution stale or ambiguous')
    changed = scratch / path.name
    changed.write_text(source.replace(old, new))
    if path.suffix == '.qnt':
        require(target in invariants(path.stem), f'unknown invariant: {target}')
        invoke('quint', 'typecheck', changed)
        return simulate(changed, target=target)
    require(target in PROOFS[path.stem].split(), f'unknown theorem: {target}')
    return proof(changed, target)


def trace(path, seed, init, scratch, update):
    suffix = '' if init == 'init' else '-paid'
    filename = f'{path.stem}{suffix}-{seed}.itf.json'
    raw = scratch / filename
    simulate(path, seed, export=raw, init=init)
    doc = json.loads(raw.read_text())
    meta = doc['#meta']
    require(meta['format'] == 'ITF' and meta['status'] == 'ok' and meta['source'] == str(path),
            'unexpected ITF metadata')
    for field in ('timestamp', 'description'):
        meta.pop(field, None)
    meta.update(seed=seed, init=init)
    states = doc['states']
    require(len(states) == STEPS + 1 and states[0]['event']['op'] == 'init', 'short ITF trace')
    for i, state in enumerate(states):
        require(state['#meta']['index'] == i and set(state) == set(doc['vars']) | {'#meta'}
                and state['event']['op'], f'malformed ITF state {i}')
    # Stable metadata and one state per line keep fixture diffs reviewable.
    head = json.dumps({k: v for k, v in doc.items() if k != 'states'}, sort_keys=True)
    body = ',\n'.join(json.dumps(s, sort_keys=True, separators=(',', ':')) for s in states)
    data = (head[:-1] + ', "states":[\n' + body + '\n]}\n').encode()
    dst = ROOT / BASE / 'itf' / filename
    if update:
        dst.parent.mkdir(exist_ok=True)
        dst.write_bytes(data)
    require(dst.read_bytes() == data, f'{filename} drift; review before --update-itf')
    return {'file': filename, 'states': len(states)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--update-itf', action='store_true', help='replace tracked trace fixtures')
    args = parser.parse_args()
    checks = {}

    def check(label, fn, *params):
        try:
            detail = fn(*params)
            checks[label] = {'pass': True, **(detail if isinstance(detail, dict) else {})}
            print(f'PASS {label}', file=sys.stderr)
        except Exception as exc:
            checks[label] = {'pass': False, 'error': str(exc)}
            print(f'FAIL {label}: {exc}', file=sys.stderr)

    def inventory():
        patches = json.loads((ROOT / BASE / 'mutants/substitutions.json').read_text())
        require(set(patches) == set(MODELS) | set(PROOFS), 'incorrect mutant inventory')
        for f in (ROOT / BASE).rglob('*.dfy'):
            require(f.parent == ROOT / BASE / 'dafny' and f.stem in PROOFS, f'unlisted proof {f.name}')
            scan(f.read_text(), f.stem)
        changes.update(patches)

    changes = {}
    check('inventory:anti-vacuity', inventory)
    with tempfile.TemporaryDirectory(dir=ROOT / BASE) as tmp:
        scratch = Path(tmp)
        paths = {}
        for name in MODELS:
            path = paths[name] = BASE / 'quint' / (name + '.qnt')
            check('typecheck:' + name, invoke, 'quint', 'typecheck', path)
            check('simulate:' + name, simulate, path)
        for name in PROOFS:
            path = paths[name] = BASE / 'dafny' / (name + '.dfy')
            check('verify:' + name, proof, path)
        for name, path in paths.items():
            check('kill:' + name, mutant, path, changes.get(name, {}), scratch)
        for name in MODELS:
            for seed in (42, 1337):
                check(f'itf:{name}:{seed}', trace, paths[name], seed, 'init', scratch, args.update_itf)
        check('itf:contracts_lifecycle:paid:42', trace, paths['contracts_lifecycle'], 42,
              'initPaid', scratch, args.update_itf)
    total = len(checks)
    passed = sum(v['pass'] for v in checks.values())
    kills = sum(v['pass'] for k, v in checks.items() if k.startswith('kill:'))
    print(f'{passed}/{total} checks passed, {kills}/7 mutants killed', file=sys.stderr)
    print(json.dumps({'passed': passed, 'failed': total-passed, 'killed': kills,
                      'samples': SAMPLES, 'steps': STEPS, 'checks': checks}, sort_keys=True))
    return 0 if passed == total and kills == 7 else 1


if __name__ == '__main__':
    sys.exit(main())
