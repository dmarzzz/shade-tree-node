#!/usr/bin/env python3
"""Run the offline release benchmarks and optionally compare median latencies."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
COMMANDS = [
    'cargo run --locked --release -p shadenet-rln --features prove,embedded-artifacts --example perf_bench',
    'cargo run --locked --release -p shadenet-node --example node_perf_bench',
]
HARNESS = [
    'scripts/perf_bench.py',
    'crates/shadenet-rln/examples/perf_bench.rs',
    'crates/shadenet-node/examples/node_perf_bench.rs',
]


def output(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def cpu_info():
    model = platform.processor() or platform.machine()
    cores = set()
    cpuinfo = Path('/proc/cpuinfo')
    if cpuinfo.exists():
        for block in cpuinfo.read_text().split('\n\n'):
            cpu = dict(line.split(':', 1) for line in block.splitlines() if ':' in line)
            cpu = {k.strip(): v.strip() for k, v in cpu.items()}
            model = cpu.get('model name', model)
            if 'physical id' in cpu and 'core id' in cpu:
                cores.add((cpu['physical id'], cpu['core id']))
    return {
        'model': model, 'physical_cores': len(cores) or None,
        'logical_cpus': os.cpu_count(),
        'available_cpus': len(os.sched_getaffinity(0)) if hasattr(os, 'sched_getaffinity') else os.cpu_count(),
    }


def metadata():
    # Record the harness independently: the baseline precedes its first commit.
    hashes = {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest()
              for p in [*HARNESS, 'Cargo.lock', 'testdata/zk-artifacts.lock.json']}
    fs = None
    if shutil.which('findmnt'):
        fs = output('findmnt', '-n', '-o', 'FSTYPE', '-T', os.environ.get('TMPDIR') or tempfile.gettempdir())
    return {
        'timestamp_utc': datetime.now(timezone.utc).isoformat(timespec='seconds'),
        'git_sha': output('git', 'rev-parse', 'HEAD'),
        'tracked_changes': bool(output('git', 'diff', '--name-only', 'HEAD')),
        'sha256': hashes,
        'rustc': output('rustc', '--version'), 'cargo': output('cargo', '--version'),
        'platform': f'{platform.system()} {platform.release()} {platform.machine()}',
        'cpu': cpu_info(), 'temp_filesystem': fs,
        'thread_overrides': {k: os.getenv(k) for k in ['RAYON_NUM_THREADS', 'TOKIO_WORKER_THREADS']},
        'build_override_names': sorted(k for k in os.environ if k.startswith('CARGO_PROFILE_RELEASE_')
                                       or k in ('RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS')),
        'commands': COMMANDS,
    }


def validate(metrics):
    if not isinstance(metrics, dict) or not metrics:
        raise ValueError('expected a nonempty metrics object')
    for name, row in metrics.items():
        if not all(math.isfinite(row[k]) and row[k] > 0 for k in (
            'iterations', 'median_us', 'mean_us', 'p95_us', 'ops_per_sec'
        )) or not 0 <= row['min_us'] <= row['median_us'] <= row['p95_us']:
            raise ValueError(f'invalid timing for {name}')


def compare(baseline, current):
    old, new = baseline['metrics'], current['metrics']
    validate(old)
    for key in ('cpu', 'platform', 'rustc', 'temp_filesystem', 'thread_overrides', 'build_override_names'):
        if baseline['metadata'].get(key) != current['metadata'][key]:
            print(f'warning: {key} differs from baseline', file=sys.stderr)
    for path in HARNESS:
        if baseline['metadata'].get('sha256', {}).get(path) != current['metadata']['sha256'][path]:
            print(f'warning: {path} differs from baseline', file=sys.stderr)
    print('Median speedup (baseline us / current us)')
    for name in sorted(old.keys() | new.keys()):
        if name not in old or name not in new:
            print(f'{name}: n/a ({"new" if name in new else "missing"})')
            continue
        before, after = old[name]['median_us'], new[name]['median_us']
        ratio = before / after
        factor = f'{ratio:.1f}' if ratio >= 10 else f'{ratio:.4g}'
        print(f'{name}: {factor}x ({before:.4f} / {after:.4f})')


def markdown(report):
    meta = report['metadata']
    cpu = meta['cpu']
    lines = [
        f"# ShadeNet release benchmarks: {meta['git_sha'][:7]}", '',
        f"- Revision: `{meta['git_sha']}` (tracked changes: {meta['tracked_changes']})",
        f"- Started: {meta['timestamp_utc']} | {meta['platform']} | {meta['rustc']}",
        f"- CPU: {cpu['model']}, {cpu['physical_cores'] or 'unknown'} physical cores, "
        f"{cpu['logical_cpus']} logical, {cpu['available_cpus']} available",
        f"- Temporary filesystem: {meta['temp_filesystem'] or 'unknown'}",
        f"- Host 1-minute load averages (before RLN, before node, after node): {meta['load_1m']}",
        '', '```sh',
        'python3 scripts/perf_bench.py --out-json run.json --out-md run.md',
        '# Add --compare <baseline.json> for baseline median / run median.', '```', '',
        'Use the same harness on both revisions. The JSON records the exact commands, '
        'harness hashes, lockfile hashes and build environment. The initial baseline runs '
        'the new examples against the indicated revision before committing the harness.', '',
        '| Operation | Warmup | Calls | Min (us) | Median (us) | Mean (us) | p95 (us) | Ops/s |',
        '|:---|---:|---:|---:|---:|---:|---:|---:|',
    ]
    for name, m in sorted(report['metrics'].items()):
        lines.append(f"| `{name}` | {m['warmup']} | {m['iterations']} | {m['min_us']:.3f} | "
                     f"{m['median_us']:.4f} | {m['mean_us']:.4f} | {m['p95_us']:.3f} | "
                     f"{m['ops_per_sec']:.3f} |")
    lines.extend(['', '## Scope', '',
        '- Single-call wall time, nearest-rank p95, median of the middle pair for even counts. '
        'Ops/s is the reciprocal of mean latency, not concurrent capacity. Timer overhead is '
        'not subtracted. With fewer than 20 samples, p95 is the maximum.',
        '- Each cold envelope is the first call in a distinct process, after fixture setup '
        'and embedded testnet artifact checks, not a disk-cold start. It warms the next five '
        'calls with the same input. One cold sample is descriptive only. Each call includes '
        'the prover self-check. Standalone verify reuses a prepared key and parsed proof.',
        '- Tree sizes are leaf counts at depth 20. Each remove zeroes a different live leaf '
        'without timing reconstruction of the fixture. Replay uses ordered registrations; '
        'one operation processes the full log. Ticket books hold six tickets.',
        '- Node configuration is isolated; no server, network or operator state is used. '
        '`node.decode_bind_verify` measures JSON decoding, target binding, field/proof parsing '
        'and pairing, not policy, root lookup, queueing or admission.',
        '- `spent::SpentSet`, `session::Books` and `verify::Verifier` are crate-private at '
        '36d0032. Snapshot simulations replace pre-serialized v1-shaped data via temporary '
        'file, file sync, rename and Unix directory sync. They exclude locking, serialization '
        'and async scheduling. They are **not** SpentSet or WAL measurements.',
        '- Proposed S102 hook: feature-gated `shadenet_node::bench::Spent(Arc<SpentSet>)` '
        'wrapping `new(epoch_seconds, replay_window, path)`, `admit(nullifier, x, y, nonce)` '
        'and `async flush(&self)` with observable durability errors. Time unique admissions '
        'and dirty flushes separately, then reopen and check persistence before comparing WAL.',
    ])
    return '\n'.join(lines) + '\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-json', type=Path, required=True)
    parser.add_argument('--out-md', type=Path, required=True)
    parser.add_argument('--compare', type=Path, help='baseline JSON from another run')
    args = parser.parse_args()
    paths = [p.resolve() for p in (args.out_json, args.out_md, args.compare) if p]
    if len(set(paths)) != len(paths):
        parser.error('baseline and output paths must be distinct')
    baseline = json.loads(args.compare.read_text()) if args.compare else None
    report = {'schema_version': 1, 'metadata': metadata(), 'metrics': {}}
    loads = report['metadata']['load_1m'] = []
    for command in COMMANDS:
        if hasattr(os, 'getloadavg'):
            loads.append(round(os.getloadavg()[0], 2))
        metrics = json.loads(output(*command.split()))
        validate(metrics)
        if report['metrics'].keys() & metrics.keys():
            raise ValueError('duplicate benchmark name')
        report['metrics'].update(metrics)
    if hasattr(os, 'getloadavg'):
        loads.append(round(os.getloadavg()[0], 2))
    if report['metadata']['git_sha'] != output('git', 'rev-parse', 'HEAD'):
        raise RuntimeError('HEAD changed during benchmark')
    if baseline is not None:
        compare(baseline, report)
    payload = json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + '\n'
    table = markdown(report)
    for path, body in [(args.out_json, payload), (args.out_md, table)]:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding='utf-8')


if __name__ == '__main__':
    main()
