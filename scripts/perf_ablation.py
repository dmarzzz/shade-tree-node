#!/usr/bin/env python3
"""Interleave prebuilt perf_bench binaries or summarize saved process medians."""

import argparse
from datetime import datetime, timezone
import hashlib
import itertools
import json
import math
import os
from pathlib import Path
from statistics import median
import time

import perf_bench as bench

ARMS = ('baseline', 'profile', 'after')
# Each arm occupies each position twice; no immediate repeat between rounds.
ORDERS = ('BPA', 'PAB', 'ABP', 'BAP', 'APB', 'PBA')
BINARIES = ('perf_bench', 'node_perf_bench', 'shadenet-node')


def capture(root, out):
    out.mkdir(parents=True, exist_ok=True)
    reports = {}
    for arm in ARMS:
        if (out / f'ABLATION-{arm}.json').exists():
            raise FileExistsError('use a fresh output directory for captures')
        bench.ROOT = root / arm
        if (bench.ROOT / 'scripts/perf_bench.py').read_bytes() != Path(bench.__file__).read_bytes():
            raise ValueError('run from a checkout with the matching Python harness')
        meta = bench.metadata()
        meta['commands'] = ['./' + name for name in BINARIES[:2]]
        meta['affinity'] = sorted(os.sched_getaffinity(0))
        meta['binary_bytes'] = {name: (bench.ROOT / name).stat().st_size for name in BINARIES}
        for name in (*BINARIES, 'Cargo.toml', 'crates/shadenet-rln/Cargo.toml'):
            meta['sha256'][name] = hashlib.sha256((bench.ROOT / name).read_bytes()).hexdigest()
        reports[arm] = {'arm': arm, 'metadata': meta, 'runs': []}

    for round_id, order in enumerate(ORDERS, 1):
        for letter in order:
            arm = ARMS['BPA'.index(letter)]
            bench.ROOT = root / arm
            report = reports[arm]
            # Allow build load to decay before the first round, but bound idle
            # time on shared hosts and between adjacent process measurements.
            limit = 120 if round_id == 1 and letter == 'B' else 10
            deadline = time.monotonic() + limit
            while os.getloadavg()[0] >= 2 and time.monotonic() < deadline:
                time.sleep(2)
            run = {'round': round_id, 'order': order, 'uptime': [], 'metrics': {},
                   'timestamp_utc': datetime.now(timezone.utc).isoformat(timespec='seconds')}
            for command in report['metadata']['commands']:
                run['uptime'].append(bench.output('uptime'))
                print(round_id, arm, command, run['uptime'][-1], flush=True)
                metrics = json.loads(bench.output(command))
                bench.validate(metrics)
                if metrics.keys() & run['metrics'].keys():
                    raise ValueError('duplicate metric')
                run['metrics'].update(metrics)
            report['runs'].append(run)
            (out / f'ABLATION-{arm}.json').write_text(
                json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + '\n')


def estimates(rows):
    b, p, a = map(median, zip(*rows))
    return b, p, a, b / p, p / a, b / a


def intervals(rows):
    # Exact paired percentile bootstrap. Resample whole rounds, not the
    # individual calls within a binary. Six rounds give 6**6 ordered draws.
    samples = itertools.product(rows, repeat=len(rows))
    for point, column in zip(estimates(rows), zip(*map(estimates, samples))):
        values = sorted(column)
        yield (point, *(values[math.ceil(q * len(values)) - 1] for q in (.025, .975)))


def summarize(out):
    runs = []
    for arm in ARMS:
        doc = json.loads((out / f'ABLATION-{arm}.json').read_text())
        if doc['arm'] != arm or [(r['round'], r['order']) for r in doc['runs']] != list(enumerate(ORDERS, 1)):
            raise ValueError(f'wrong arm or incomplete rounds: {arm}')
        for run in doc['runs']:
            bench.validate(run['metrics'])
        runs.append(doc['runs'])
    keys = runs[0][0]['metrics'].keys()
    if any(r['metrics'].keys() != keys for group in runs for r in group):
        raise ValueError('operation sets differ')
    print('| Operation | Baseline | Profile only | After | Settings × | Code × | Total × |')
    print('|---|---:|---:|---:|---:|---:|---:|')
    for key in sorted(keys):
        rows = [tuple(r['metrics'][key]['median_us'] for r in group) for group in zip(*runs)]
        smallest = min(estimates(rows)[:3])
        unit, scale = ('ms', .001) if smallest >= 1000 else ('µs', 1) if smallest >= 1 else ('ns', 1000)
        cells = [f'`{key}` ({unit})']
        for index, interval in enumerate(intervals(rows)):
            x, lo, hi = (v * (scale if index < 3 else 1) for v in interval)
            cells.append(f'{x:.2f} [{lo:.2f}, {hi:.2f}]')
        print('| ' + ' | '.join(cells) + ' |')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path, help='directory of ABLATION-*.json files')
    parser.add_argument('--capture', type=Path, help='first run binaries in baseline/, profile/, after/ here')
    args = parser.parse_args()
    if args.capture:
        capture(args.capture.resolve(), args.directory)
    summarize(args.directory)
