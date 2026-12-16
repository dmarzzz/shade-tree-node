#!/usr/bin/env python3
"""Require passing lifecycle tests and named replay failures for compiled mutants."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TEST = ('test', '--match-path', 'test/invariants/*.t.sol')
MUTANTS = [
    ('wrong-active-count', 'StakedReputationSet', 'activeCount++;',
     'activeCount += 2;', 'test_staked42', 'active count exact'),
    ('retain-withdrawn-stake', 'GatewayRegistry', 'delete stakes[msg.sender];',
     's.bond = amount;', 'test_gatewayBoundary3', 'repeat withdrawal'),
    ('retain-slashed-stake', 'GatewayRegistry', 'delete stakes[operator];',
     's.bond = amount;', 'test_gateway1337', 'bond finality'),
    ('zero-neighbor', 'PaidAccessSet', '_updateLeaf(idx, _zeroes[0]);',
     '_updateLeaf(idx ^ 1, _zeroes[0]);', 'test_paid42', 'zero in place / neighbor'),
    ('early-staked-withdraw', 'StakedReputationSet',
     'block.timestamp < uint256(m.exitInitiatedAt) + UNBONDING',
     'block.timestamp + 1 < uint256(m.exitInitiatedAt) + UNBONDING',
     'test_unbondingBoundaries', 'invalid withdrawal accepted'),
    ('staked-slash-split', 'StakedReputationSet',
     'uint256 reward = amount / SLASH_REWARD_DIVISOR;',
     'uint256 reward = amount / SLASH_REWARD_DIVISOR + 1;',
     'test_staked42', 'ITF settlement'),
]


def forge(root, *args):
    print('forge', *args, file=sys.stderr, flush=True)
    env = dict(os.environ, NO_COLOR='1')
    env['PATH'] = os.pathsep.join((str(Path.home() / '.foundry/bin'),
                                   str(Path.home() / '.local/bin'), env['PATH']))
    return subprocess.run(['forge', *args], cwd=root, text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, env=env)


def main():
    report = {'baseline': False, 'mutants': [], 'passed': False}
    try:
        base = forge(ROOT, *TEST)
        passed = re.findall(r'^\[PASS\] (\w+)\(', base.stdout, re.M)
        required = {'invariant_lifecycle', *(m[-2] for m in MUTANTS)}
        if base.returncode or not required.issubset(passed):
            print(base.stdout, file=sys.stderr)
            return 1
        report['baseline'] = True
        report['tests'] = passed
        for name, contract, old, new, expected, reason in MUTANTS:
            print(name, file=sys.stderr, flush=True)
            row = dict(name=name, contract=contract, compiled=False, killed=False)
            report['mutants'].append(row)
            with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
                tree = Path(tmp)
                shutil.copy2(ROOT / 'foundry.toml', tree)
                for folder in ('contracts', 'test', 'specs/formal/itf'):
                    shutil.copytree(ROOT / folder, tree / folder)
                source = tree / 'contracts' / (contract + '.sol')
                text = source.read_text()
                if text.count(old) != 1:
                    raise ValueError(f'{name}: expected one mutation site')
                source.write_text(text.replace(old, new))
                build = forge(tree, 'build')
                if build.returncode:
                    print(build.stdout, file=sys.stderr)
                    continue
                row['compiled'] = True
                test = forge(tree, *TEST)
                failures = re.findall(r'^\[FAIL: ([^\n]*?)\] (\w+)\(', test.stdout, re.M)
                row['failures'] = sorted({name for _, name in failures})
                row.update(expected=expected, reason=reason)
                row['killed'] = test.returncode == 1 and any(
                    name == expected and reason in message for message, name in failures)
                if not row['killed']:
                    print(test.stdout, file=sys.stderr)
        report['killed'] = sum(row['killed'] for row in report['mutants'])
        report['passed'] = report['killed'] == len(MUTANTS) >= 6
        return int(not report['passed'])
    except (OSError, ValueError) as error:
        report['error'] = str(error)
        return 1
    finally:
        print(json.dumps(report, indent=2))


if __name__ == '__main__':
    sys.exit(main())
