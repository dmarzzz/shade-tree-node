#!/usr/bin/env python3
"""Bounded Quint checks, Dafny verification, semantic negative controls and ITF drift gate."""

import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BASE = Path('specs/formal')
SAMPLES, STEPS = 2000, 40
MODELS = {
    'node_admission': (
        'no_unslashed_double_spend slashed_monotonic wal_crash_no_budget_reopen '
        'acked_admission_survives_crash replay_only_within_window_and_same_share',
        'replayed late conflict expired tornReload dropped replayWaits'),
    'session_tickets': (
        'single_use_tickets no_new_spend_after_expiry concurrent_stream_cap '
        'pending_connect_cap byte_ceiling active_streams_drain_after_expiry',
        'spent released drained limited full busy denied raced notifiedRace ticketConflict'),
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
    'rln_shamir': 'FieldWitness Reduce Expand Recover Unique SameSlot',
    'wal_recovery': 'IgnoreTail Split ReplayCorrect Conservation Recovery Crash',
}
# Further negative controls on a model that already has one, keyed by mutant name.
EXTRA_MUTANTS = {'node_admission_ack_before_flush': 'node_admission'}
# One per model and proof, the SameSlot axiom regression, and the extras.
MUTANTS = len(MODELS) + len(PROOFS) + 1 + len(EXTRA_MUTANTS)

VERIFIED = {'incremental_merkle': 12, 'rln_shamir': 16, 'wal_recovery': 14}
# Pin the whole declaration, not just a name that could mask a stronger axiom.
BINDING = '''ghost const Nullifier: int -> int
lemma {:axiom} NullifierBindsSlope(b:int, d:int)
  requires Nullifier(b) == Nullifier(d)
  ensures b == d'''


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


def dafny_code(source):
    # Consume literals and comments in lexical order. Block comments nest.
    token = re.compile(
        r"(?P<identifier>[A-Za-z_?][\w'?]*)|//[^\r\n]*|/\*|"
        r"'(?:(?:\\(?:u\{[0-9a-fA-F_]+\}|u[0-9a-fA-F]{4}|.))|[^'\\\r\n])'|'|"
        r'@"(?:[^"]|"")*"|"(?:\\.|[^"\\])*"|"')
    parts = []
    pos = 0
    while match := token.search(source, pos):
        parts.append(source[pos:match.start()])
        pos = match.end()
        if match.lastgroup == 'identifier':
            parts.append(match[0])
            continue
        require(match[0] != "'", 'unterminated character')
        require(match[0] != '"', 'unterminated string')
        if match[0] == '/*':
            depth = 1
            for mark in re.finditer(r'/\*|\*/', source[pos:]):
                depth += 1 if mark[0] == '/*' else -1
                if depth == 0:
                    pos += mark.end()
                    break
            require(depth == 0, 'unterminated comment')
        parts.append(re.sub(r'[^\r\n]', ' ', source[match.start():pos]))
    return ''.join(parts) + source[pos:]


def body_start(source, pos):
    # Start inside the parameter list. Only a complete top-level operand can
    # precede a body; braces in operand position are set displays instead.
    clauses = {'requires', 'ensures', 'reads', 'modifies', 'decreases',
               'returns', 'yields', 'witness'}
    boundaries = {'lemma', 'function', 'predicate', 'method', 'class', 'trait',
                  'module', 'datatype', 'type', 'newtype', 'const', 'iterator', 'constructor'}
    pairs = {'(': ')', '[': ']', '{': '}'}
    stack = [')']
    in_clause = complete = False
    tokens = re.compile(r"[\w'?]+|\|\||\S")
    for mark in tokens.finditer(source, pos):
        token = mark[0]
        if token in boundaries or token == 'match':
            return None
        if token == '{' and not stack and complete:
            return mark
        if token == '|':  # cardinality bars, distinct from logical ||
            if stack and stack[-1] == '|':
                stack.pop()
                complete = True
            else:
                stack.append('|')
        elif token in pairs:
            stack.append(pairs[token])
        elif token in (')', ']', '}'):
            if not stack or stack.pop() != token:
                return None
            complete = True
        elif not stack:
            if token in clauses:
                in_clause = True
                complete = False
            elif token == '>':  # generic result type, not a comparison
                complete = not in_clause
            else:
                complete = (token[0].isalnum() or token.startswith('_')) and token not in {
                    'in', 'then', 'else', 'if', 'multiset', 'iset', 'old', 'fresh'}
    return None


def scan(source, name):
    source = dafny_code(source)
    if name == 'rln_shamir':
        block = re.escape(BINDING) + r'(?=\n\n(?:@|lemma\b))'
        source, count = re.subn(block, '', source)
        require(count == 1, 'missing or changed slope binding axiom')
    # Reject all other attributes, including verifier overrides.
    forbidden = (r'@|\b(?:assume|expect|include|axiom|extern|verify\s+false)\b|\{\s*:'
                 r'|\brequires\s*\(*\s*false\b|\bdecreases\s*\*')
    require(not re.search(forbidden, source, re.I), 'forbidden proof construct')
    found = set()
    same_slot = ''
    for decl in re.finditer(r'\b(?:lemma|function|predicate|method)\b', source):
        kind = decl[0]
        header = re.compile(r'\s+([A-Za-z_]\w*)\s*\(').match(source, decl.end())
        require(header, f'unsupported {kind} declaration')
        symbol = header[1]
        start = body_start(source, header.end())
        require(start, f'bodyless {kind} {symbol}')
        depth = 1
        for brace in re.finditer(r'[{}]', source[start.end():]):
            depth += 1 if brace[0] == '{' else -1
            if not depth:
                break
        require(not depth, f'unclosed {kind} {symbol}')
        if kind == 'lemma':
            found.add(symbol)
            if symbol == 'SameSlot':
                same_slot = source[start.end():start.end() + brace.start()]
    if name == 'rln_shamir':
        call = r'\bNullifierBindsSlope\s*\('
        require(len(re.findall(call, source)) == 1 and re.search(call, same_slot),
                'expected exactly one slope binding call inside SameSlot')
    for lemma in PROOFS[name].split():
        require(lemma in found, f'missing lemma {lemma}')


def audit(path):
    # Dafny 4.11 exits successfully even when the auditor reports assumptions.
    out = invoke('dafny', 'audit', path)
    prefix = ''
    findings = 0
    if path.stem == 'rln_shamir':
        prefix = (r'[^\n]+\.dfy\(\d+,\d+\): Warning: NullifierBindsSlope: '
                  r'Declaration has explicit `\{:axiom\}` attribute\. '
                  r'Possible mitigation: Provide a proof or test\.\s+')
        findings = 1
    require(re.fullmatch(prefix + rf'Dafny auditor completed with {findings} findings\s+'
                         r'Dafny program verifier did not attempt verification', out.strip()),
            f'Dafny audit failed: {out[-1500:]}')


def proof(path, target=None):
    source = (ROOT / path).read_text()
    scan(source, path.stem)
    audit(path)
    # Dafny ships its own Z3 versions. Use the solver actually on PATH.
    solver = shutil.which('z3')
    require(solver, 'missing Z3 on PATH')
    out = invoke('dafny', 'verify', '--solver-path', solver, path, expected=4 if target else 0)
    require(not re.search(r'warning:|timed out|timeout|inconclusive|out of resource|internal error',
                          out, re.I), out[-1500:])
    stats = re.search(r'finished with (\d+) verified, (\d+) errors?', out)
    require(stats and int(stats[1]) == VERIFIED[path.stem] - int(bool(target)), out[-1500:])
    if target:
        # A syntax error, unrelated assertion, timeout or unsupported feature is not a kill.
        match = re.search(r'\.dfy\((\d+),\d+\): Error: a postcondition could not be proved', out)
        require(match and stats[2] == '1', out[-1500:])
        preceding = '\n'.join(dafny_code(source).splitlines()[:int(match[1])])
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


def axiom_regression(path, patch, scratch):
    source = (ROOT / path).read_text()
    old, new = patch['from'], patch['to']
    require(source.count(old) == 1 and new == '== a0 + 1' and patch['attribute'] == '@Axiom'
            and patch['detect'] == 'SameSlot', 'stale SameSlot mutation')
    bodyless = source.replace(old, new)
    changed = bodyless.replace('lemma SameSlot(', '@Axiom\nlemma SameSlot(')
    # Check each defense independently, not just the combined mutation.
    attributed = source.replace('lemma SameSlot(', '@Verify(false)\nlemma SameSlot(')
    quoted = source.replace(old, new + """
{
  var open := '"'; assume {:axiom} false; var close := '"';
}""")
    missing = source + '\nghost function Missing(): int ensures false\n'
    scan(source + '\nlemma P() ensures {} != {1} { }', path.stem)
    extra = '\nlemma Other() { NullifierBindsSlope(0,0); }'
    moved = source.replace('NullifierBindsSlope(b,d);', '') + extra
    call_error = 'expected exactly one slope binding call inside SameSlot'
    for text, reason in ((source + extra, call_error), (moved, call_error),
                         (source + '\nghost function F(): int reads {}', 'bodyless function F'),
                         (source + '\nghost function G(): int ensures {} == {1}', 'bodyless function G'),
                         (source + '\nlemma L() ensures {} == {1}', 'bodyless lemma L'),
                         (source + '\nmethod M() modifies {}', 'bodyless method M'),
                         (source + '\nlemma D() decreases {}', 'bodyless lemma D'),
                         (source + '\nlemma R(x:int) requires x in {1}', 'bodyless lemma R'),
                         (quoted, 'forbidden proof construct'),
                         (missing, 'bodyless function Missing'),
                         (source.replace(BINDING, BINDING + ' && false'),
                          'missing or changed slope binding axiom'),
                         (changed, 'forbidden proof construct'),
                         (attributed, 'forbidden proof construct'),
                         (bodyless, 'bodyless lemma SameSlot')):
        try:
            scan(text, path.stem)
        except ValueError as exc:
            require(str(exc) == reason, f'unexpected scan failure: {exc}')
        else:
            raise ValueError(f'SameSlot mutant survived: {reason}')
    probe = scratch / 'quoted.dfy'
    probe.write_text(quoted)
    try:
        audit(probe)
    except ValueError as exc:
        require('Warning: SameSlot: Definition has `assume {:axiom}`' in str(exc)
                and str(exc).startswith('Dafny audit failed:'), f'unexpected audit failure: {exc}')
    else:
        raise ValueError('audit missed the SameSlot assumption')
    return {'rejected': 'attributes, bodyless declarations and quoted assumption'}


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
    events = [s['event'] for s in states]
    if path.stem == 'contracts_lifecycle' and seed == 3:
        require(any(e['op'] == 'withdraw' and e['ok'] for e in events), 'missing withdrawal')
    if path.stem == 'session_tickets' and seed in (1, 2):
        expected = {'session-pending'} if seed == 1 else {'payload-limit', 'ticket-conflict'}
        require(expected <= {e['result'] for e in events}, 'missing session boundary')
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
        require(set(patches) == set(MODELS) | set(PROOFS) | {'same_slot_axiom'} | set(EXTRA_MUTANTS),
                'incorrect mutant inventory')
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
        for name, model in EXTRA_MUTANTS.items():
            check('kill:' + name, mutant, paths[model], changes.get(name, {}), scratch)
        check('kill:same_slot_axiom', axiom_regression, paths['rln_shamir'],
              changes.get('same_slot_axiom', {}), scratch)
        extra = {'session_tickets': (1, 2), 'contracts_lifecycle': (3,)}
        for name in MODELS:
            for seed in (42, 1337) + extra.get(name, ()):
                check(f'itf:{name}:{seed}', trace, paths[name], seed, 'init', scratch, args.update_itf)
        check('itf:contracts_lifecycle:paid:42', trace, paths['contracts_lifecycle'], 42,
              'initPaid', scratch, args.update_itf)
    total = len(checks)
    passed = sum(v['pass'] for v in checks.values())
    kills = sum(v['pass'] for k, v in checks.items() if k.startswith('kill:'))
    print(f'{passed}/{total} checks passed, {kills}/{MUTANTS} mutants killed', file=sys.stderr)
    print(json.dumps({'passed': passed, 'failed': total-passed, 'killed': kills,
                      'samples': SAMPLES, 'steps': STEPS, 'checks': checks}, sort_keys=True))
    return 0 if passed == total and kills == MUTANTS else 1


if __name__ == '__main__':
    sys.exit(main())
