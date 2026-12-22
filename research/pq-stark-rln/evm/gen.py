#!/usr/bin/env python3
"""Print the byte constants of SlashGas.t.sol from the pinned Plonky3 source.

usage: gen.py ~/.cargo/registry/src/*/p3-koala-bear-0.8.0/src/poseidon2.rs
"""
import re
import sys

P = 2**31 - 2**24 + 1
SRC = open(sys.argv[1]).read()


def table(name, count):
    body = SRC.split(f"pub const {name}", 1)[1].split("new_", 1)[1].split("]);", 1)[0]
    values = [int(v, 16) for v in re.findall(r"0x([0-9a-f]+)", body)]
    assert len(values) == count, (name, len(values))
    return "".join(f"{v:08x}" for v in values)


def inv2(k):
    return pow(2, -k, P)


# The width-24 diagonal documented at the top of the same file.
DIAGONAL = [-2, 1, 2, inv2(1), 3, 4, -inv2(1), -3, -4, inv2(8), inv2(2), inv2(3), inv2(4)]
DIAGONAL += [inv2(5), inv2(6), inv2(24), -inv2(8), -inv2(3), -inv2(4), -inv2(5), -inv2(6)]
DIAGONAL += [-inv2(7), -inv2(9), -inv2(24)]
assert len(DIAGONAL) == 24

prefix = "KOALABEAR_POSEIDON2_RC_24_"
full = table(prefix + "EXTERNAL_INITIAL", 96) + table(prefix + "EXTERNAL_FINAL", 96)
print("FULL     ", full)
print("PARTIAL  ", table(prefix + "INTERNAL", 23))
print("DIAGONAL ", "".join(f"{d % P:08x}" for d in DIAGONAL))
