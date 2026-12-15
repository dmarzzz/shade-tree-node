"""Regenerate the test-only C rows omitted by snarkjs zkeys.

Usage: python3 extract_c.py RLN-20.r1cs
Source: https://rln-trusted-setup-ceremony-pse-p0tion-production.s3.eu-central-1.amazonaws.com/circuits/rln-20/RLN-20.r1cs
"""
import hashlib
import io
from pathlib import Path
import struct
import sys
import zlib

source = Path(sys.argv[1]).read_bytes()
assert hashlib.sha256(source).hexdigest() == '93b6037ff4b875cafa12286022cedc33748bf371db9dd995abff8bba578a3908'
f = io.BytesIO(source)
f.seek(12)
while True:
    section, size = struct.unpack('<IQ', f.read(12))
    if section == 2:
        break
    f.seek(size, 1)


def u32():
    return int.from_bytes(f.read(4), 'little')


# Separate streams let deflate share the identical coefficients of each
# Merkle level even though the wire numbers change. All fields little-endian.
indices = bytearray()
coefficients = bytearray()
lookup = {}
for _ in range(5820):
    for _ in range(2):  # Skip A and B, read directly from the zkey in Rust.
        f.seek(36 * u32(), 1)
    count = u32()
    indices.extend(struct.pack('<H', count))
    row = [(u32(), f.read(32)) for _ in range(count)]
    for index, value in sorted(row):
        indices.extend(struct.pack('<H', index))
        coefficients.extend(struct.pack('<H', lookup.setdefault(value, len(lookup))))
Path(__file__).with_name('rln-c.zlib').write_bytes(zlib.compress(struct.pack('<H', len(lookup)) + b''.join(lookup) + indices + coefficients, 9))
