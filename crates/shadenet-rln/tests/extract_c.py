"""Regenerate the test-only C rows omitted by snarkjs zkeys.

Decompressed payload SHA-256: 3404162c1dd921346b6a54caa88dc20f8569e9ab13c341ab778cfd8367fdc267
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
EXPECTED = '93b6037ff4b875cafa12286022cedc33748bf371db9dd995abff8bba578a3908'
actual = hashlib.sha256(source).hexdigest()
if actual != EXPECTED:
    raise SystemExit(f'R1CS SHA-256 mismatch: expected {EXPECTED}, got {actual}')
f = io.BytesIO(source)
magic, version, sections = struct.unpack('<4sII', f.read(12))
assert magic == b'r1cs' and version == 1
offsets = {}
for _ in range(sections):
    section, size = struct.unpack('<IQ', f.read(12))
    offsets[section] = f.tell()
    f.seek(size, 1)

f.seek(offsets[1])
field_size, prime, constraints = struct.unpack('<I32s24xI', f.read(64))
assert field_size == 32
assert int.from_bytes(prime, 'little') == 21888242871839275222246405745257275088548364400416034343698204186575808495617
assert constraints == 5820
f.seek(offsets[2])


def u32():
    return int.from_bytes(f.read(4), 'little')


# Separate streams let deflate share the identical coefficients of each
# Merkle level even though the wire numbers change. All fields little-endian.
indices = bytearray()
coefficients = bytearray()
lookup = {}
for _ in range(constraints):
    for _ in range(2):  # Skip A and B, read directly from the zkey in Rust.
        f.seek(36 * u32(), 1)
    count = u32()
    indices.extend(struct.pack('<H', count))
    row = [(u32(), f.read(32)) for _ in range(count)]
    for index, value in sorted(row):
        indices.extend(struct.pack('<H', index))
        coefficients.extend(struct.pack('<H', lookup.setdefault(value, len(lookup))))
payload = struct.pack('<H', len(lookup)) + b''.join(lookup) + indices + coefficients
print('Decompressed payload SHA-256:', hashlib.sha256(payload).hexdigest())
Path(__file__).with_name('rln-c.zlib').write_bytes(zlib.compress(payload, 9))
