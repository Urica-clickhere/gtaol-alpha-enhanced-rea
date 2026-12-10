"""Build a minimal x64 PE carrier for static decompiler testing. Never execute it."""
from pathlib import Path
import struct
import hashlib
import json

root = Path(r'C:\Users\cwy66\Documents\Alpha_RE_Analysis\configuration-20261104')
image = bytearray(1024)
image[0:2] = b'MZ'
struct.pack_into('<I', image, 0x3c, 0x80)
image[0x80:0x84] = b'PE\0\0'
struct.pack_into('<HHIIIHH', image, 0x84, 0x8664, 1, 0, 0, 0, 0xf0, 0x22)
optional = 0x98
struct.pack_into('<H', image, optional, 0x20b)
struct.pack_into('<I', image, optional + 4, 0x200)
struct.pack_into('<II', image, optional + 16, 0x1000, 0x1000)
struct.pack_into('<Q', image, optional + 24, 0x140000000)
struct.pack_into('<II', image, optional + 32, 0x1000, 0x200)
struct.pack_into('<HH', image, optional + 40, 6, 0)
struct.pack_into('<HH', image, optional + 48, 6, 0)
struct.pack_into('<II', image, optional + 56, 0x2000, 0x200)
struct.pack_into('<HH', image, optional + 68, 3, 0)
struct.pack_into('<QQQQ', image, optional + 72, 0x100000, 0x1000, 0x100000, 0x1000)
struct.pack_into('<I', image, optional + 108, 16)
section = optional + 0xf0
image[section:section+8] = b'.text\0\0\0'
struct.pack_into('<IIIIIIHHI', image, section+8, 6, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
image[0x200:0x206] = bytes.fromhex('b82a000000c3')
path = root / 'rea-static-smoke.exe'
assert not path.exists()
path.write_bytes(image)
(root / 'smoke-fixture.json').write_text(json.dumps({'evidence_id': 'REA-SMOKE-FIXTURE', 'path': str(path),
    'sha256': hashlib.sha256(image).hexdigest(), 'entry_va': '0x140001000', 'file_offset': 512,
    'bytes': 'b82a000000c3', 'expected_static_semantics': 'mov eax,42; ret',
    'provenance': 'Generated minimal PE for static provider test only; not Alpha'}, indent=2), encoding='utf-8')
print(path)
