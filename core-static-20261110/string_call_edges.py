import hashlib
import json
import struct
from pathlib import Path

OUT = Path(__file__).resolve().parent / 'core-static-20261110'
source = Path(r'C:\Alpha_Enhanced\Alpha_Enhanced.dll')
data = source.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == '8e3563c7473aa332bad14353ef5ea0b45cd3690913db3b2223b787ba557844ef'
pe = struct.unpack_from('<I', data, 60)[0]
optional = pe+24
table = optional+struct.unpack_from('<H', data, pe+20)[0]
base = struct.unpack_from('<Q', data, optional+24)[0]
blocks = [struct.unpack_from('<IIII', data, table+40*i+8)
          for i in range(struct.unpack_from('<H', data, pe+6)[0])]


def va(offset):
    for size, rva, raw_size, raw in blocks:
        if raw <= offset < raw+raw_size:
            return base+rva+offset-raw


def file_offset(address):
    for size, rva, raw_size, raw in blocks:
        if base+rva <= address < base+rva+raw_size:
            return raw+address-base-rva


items = json.loads((OUT/'decoded-string-candidates.json').read_text())['candidates']
edges = []
for item in items:
    start = item['file_offset']
    if start < 5 or data[start-5] != 0xe8:
        continue
    site = va(start-5)
    if site is None:
        continue
    target = site+5+struct.unpack_from('<i', data, start-4)[0]
    edges.append({'decoded_name': item['decoded_ascii'], 'string_file_offset': start,
                  'call_site': hex(site), 'call_file_offset': start-5,
                  'call_bytes': data[start-5:start].hex(), 'target': hex(target),
                  'target_file_offset': file_offset(target),
                  'qualification': 'E8 candidate ending exactly at encoded string. Reachability not established.'})
result = {'evidence_id': 'CORE10-STRING-CALL-EDGES', 'sha256': digest, 'edges': edges}
(OUT/'string-call-edges.json').write_text(json.dumps(result, indent=2)+'\n', encoding='utf-8')
print(json.dumps({'count': len(edges), 'mapped_targets': sum(x['target_file_offset'] is not None for x in edges), 'examples': edges[:15]}, indent=2))
