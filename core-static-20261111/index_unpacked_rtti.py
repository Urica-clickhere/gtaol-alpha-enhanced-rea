"""Index structurally checked MSVC x64 RTTI and virtual method address candidates."""
import csv
import hashlib
import json
import re
import struct
from pathlib import Path

OUT = Path(__file__).resolve().parent/'core-static-20261111'
data = (OUT/'unpacked-data.bin').read_bytes()
rdata = (OUT/'unpacked-rdata.bin').read_bytes()
base = 0x180000000
data_rva = 0x2228000
rdata_rva = 0xe90000
types = {}
for match in re.finditer(rb'\.\?A[UV][\x20-\x7e]{2,}\x00', data):
    if match.start() >= 16:
        types[data_rva+match.start()-16] = {'name': match.group()[:-1].decode('ascii'),
            'name_artifact_offset': match.start(), 'type_descriptor_rva': hex(data_rva+match.start()-16)}
locators = {}
for match in re.finditer(b'\x01\x00\x00\x00', rdata):
    offset = match.start()
    if offset%4 or offset+24 > len(rdata):
        continue
    signature, object_offset, constructor_offset, type_rva, hierarchy, self_rva = struct.unpack_from('<IIIIII', rdata, offset)
    if self_rva == rdata_rva+offset and type_rva in types and rdata_rva <= hierarchy < rdata_rva+len(rdata):
        locators[base+self_rva] = {**types[type_rva], 'col_rva': hex(self_rva),
            'col_artifact_offset': offset, 'object_offset': object_offset,
            'constructor_displacement': constructor_offset, 'hierarchy_rva': hex(hierarchy)}
records = []
for offset in range(0, len(rdata)-8, 8):
    pointer = struct.unpack_from('<Q', rdata, offset)[0]
    if pointer not in locators:
        continue
    methods = []
    for slot in range(32):
        position = offset+8+slot*8
        if position+8 > len(rdata):
            break
        target = struct.unpack_from('<Q', rdata, position)[0]
        rva = target-base
        if not (0x1000 <= rva < 0x1000+15263232 or 0x250c000 <= rva < 0x250c000+16050176):
            break
        methods.append({'slot': slot, 'pointer_artifact_offset': position, 'target_va': hex(target)})
    if methods:
        records.append({**locators[pointer], 'vtable_rva': hex(rdata_rva+offset+8),
            'vtable_artifact_offset': offset+8, 'methods': methods,
            'method_boundary': 'Maximum 32 consecutive pointers into recovered executable section extents. Exact slot semantics unverified.'})
result = {'evidence_id': 'CORE11-RTTI-INDEX',
    'artifact_sha256': {'unpacked-data.bin': hashlib.sha256(data).hexdigest(), 'unpacked-rdata.bin': hashlib.sha256(rdata).hexdigest()},
    'type_name_count': len(types), 'validated_col_count': len(locators), 'vtable_candidate_count': len(records),
    'method_pointer_count': sum(len(item['methods']) for item in records),
    'validation': 'Type descriptor name syntax, COL signature=1, exact pSelf RVA, type descriptor and hierarchy mappings, pointer to COL immediately before vtable, candidate method target in recovered executable extents.',
    'limitations': 'Compiler RTTI names are observed strings. Slot semantics and reachability need code analysis. Does not enumerate all classes or all methods.', 'records': records}
(OUT/'rtti-index.json').write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
with (OUT/'rtti-method-index.csv').open('w', newline='', encoding='utf-8-sig') as stream:
    writer = csv.writer(stream)
    writer.writerow(['observed_rtti_name', 'type_descriptor_rva', 'name_data_artifact_offset', 'col_rva', 'vtable_rva',
                     'slot', 'target_va', 'pointer_rdata_artifact_offset', 'evidence_id'])
    for item in records:
        for method in item['methods']:
            writer.writerow([item['name'], item['type_descriptor_rva'], item['name_artifact_offset'], item['col_rva'],
                             item['vtable_rva'], method['slot'], method['target_va'], method['pointer_artifact_offset'], 'CORE11-RTTI-INDEX'])
print(json.dumps({key:result[key] for key in ['type_name_count','validated_col_count','vtable_candidate_count','method_pointer_count']}, indent=2))
