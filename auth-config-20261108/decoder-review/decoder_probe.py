import hashlib
import json
import re
import struct
from pathlib import Path

ROOT = Path(r'C:\Users\cwy66\Documents\Alpha_RE_Analysis')
OUT = Path(__file__).parent
targets = [
    ('launcher', Path(r'C:\Users\cwy66\Downloads\Alpha(增强版)2026.10.7启动器.exe'), '7b88206693abba5092666f0b20bd8d3ab5305cbbd36e4fd4945a08f19b1e25e9', 0x14596afad, 46469744),
    ('imported-dll', ROOT/'dll-20261107/evidence/imported-Alpha_Enhanced.dll', '5d9de092fc9b482c138fcfffd7406db3270f905ed7d293627a27d096bef27903', 0x1846b059c, 26422884),
]
results = []
for name, path, expected_hash, target, runtime_offset in targets:
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    assert digest == expected_hash
    pe = struct.unpack_from('<I',data,0x3c)[0]
    optional = pe+24
    base = struct.unpack_from('<Q',data,optional+24)[0]
    table = optional+struct.unpack_from('<H',data,pe+20)[0]
    sections = []
    for i in range(struct.unpack_from('<H',data,pe+6)[0]):
        offset = table+40*i
        vsize, rva, size, raw = struct.unpack_from('<IIII',data,offset+8)
        flags = struct.unpack_from('<I',data,offset+36)[0]
        sections.append((rva,size,raw,flags))

    def location(offset):
        for rva,size,raw,flags in sections:
            if raw <= offset < raw+size:
                return {'file_offset':hex(offset),'va':hex(base+rva+offset-raw)}
        return {'file_offset':hex(offset),'va':None}

    relative = []
    for rva,size,raw,flags in sections:
        if not flags & 0x20000000:
            continue
        for match in re.finditer(b'[\xe8\xe9]',data[raw:raw+size]):
            offset = raw+match.start()
            if offset+5 > raw+size:
                continue
            displacement = struct.unpack_from('<i',data,offset+1)[0]
            address = base+rva+offset-raw
            if address+5+displacement == target:
                relative.append({**location(offset),'bytes':data[offset:offset+5].hex(),'opcode_candidate':hex(data[offset])})
    pointers = []
    for width,value,kind in [(8,target,'absolute VA'),(4,target-base,'RVA')]:
        needle = value.to_bytes(width,'little')
        for match in re.finditer(re.escape(needle),data):
            pointers.append({**location(match.start()),'encoding':kind,'bytes':needle.hex()})
    begin,end,unwind = struct.unpack_from('<III',data,runtime_offset)
    result = {'evidence_id':'AUTH-NEXT-DECODER-'+name.upper(),'source':str(path),'sha256':digest,'target_va':hex(target),'exact_E8_E9_candidates_in_executable_raw_sections':relative,'exact_VA_RVA_literal_matches_entire_file':pointers,'runtime_entry':{**location(runtime_offset),'bytes':data[runtime_offset:runtime_offset+12].hex(),'begin_va':hex(base+begin),'end_va':hex(base+end),'unwind_va':hex(base+unwind),'covered_bytes':end-begin},'scope':'Read-only exact-target byte checks. Opcode matches are candidates until instruction boundaries are validated. Encoded/computed targets and interior entrypoints are not covered.'}
    results.append(result)
(OUT/'decoder-probe.json').write_text(json.dumps(results,ensure_ascii=False,indent=2),encoding='utf-8')
print(json.dumps(results,ensure_ascii=False,indent=2))
