"""Cross-check decoded name candidates against local Windows PE exports."""
import csv
import hashlib
import json
import os
import struct
from pathlib import Path

OUT = Path(__file__).resolve().parent / 'core-static-20261110'
decoded = json.loads((OUT/'decoded-string-candidates.json').read_text(encoding='utf-8'))
names = {item['decoded_ascii'] for item in decoded['candidates']}
libraries = sorted({name.lower() for name in names if name.lower().endswith('.dll')})
exports = {}
sources = []
for library in libraries:
    path = Path(os.environ['SystemRoot'])/'System32'/library
    if not path.is_file():
        sources.append({'name': library, 'status': 'Not present in local System32'})
        continue
    data = path.read_bytes()
    pe = struct.unpack_from('<I', data, 60)[0]
    optional = pe+24
    directory = optional+(112 if struct.unpack_from('<H', data, optional)[0] == 0x20b else 96)
    export_rva, export_size = struct.unpack_from('<II', data, directory)
    count = struct.unpack_from('<H', data, pe+6)[0]
    table = optional+struct.unpack_from('<H', data, pe+20)[0]
    sections = [struct.unpack_from('<IIII', data, table+40*i+8) for i in range(count)]

    def raw(rva):
        for virtual_size, address, size, offset in sections:
            if address <= rva < address+size:
                return offset+rva-address
        raise ValueError(f'Unmapped RVA {rva:x} in {path}')

    source = {'name': library, 'path': str(path), 'sha256': hashlib.sha256(data).hexdigest(),
              'export_directory_rva': export_rva}
    if not export_rva:
        source['name_count'] = 0
        sources.append(source)
        continue
    offset = raw(export_rva)
    name_count = struct.unpack_from('<I', data, offset+24)[0]
    names_offset = raw(struct.unpack_from('<I', data, offset+32)[0])
    for index in range(name_count):
        rva = struct.unpack_from('<I', data, names_offset+4*index)[0]
        position = raw(rva)
        end = data.index(0, position)
        name = data[position:end].decode('ascii')
        if name in names:
            exports.setdefault(name, []).append({'library': library, 'export_name_file_offset': position,
                                                'export_name_rva': rva})
    source['name_count'] = name_count
    sources.append(source)

rows = []
for item in decoded['candidates']:
    name = item['decoded_ascii']
    matches = exports.get(name, [])
    rows.append({**item, 'system_export_matches': matches,
                 'corroboration': 'Local PE export name' if matches else 'Not corroborated against selected local exports'})
result = {'evidence_id': 'CORE10-EXPORT-NAME-VERIFY', 'target_sha256': decoded['sha256'],
          'scope': 'Exact case-sensitive name match against exports of decoded DLL basenames present in local System32. Does not establish target API resolution or invocation.',
          'library_sources': sources, 'matched_occurrences': sum(bool(row['system_export_matches']) for row in rows),
          'matched_unique_names': len(exports), 'candidates': rows}
(OUT/'verified-decoded-names.json').write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
with (OUT/'decoded-api-index.csv').open('w', newline='', encoding='utf-8-sig') as stream:
    writer = csv.writer(stream)
    writer.writerow(['file_offset_decimal', 'file_offset_hex', 'decoded_name', 'encoded_hex', 'matched_local_export_libraries', 'evidence_id'])
    for row in rows:
        writer.writerow([row['file_offset'], hex(row['file_offset']), row['decoded_ascii'], row['encoded_hex'],
                         '|'.join(match['library'] for match in row['system_export_matches']), 'CORE10-EXPORT-NAME-VERIFY'])
print(json.dumps({'matched_occurrences': result['matched_occurrences'], 'matched_unique_names': result['matched_unique_names'],
                  'library_count': len(sources), 'unavailable': [x['name'] for x in sources if 'status' in x]}, indent=2))
