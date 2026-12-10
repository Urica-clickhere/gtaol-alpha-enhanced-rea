"""Recover duplicate name/ordinal metadata from file bytes without executing a sample."""
import csv
import hashlib
import json
import os
import re
import struct
from collections import Counter
from pathlib import Path

OUT = Path(__file__).resolve().parent/'core-static-20261110b'
OUT.mkdir(exist_ok=True)
SOURCE = Path(r'C:\Alpha_Enhanced\Alpha_Enhanced.dll')
EXPECTED = '8e3563c7473aa332bad14353ef5ea0b45cd3690913db3b2223b787ba557844ef'
data = SOURCE.read_bytes()
assert hashlib.sha256(data).hexdigest() == EXPECTED
pe = struct.unpack_from('<I', data, 60)[0]
optional = pe+24
base = struct.unpack_from('<Q', data, optional+24)[0]
table = optional+struct.unpack_from('<H', data, pe+20)[0]
sections = []
for index in range(struct.unpack_from('<H', data, pe+6)[0]):
    position = table+40*index
    virtual_size, rva, raw_size, raw = struct.unpack_from('<IIII', data, position+8)
    sections.append({'name': data[position:position+8].rstrip(b'\0').decode('ascii'), 'rva': rva,
                     'virtual_size': virtual_size, 'raw_size': raw_size, 'raw': raw})


def mapping(rva):
    for section in sections:
        if section['rva'] <= rva < section['rva']+max(section['virtual_size'], section['raw_size']):
            offset = rva-section['rva']
            return {'section': section['name'], 'va': hex(base+rva),
                    'file_offset': section['raw']+offset if offset < section['raw_size'] else None}
    return {'section': None, 'va': hex(base+rva), 'file_offset': None}


def decoded(rva):
    position = mapping(rva)['file_offset']
    if position is None:
        raise ValueError(f'Unbacked name RVA {rva:x}')
    result = bytearray()
    for index in range(256):
        shift = index & 31
        rotated = ((0x9a16bf2f << shift) | (0x9a16bf2f >> ((32-shift)&31))) & 0xffffffff
        value = data[position+index] ^ ((rotated+index)&255)
        if value == 0:
            return result.decode('ascii'), position, data[position:position+index+1].hex()
        if not 32 <= value < 127:
            raise ValueError(f'Non-printable decoded name RVA {rva:x}')
        result.append(value)
    raise ValueError('Name exceeds bound')


def local_exports(library):
    path = Path(os.environ['SystemRoot'])/'System32'/library
    if not path.is_file():
        return {}, {'path': str(path), 'status': 'Missing local DLL'}
    binary = path.read_bytes()
    pe_offset = struct.unpack_from('<I', binary, 60)[0]
    optional_offset = pe_offset+24
    directory = optional_offset+(112 if struct.unpack_from('<H', binary, optional_offset)[0] == 0x20b else 96)
    export_rva, export_size = struct.unpack_from('<II', binary, directory)
    section_offset = optional_offset+struct.unpack_from('<H', binary, pe_offset+20)[0]
    block_count = struct.unpack_from('<H', binary, pe_offset+6)[0]
    blocks = [struct.unpack_from('<IIII', binary, section_offset+40*i+8) for i in range(block_count)]

    def raw(rva):
        for virtual_size, address, raw_size, offset in blocks:
            if address <= rva < address+raw_size:
                return offset+rva-address
        raise ValueError('Unmapped export RVA')

    position = raw(export_rva)
    ordinal_base, function_count, name_count, eat, names, ordinals = struct.unpack_from('<IIIIII', binary, position+16)
    result = {}
    for index in range(function_count):
        address_offset = raw(eat)+4*index
        function_rva = struct.unpack_from('<I', binary, address_offset)[0]
        if function_rva:
            result[ordinal_base+index] = {'names': [], 'function_rva': hex(function_rva), 'eat_file_offset': address_offset}
    for index in range(name_count):
        name_rva = struct.unpack_from('<I', binary, raw(names)+4*index)[0]
        ordinal = ordinal_base+struct.unpack_from('<H', binary, raw(ordinals)+2*index)[0]
        name_offset = raw(name_rva)
        name = binary[name_offset:binary.index(0, name_offset)].decode('ascii')
        if ordinal in result:
            result[ordinal]['names'].append({'name': name, 'file_offset': name_offset})
    return result, {'path': str(path), 'sha256': hashlib.sha256(binary).hexdigest(),
                    'export_directory_file_offset': position, 'ordinal_base': ordinal_base}


first = 2314719
second = 21150744
length = 5268
assert data[first:first+length] == data[second:second+length]
assert data[first-1] != data[second-1]
assert data[first+length] != data[second+length]
position = second
groups = []
records = []
while position < second+length:
    module_position = position
    name_rva = struct.unpack_from('<I', data, position)[0]
    name, name_offset, encoded = decoded(name_rva)
    assert name.lower().endswith('.dll')
    local, local_identity = local_exports(name)
    group = {'dll': name, 'module_record_offset': module_position, 'name_rva': hex(name_rva),
             'name_file_offset': name_offset, 'encoded_name_hex': encoded,
             'local_export_source': local_identity, 'records': []}
    position += 4
    while position < second+length:
        selector = struct.unpack_from('<I', data, position)[0]
        if selector == 0:
            group['terminator_offset'] = position
            position += 4
            break
        selector, related, third = struct.unpack_from('<III', data, position)
        ordinal = selector & 0xffff if selector & 0x80000000 else None
        symbol = None
        name_offset = None
        encoded_name = None
        if ordinal is None:
            symbol, name_offset, encoded_name = decoded(selector)
        local_match = local.get(ordinal) if ordinal is not None else None
        if symbol is not None:
            local_match = next((entry for entry in local.values() if any(item['name'] == symbol for item in entry['names'])), None)
        record = {'dll': name, 'record_file_offset': position, 'duplicate_record_offset': first+position-second,
                  'record_bytes': data[position:position+12].hex(), 'selector_u32': hex(selector),
                  'ordinal': ordinal, 'decoded_name': symbol, 'name_file_offset': name_offset,
                  'encoded_name_hex': encoded_name, 'related_rva': hex(related),
                  'related_mapping': mapping(related), 'third_word_u32': hex(third),
                  'local_export_match': local_match,
                  'qualification': 'Metadata association. Consumer, field operations and runtime invocation remain unverified.'}
        group['records'].append(record)
        records.append(record)
        position += 12
    groups.append(group)
assert position == second+length
result = {'evidence_id': 'CORE10B-API-METADATA', 'source': str(SOURCE), 'sha256': EXPECTED,
          'duplicate_table': {'first_offset': first, 'second_offset': second, 'bytes': length,
                              'sha256': hashlib.sha256(data[second:second+length]).hexdigest(), 'byte_equal': True,
                              'maximal_contiguous_equal_region_at_these_offsets': True},
          'schema': 'u32 encoded DLL-name RVA; repeated 12-byte records (name RVA or high-bit ordinal selector, related RVA, unresolved u32); zero u32 ends module.',
          'groups': groups, 'module_count': len(groups), 'record_count': len(records),
          'named_records': sum(item['ordinal'] is None for item in records),
          'ordinal_records': sum(item['ordinal'] is not None for item in records),
          'matched_local_exports': sum(item['local_export_match'] is not None for item in records),
          'related_sections': dict(Counter(item['related_mapping']['section'] for item in records)),
          'related_raw_backed_records': sum(item['related_mapping']['file_offset'] is not None for item in records)}
(OUT/'api-metadata.json').write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
with (OUT/'api-metadata-index.csv').open('w', encoding='utf-8-sig', newline='') as stream:
    writer = csv.writer(stream)
    writer.writerow(['dll', 'decoded_name', 'ordinal', 'local_ordinal_names', 'record_file_offset', 'duplicate_record_offset',
                     'name_file_offset', 'related_rva', 'related_va', 'related_section', 'related_file_offset', 'third_word', 'evidence_id'])
    for record in records:
        match = record['local_export_match']
        writer.writerow([record['dll'], record['decoded_name'], record['ordinal'],
                         '|'.join(item['name'] for item in match['names']) if match else '',
                         record['record_file_offset'], record['duplicate_record_offset'], record['name_file_offset'],
                         record['related_rva'], record['related_mapping']['va'], record['related_mapping']['section'],
                         record['related_mapping']['file_offset'], record['third_word_u32'], 'CORE10B-API-METADATA'])
print(json.dumps({key: value for key,value in result.items() if key not in ['groups', 'schema']}, indent=2))
print(json.dumps([record for record in records if record['decoded_name'] == 'GetPrivateProfileStringA'], indent=2))
