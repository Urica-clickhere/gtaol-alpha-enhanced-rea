"""Read-only byte-level reference candidates. Never executes the input samples."""
import csv
import hashlib
import json
import re
import struct
from pathlib import Path

ROOT = Path(r'C:\Users\cwy66\Documents\Alpha_RE_Analysis')
PREVIOUS = ROOT / 'core-static-20261109'
OUT = Path(__file__).resolve().parent / 'core-static-20261110'


def sections(data):
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    count = struct.unpack_from('<H', data, pe + 6)[0]
    optional_size = struct.unpack_from('<H', data, pe + 20)[0]
    base = struct.unpack_from('<Q', data, pe + 48)[0]
    result = []
    for index in range(count):
        pos = pe + 24 + optional_size + 40 * index
        virtual_size, rva, size, offset = struct.unpack_from('<IIII', data, pos + 8)
        result.append({'name': data[pos:pos+8].rstrip(b'\0').decode('ascii', 'replace'),
                       'va': base+rva, 'size': size, 'offset': offset, 'virtual_size': virtual_size})
    return base, result


def addresses_from_listing(path):
    result = []
    for line in path.read_text(encoding='utf-8').splitlines():
        match = re.match(r'^([0-9a-f]+) file=\d+ bytes=([0-9a-f]+) ', line)
        if match:
            address = int(match[1], 16)
            result.append((address, address+len(bytes.fromhex(match[2]))))
    return result


def inspect(label, source, expected, listing, entry):
    data = source.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != expected:
        raise ValueError('Sample identity changed')
    base, blocks = sections(data)
    ranges = addresses_from_listing(PREVIOUS/listing)
    lower = min(start for start, end in ranges)
    upper = max(end for start, end in ranges)
    starts = {start for start, end in ranges}
    branches = []
    # Candidate opcode bytes can lie inside data or another instruction.
    for block in blocks:
        first = block['offset']
        last = min(first+block['size'], len(data))
        for match in re.finditer(b'[\xe8\xe9]', data[first:last]):
            offset = first+match.start()
            if offset+5 > last:
                continue
            address = block['va']+offset-first
            target = address+5+struct.unpack_from('<i', data, offset+1)[0]
            if lower <= target < upper and not lower <= address < upper:
                branches.append({'source_va': hex(address), 'file_offset': offset,
                                 'bytes': data[offset:offset+5].hex(), 'target_va': hex(target),
                                 'target_is_instruction_start': target in starts,
                                 'target_is_entry': target == entry, 'section': block['name'],
                                 'classification': 'Unvalidated opcode candidate'})
    references = []
    for kind, encoded in [('entry-VA64', struct.pack('<Q', entry)),
                          ('entry-RVA32', struct.pack('<I', entry-base))]:
        for match in re.finditer(re.escape(encoded), data):
            offset = match.start()
            references.append({'kind': kind, 'file_offset': offset, 'bytes': encoded.hex()})
    # RIP-relative LEA/MOV patterns with optional REX. Candidate boundaries remain unvalidated.
    rip = []
    for block in blocks:
        first = block['offset']
        last = min(first+block['size'], len(data))
        pattern = rb'[\x48-\x4f][\x8d\x8b][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]'
        for match in re.finditer(pattern, data[first:last]):
            offset = first+match.start()
            if offset+7 > last:
                continue
            address = block['va']+offset-first
            target = address+7+struct.unpack_from('<i', data, offset+3)[0]
            if lower <= target < upper and not lower <= address < upper:
                rip.append({'source_va': hex(address), 'file_offset': offset,
                            'bytes': data[offset:offset+7].hex(), 'target_va': hex(target),
                            'target_is_instruction_start': target in starts,
                            'classification': 'Unvalidated RIP-relative candidate'})
    result = {'evidence_id': 'CORE10-REFERENCES-'+label.upper(), 'source': str(source),
              'sha256': digest, 'entry': hex(entry), 'body_envelope': [hex(lower), hex(upper)],
              'scope': 'All raw sections for E8/E9 rel32 and REX+8D/8B RIP-relative forms. Whole file for literal entry VA64/RVA32. Byte candidates require instruction-boundary validation. Indirect/computed targets are not covered.',
              'branches': branches, 'literal_references': references, 'rip_relative_candidates': rip}
    (OUT/(label+'-references.json')).write_text(json.dumps(result, indent=2)+'\n', encoding='utf-8')
    print(json.dumps({'sample': label, 'branches': branches, 'literal_references': references, 'rip': rip}))


OUT.mkdir(exist_ok=True)
inspect('project', ROOT/'dll-20261107/evidence/imported-Alpha_Enhanced.dll',
        '5d9de092fc9b482c138fcfffd7406db3270f905ed7d293627a27d096bef27903',
        'decoder-body.txt', 0x1846b059c)
inspect('current', Path(r'C:\Alpha_Enhanced\Alpha_Enhanced.dll'),
        '8e3563c7473aa332bad14353ef5ea0b45cd3690913db3b2223b787ba557844ef',
        'current-decoder-body.txt', 0x184a38b0c)
for label, entry in [('compare', 0x184a3a0ed), ('pattern', 0x184a39f5a)]:
    inspect(label, Path(r'C:\Alpha_Enhanced\Alpha_Enhanced.dll'),
            '8e3563c7473aa332bad14353ef5ea0b45cd3690913db3b2223b787ba557844ef',
            OUT/(f'{entry:x}-body.txt'), entry)
