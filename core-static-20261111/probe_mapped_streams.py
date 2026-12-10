"""Bounded LZMA decoding of six metadata-selected raw streams. No target execution."""
import hashlib
import json
import lzma
import struct
from pathlib import Path

OUT = Path(__file__).resolve().parent/'core-static-20261111'
OUT.mkdir(exist_ok=True)
data = Path(r'C:\Alpha_Enhanced\Alpha_Enhanced.dll').read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == '8e3563c7473aa332bad14353ef5ea0b45cd3690913db3b2223b787ba557844ef'
sections = [('.text', 15262784), ('.rdata', 20542664), ('.data', 2718828),
            ('.pdata', 304092), ('.fptable', 256), ('.y$@', 16049766)]
results = []
for index, (name, expected_size) in enumerate(sections):
    aligned_extent = (expected_size+4095)//4096*4096
    record = 15859+8*index
    source, destination = struct.unpack_from('<II', data, record)
    offset = source-0x345c000+0x800
    item = {'section': name, 'record_offset': record, 'record_bytes': data[record:record+8].hex(),
            'source_rva': hex(source), 'source_file_offset': offset, 'destination_rva': hex(destination),
            'declared_virtual_size': expected_size,
            'filter': {'id': 'FILTER_LZMA1', 'dict_size': 67108864, 'lc': 3, 'lp': 0, 'pb': 2},
            'aligned_section_extent': aligned_extent,
            'output_limit': aligned_extent+1, 'input_limit': len(data)-offset}
    try:
        decoder = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[
            {'id': lzma.FILTER_LZMA1, 'dict_size': 67108864, 'lc': 3, 'lp': 0, 'pb': 2}])
        decoded = decoder.decompress(data[offset:], max_length=aligned_extent+1)
        item.update({'output_bytes': len(decoded), 'eof': decoder.eof, 'needs_input': decoder.needs_input,
                     'output_sha256': hashlib.sha256(decoded).hexdigest(), 'first_64_hex': decoded[:64].hex(),
                     'consumed_input_bytes': len(data)-offset-len(decoder.unused_data) if decoder.eof else None})
        if decoder.eof and len(decoded) <= aligned_extent:
            path = OUT/('unpacked-'+name.lstrip('.')+'.bin')
            path.write_bytes(decoded)
            item['saved_artifact'] = path.name
            item['status'] = 'End marker reached within page-aligned section extent; later loader transformations remain unverified'
        else:
            item['status'] = 'Incomplete or size mismatch; output not promoted'
    except lzma.LZMAError as error:
        item['status'] = 'Decode failed'
        item['error'] = str(error)
    results.append(item)
    print(json.dumps(item), flush=True)
(OUT/'mapped-stream-probe.json').write_text(json.dumps({'evidence_id': 'CORE11-MAPPED-STREAMS', 'source_sha256': digest,
    'method': 'Independent Python liblzma raw LZMA1 decoder; target instructions never run; candidates selected from contiguous RVA pairs at file offset 15859.',
    'results': results}, indent=2)+'\n', encoding='utf-8')
