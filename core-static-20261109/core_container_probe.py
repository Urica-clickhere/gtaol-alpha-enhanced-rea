"""Bounded static container decoding. Does not load or execute target code."""
import collections
import hashlib
import json
import lzma
import math
import re
import struct
from pathlib import Path

ROOT = Path(r'C:\Users\cwy66\Documents\Alpha_RE_Analysis')
OUT = ROOT / 'core-static-20261109'
TARGETS = [
    ('project-dll', ROOT/'dll-20261107/evidence/imported-Alpha_Enhanced.dll', '5d9de092fc9b482c138fcfffd7406db3270f905ed7d293627a27d096bef27903'),
    ('current-dll', Path(r'C:\Alpha_Enhanced\Alpha_Enhanced.dll'), '8e3563c7473aa332bad14353ef5ea0b45cd3690913db3b2223b787ba557844ef'),
]


def entropy(data):
    return -sum((count/len(data))*math.log2(count/len(data)) for count in collections.Counter(data).values()) if data else 0


def main():
    results = []
    dictionaries = sorted({1 << shift for shift in range(12, 27)} | {3 << shift for shift in range(11, 25)})
    for label, path, expected in TARGETS:
        data = path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        assert digest == expected, 'Target content changed: '+str(path)
        candidates = {}
        for dictionary in dictionaries:
            needle = struct.pack('<I', dictionary)
            for match in re.finditer(re.escape(needle), data):
                start = match.start()-1
                if start < 0 or start+13 > len(data):
                    continue
                prop = data[start]
                lc, lp, pb = prop % 9, (prop//9) % 5, prop//45
                if prop >= 225 or lc+lp > 4:
                    continue
                size = int.from_bytes(data[start+5:start+13], 'little')
                if size == 0xffffffffffffffff or 0 < size <= 128*1024*1024:
                    candidates[(start, 'alone')] = {'offset': start, 'format': 'alone', 'properties': prop, 'dictionary': dictionary, 'declared_size': size}
                if data[start+5] == 0:
                    candidates[(start, 'raw-after-properties')] = {'offset': start, 'format': 'raw-after-properties', 'properties': prop, 'dictionary': dictionary, 'lc': lc, 'lp': lp, 'pb': pb}
        for match in re.finditer(re.escape(b'\xfd7zXZ\0'), data):
            candidates[(match.start(), 'xz')] = {'offset': match.start(), 'format': 'xz'}
        ordered = sorted(candidates.values(), key=lambda value: (value['offset'], value['format']))
        attempts = []
        for candidate in ordered[:128]:
            attempt = dict(candidate)
            try:
                start = candidate['offset']
                if candidate['format'] == 'raw-after-properties':
                    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[{
                        'id': lzma.FILTER_LZMA1, 'dict_size': candidate['dictionary'],
                        'lc': candidate['lc'], 'lp': candidate['lp'], 'pb': candidate['pb'],
                    }])
                    start += 5
                else:
                    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE if candidate['format'] == 'alone' else lzma.FORMAT_XZ, memlimit=128*1024*1024)
                decoded = decoder.decompress(data[start:start+8*1024*1024], max_length=4*1024*1024)
                attempt.update({'output_bytes': len(decoded), 'eof': decoder.eof, 'output_sha256': hashlib.sha256(decoded).hexdigest(),
                                'prefix_hex': decoded[:64].hex(), 'output_entropy': entropy(decoded), 'needs_input': decoder.needs_input})
                if len(decoded) >= 1024:
                    filename = label+'-'+str(candidate['offset'])+'-'+candidate['format']+'.candidate.bin'
                    (OUT/filename).write_bytes(decoded)
                    attempt['candidate_file'] = filename
            except (lzma.LZMAError, ValueError) as error:
                attempt['error'] = str(error)
            attempts.append(attempt)
        windows = [{'offset': start, 'bytes': len(data[start:start+65536]), 'entropy': entropy(data[start:start+65536])}
                   for start in range(0, len(data), 65536)]
        result = {'evidence_id': 'CORE9-CONTAINER-'+label.upper(), 'source': str(path), 'sha256': digest,
                  'candidate_count': len(ordered), 'candidate_limit': 128, 'attempts': attempts,
                  'dictionary_sizes': dictionaries, 'entropy_window_bytes': 65536, 'entropy_windows': windows,
                  'limits': {'input_per_candidate': 8*1024*1024, 'output_per_candidate': 4*1024*1024, 'decoder_memory_limit': 128*1024*1024},
                  'scope': 'Standard LZMA-alone, properties-prefixed raw LZMA1 and XZ candidates only. Custom containers or transformed headers remain outside this check.'}
        (OUT/(label+'-container-probe-complete.json')).write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
        peb = []
        for match in re.finditer(rb'\x65[\x48\x4c]\x8b[\x04\x0c\x14\x1c\x24\x2c\x34\x3c]\x25\x60\x00\x00\x00', data):
            peb.append({'file_offset': match.start(), 'bytes': match.group().hex()})
        source_names = {}
        for name in ['main.cpp', 'Menu.cpp', 'Auth', 'PatternScanner.cpp', 'Alpha_Enhanced.log']:
            source_names[name] = [match.start() for match in re.finditer(re.escape(name.encode()), data)]
        (OUT/(label+'-code-anchors.json')).write_text(json.dumps({'evidence_id': 'CORE9-CODE-ANCHORS-'+label.upper(),
            'sha256': digest, 'gs_absolute_60_reads': peb, 'literal_source_names': source_names,
            'scope': 'Selected exact instruction encodings and ASCII source labels; no complete PEB access search.'}, ensure_ascii=False, indent=2), encoding='utf-8')
        results.append({'target': label, 'sha256': digest, 'candidate_count': len(ordered), 'attempted': len(attempts),
                        'successful_decodes': [{key: value for key, value in attempt.items() if key in ['offset','format','output_bytes','eof','output_entropy','candidate_file']} for attempt in attempts if 'error' not in attempt],
                        'gs_reads': peb, 'source_name_hits': {key: value for key,value in source_names.items() if value}})
    print(json.dumps(results, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
