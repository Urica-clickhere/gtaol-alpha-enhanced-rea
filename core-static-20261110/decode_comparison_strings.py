"""Decode file-byte candidates using the verified comparison function's transform."""
import hashlib
import json
import re
from pathlib import Path

OUT = Path(__file__).resolve().parent / 'core-static-20261110'
SOURCE = Path(r'C:\Alpha_Enhanced\Alpha_Enhanced.dll')
data = SOURCE.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == '8e3563c7473aa332bad14353ef5ea0b45cd3690913db3b2223b787ba557844ef'


def mask(index):
    shift = index & 31
    constant = 0x9a16bf2f
    rotated = ((constant << shift) | (constant >> ((32-shift) & 31))) & 0xffffffff
    return (rotated+index) & 255


keys = bytes(mask(index) for index in range(512))
classes = [b'['+re.escape(bytes(sorted(value ^ keys[index] for value in range(32, 127))))+b']'
           for index in range(8)]
pattern = re.compile(b'(?=('+b''.join(classes)+b'))')
candidates = []
for match in pattern.finditer(data):
    start = match.start()
    decoded = bytearray()
    for index, value in enumerate(data[start:start+512]):
        value ^= keys[index]
        if value == 0:
            if len(decoded) >= 8:
                candidates.append({'file_offset': start, 'encoded_hex': data[start:start+index+1].hex(),
                                   'decoded_ascii': decoded.decode('ascii'),
                                   'classification': 'Transform-compatible candidate; no confirmed code reference'})
            break
        if not 32 <= value < 127:
            break
        decoded.append(value)

known = ['kernel32.dll', 'ntdll.dll', 'GetProcAddress', 'LoadLibraryA', 'LoadLibraryW',
         'VirtualAlloc', 'VirtualProtect', 'Alpha', 'Auth', 'login', 'password', 'token',
         'https://', 'http://', 'main.cpp', 'Menu.cpp', 'auth.ini', 'GetPrivateProfileStringA']
anchors = []
for term in known:
    encoded = bytes(value ^ keys[index] for index, value in enumerate(term.encode('ascii')))
    offsets = [match.start() for match in re.finditer(re.escape(encoded), data)]
    anchors.append({'plaintext_prefix': term, 'encoded_hex': encoded.hex(), 'offsets': offsets})
result = {'evidence_id': 'CORE10-XOR-STRINGS', 'source': str(SOURCE), 'sha256': digest,
          'transform_origin': {'va': '0x184a3a0ed', 'file_offset': 22931693,
                               'formula': 'plain[i] = encoded[i] XOR ((ROL32(0x9a16bf2f, i & 31) + i) & 255)'},
          'scope': 'All file offsets, at least 8 printable ASCII bytes followed by decoded NUL, maximum 512 bytes. Independent known-prefix search. Candidates do not prove runtime usage.',
          'candidate_count': len(candidates), 'candidates': candidates, 'known_prefix_search': anchors}
(OUT/'decoded-string-candidates.json').write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
print(json.dumps({'candidate_count': len(candidates), 'long_candidates': [x for x in candidates if len(x['decoded_ascii'])>=12], 'known_matches': [x for x in anchors if x['offsets']]}, ensure_ascii=False, indent=2))
