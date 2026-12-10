"""Read-only configuration and binary anchors. Never launch the target or send requests."""
import hashlib
import json
import re
import struct
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(r'C:\Users\cwy66\Documents\Alpha_RE_Analysis')
OUT = ROOT / 'auth-config-20261108'
APP = Path(r'C:\Alpha_Enhanced')
TARGETS = [
    ('launcher-20261007', Path(r'C:\Users\cwy66\Downloads\Alpha(增强版)2026.10.7启动器.exe')),
    ('launcher-20260923', Path(r'C:\Users\cwy66\Downloads\Alpha(增强版)2026.9.23启动器.exe')),
    ('dll-current', APP / 'Alpha_Enhanced.dll'),
    ('dll-project', ROOT / 'dll-20261107/evidence/imported-Alpha_Enhanced.dll'),
]
TERMS = [
    'auth.ini', 'Auth.ini', 'AUTH.INI', '[Auth]', 'Auth', 'username', 'password',
    'GetPrivateProfileStringA', 'GetPrivateProfileStringW',
    'WritePrivateProfileStringA', 'WritePrivateProfileStringW',
    'GetPrivateProfileIntA', 'GetPrivateProfileIntW',
    'GetPrivateProfileSectionA', 'GetPrivateProfileSectionW',
    'WritePrivateProfileSectionA', 'WritePrivateProfileSectionW',
    'Alpha_Enhanced', 'Alpha_Enhanced.log', 'CreateFileA', 'CreateFileW',
    'ReadFile', 'WriteFile', 'fopen', 'fopen_s', '_wfopen',
]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def save(name, value):
    (OUT / name).write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


def decode(data):
    if data.startswith((b'\xff\xfe', b'\xfe\xff')):
        return data.decode('utf-16'), 'utf-16'
    for encoding in ['utf-8-sig', 'gb18030']:
        try:
            return data.decode(encoding), encoding
        except UnicodeDecodeError:
            pass
    return data.decode('utf-8', errors='replace'), 'utf-8-replacement'


def pe_mapping(data, offset):
    header = struct.unpack_from('<I', data, 0x3c)[0]
    assert data[header:header+4] == b'PE\0\0'
    count = struct.unpack_from('<H', data, header+6)[0]
    optional = header+24
    optional_size = struct.unpack_from('<H', data, header+20)[0]
    magic = struct.unpack_from('<H', data, optional)[0]
    image_base = struct.unpack_from('<Q' if magic == 0x20b else '<I', data, optional+(24 if magic == 0x20b else 28))[0]
    for index in range(count):
        start = optional+optional_size+index*40
        virtual_size, rva, size, raw = struct.unpack_from('<IIII', data, start+8)
        if size and raw <= offset < raw+size:
            return {'section': data[start:start+8].rstrip(b'\0').decode('ascii', errors='replace'),
                    'va': hex(image_base+rva+offset-raw), 'rva': hex(rva+offset-raw)}
    return {'section': None, 'va': None, 'rva': None}


def main():
    OUT.mkdir(exist_ok=True)
    config_raw = (APP / 'auth.ini').read_bytes()
    config, config_encoding = decode(config_raw)
    fields = []
    secrets = []
    section = ''
    byte_offset = 0
    for number, raw_line in enumerate(config_raw.splitlines(keepends=True), 1):
        line = raw_line.decode(config_encoding).strip()
        section_match = re.fullmatch(r'\[([^\]]+)\]', line)
        if section_match:
            section = section_match[1]
        elif '=' in line:
            key, value = line.split('=', 1)
            key, value = key.strip(), value.strip()
            entry = {'line': number, 'file_offset': byte_offset, 'section': section, 'key': key,
                     'value_characters': len(value), 'value': '<redacted>'}
            if key.lower() == 'ver':
                entry['value'] = value
            elif value:
                secrets.append(value)
            fields.append(entry)
        byte_offset += len(raw_line)
    save('config-schema.json', {'evidence_id': 'AUTH8-CONFIG-001', 'source': str(APP/'auth.ini'),
                              'sha256': sha(config_raw), 'bytes': len(config_raw),
                              'encoding': config_encoding, 'fields': fields,
                              'scope': 'Field names and syntax. Values for credentials redacted. Reader/writer unknown.'})

    log_raw = (APP/'Alpha_Enhanced.log').read_bytes()
    log, log_encoding = decode(log_raw)
    lines = []
    offset = 0
    for number, raw_line in enumerate(log_raw.splitlines(keepends=True), 1):
        text = raw_line.decode(log_encoding, errors='replace').rstrip('\r\n')
        for secret in secrets:
            text = text.replace(secret, '<redacted-config-value>')
        text = re.sub(r'(?i)((?:password|passwd|token|authorization|secret|username|account|账号|密码)\s*[=:]\s*)[^\s,;]+', r'\1<redacted>', text)
        text = re.sub(r'(?i)(Bearer\s+)\S+', r'\1<redacted>', text)
        text = re.sub(r'([?&][A-Za-z0-9_]+)=([^\s&#]+)', r'\1=<redacted>', text)
        text = re.sub(r'(?<![A-Za-z0-9])[a-fA-F0-9]{24,}(?![A-Za-z0-9])', '<redacted-long-hex>', text)
        lines.append({'line': number, 'file_offset': offset, 'text': text})
        offset += len(raw_line)
    save('log-redacted.json', {'evidence_id': 'AUTH8-LOG-001', 'source': str(APP/'Alpha_Enhanced.log'),
                             'sha256': sha(log_raw), 'bytes': len(log_raw), 'encoding': log_encoding,
                             'scope': 'Previously existing log. No execution performed. Producer and version require attribution.', 'lines': lines})

    retained = json.loads((ROOT/'authentication-followup-20261104/anchor-search.json').read_text(encoding='utf-8'))
    cache = {(item['term'], item['encoding']): item for item in retained['queries']}
    results = []
    for label, path in TARGETS:
        data = path.read_bytes()
        digest = sha(data)
        queries, hits = [], []
        for term in TERMS:
            for encoding in ['utf-8', 'utf-16le']:
                cached = cache.get((term, encoding)) if digest == retained['sha256'] else None
                needle = term.encode(encoding)
                if cached is not None:
                    offsets = cached['offsets']
                else:
                    offsets = [match.start() for match in re.finditer(re.escape(needle), data)]
                queries.append({'term': term, 'encoding': encoding, 'offsets': offsets,
                                'reused': cached is not None})
                for position in offsets:
                    hits.append({'term': term, 'encoding': encoding, 'file_offset': position,
                                 'literal_hex': needle.hex(), **pe_mapping(data, position)})
        record = {'evidence_id': 'AUTH8-ANCHORS-'+label.upper(), 'source': str(path), 'sha256': digest,
                  'bytes': len(data), 'queries': queries, 'hits': hits,
                  'scope': 'Exact literal byte searches only; presence does not prove use, absence does not exclude transformed strings.'}
        save(label+'-anchors.json', record)
        results.append({'target': label, 'sha256': digest, 'bytes': len(data), 'hits': hits,
                        'reused_queries': sum(item['reused'] for item in queries)})
    save('summary.json', {'created_utc': datetime.now(timezone.utc).isoformat(), 'targets': results,
                         'configuration_fields': [field['key'] for field in fields], 'log_lines': len(lines)})
    assert (APP/'auth.ini').read_bytes() == config_raw
    assert (APP/'Alpha_Enhanced.log').read_bytes() == log_raw
    print(json.dumps({'targets': results, 'configuration_fields': [field['key'] for field in fields], 'log_lines': len(lines)}, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
