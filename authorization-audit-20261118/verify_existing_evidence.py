"""Read existing evidence as data; never import or execute target/archived scripts."""
import csv
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(r'C:\Users\cwy66\Documents\Alpha_RE_Analysis')
OUT = Path(__file__).resolve().parent
SAMPLE = Path(r'C:\Alpha_Enhanced\Alpha_Enhanced.dll')
EXPECTED = '8e3563c7473aa332bad14353ef5ea0b45cd3690913db3b2223b787ba557844ef'

def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()

result = {'evidence_id': 'ALPHA-AUDIT18-REVALIDATION',
          'utc': datetime.now(timezone.utc).isoformat(),
          'scope': 'Archive integrity and selected recorded claims, not authorization behavior or execution',
          'sample': {'path': str(SAMPLE), 'sha256': sha(SAMPLE)}, 'bundles': []}
result['sample']['matches_expected'] = result['sample']['sha256'] == EXPECTED
for name in ('dll-response-20261111', 'dll-network-20261112', 'dll-response-20261114g'):
    folder = ROOT / name
    manifest = folder / 'artifact-hashes.json'
    data = json.loads(manifest.read_text(encoding='utf-8-sig'))
    rows = []
    entries = data if isinstance(data, list) else data['files']
    for item in entries:
        path = (folder / item['path']).resolve()
        if not path.is_relative_to(folder.resolve()):
            raise ValueError('Manifest path leaves bundle')
        digest = sha(path)
        size = path.stat().st_size
        rows.append({'path': item['path'], 'sha256': digest, 'bytes': size,
                     'match': digest == item['sha256'] and size == item['bytes']})
    result['bundles'].append({'path': str(folder), 'manifest_sha256': sha(manifest),
                              'manifest_evidence_id': data.get('evidence_id') if isinstance(data, dict) else None,
                              'files_checked': len(rows), 'all_match': all(r['match'] for r in rows),
                              'files': rows})

with (ROOT / 'dll-network-20261112/network-symbol-index.csv').open(encoding='utf-8-sig', newline='') as stream:
    network = list(csv.DictReader(stream))
result['recorded_network_claims'] = {
    'rows': len(network),
    'actual_api_call_verified_true': sum(r['actual_api_call_verified'].lower() == 'true' for r in network),
    'actual_api_call_verified_false': sum(r['actual_api_call_verified'].lower() == 'false' for r in network),
    'meaning': 'Recorded flags only; this does not prove calls are absent at runtime.'}

endpoint = json.loads((ROOT / 'dll-response-20261111/endpoint-references.json').read_text(encoding='utf-8-sig'))
ip = next(r for r in endpoint['strings'] if r['value'] == '111.170.163.192')
rdata = ROOT / 'core-static-20261111' / ip['artifact']
with rdata.open('rb') as stream:
    stream.seek(int(ip['artifact_offset'], 16))
    observed = stream.read(len(ip['value']))
result['ip_literal'] = {'source_evidence_id': endpoint['evidence_id'],
                        'artifact': str(rdata), 'decoded_file_offset': ip['artifact_offset'],
                        'bytes_match': observed == ip['value'].encode('ascii'),
                        'original_compressed_stream_offset': ip['compressed_stream_file_offset'],
                        'original_exact_file_offset': None,
                        'limitation': 'A literal does not establish destination use, protocol, server ownership, or authentication semantics.'}
result['passed'] = (result['sample']['matches_expected'] and
                    all(b['all_match'] for b in result['bundles']) and result['ip_literal']['bytes_match'])
(OUT / 'evidence-verification.json').write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
print(json.dumps({'passed': result['passed'], 'files_checked': sum(b['files_checked'] for b in result['bundles']),
                  'network_claims': result['recorded_network_claims'], 'output': str(OUT)}, ensure_ascii=False))
raise SystemExit(0 if result['passed'] else 1)
