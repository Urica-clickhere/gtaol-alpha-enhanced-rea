from pathlib import Path
import hashlib
import json
import zipfile

output = Path(r'C:\Users\cwy66\Documents\Alpha_RE_Analysis\configuration-20261104')
archive = Path(r'C:\Users\cwy66\Downloads\ghidra_12.1.4_PUBLIC_20260921.zip')
destination = Path(r'C:\Users\cwy66\Tools\REA')
expected = 'ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db'
actual = hashlib.file_digest(archive.open('rb'), 'sha256').hexdigest()
assert actual == expected, (actual, expected)
assert archive.stat().st_size == 569649598
with zipfile.ZipFile(archive) as package:
    names = package.namelist()
    roots = {Path(name).parts[0] for name in names}
    assert roots == {'ghidra_12.1.4_PUBLIC'}, roots
    installation = destination / 'ghidra_12.1.4_PUBLIC'
    assert not installation.exists(), 'Refuse to overwrite existing installation'
    for name in names:
        resolved = (destination / name).resolve()
        assert resolved.is_relative_to(destination.resolve()), name
    package.extractall(destination)
result = {'evidence_id': 'REA-GHIDRA-INSTALL', 'source': 'https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.1.4_build',
          'archive': str(archive), 'sha256': actual, 'expected_sha256': expected,
          'installation': str(installation), 'entries': len(names)}
(output / 'installation.json').write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
print(json.dumps(result, ensure_ascii=False))
