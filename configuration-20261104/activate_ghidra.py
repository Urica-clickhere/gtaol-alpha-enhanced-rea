from pathlib import Path
from datetime import datetime
import hashlib
import json
import tomllib

config = Path(r'C:\Users\cwy66\.codex\config.toml')
output = Path(r'C:\Users\cwy66\Documents\Alpha_RE_Analysis\configuration-20261104')
old_path = r'C:\Users\cwy66\Downloads\ghidra_12.2_PUBLIC_20261016\ghidra_12.2_PUBLIC'
new_path = r'C:\Users\cwy66\Tools\REA\ghidra_12.1.4_PUBLIC'
assert (Path(new_path) / 'support/analyzeHeadless.bat').is_file()
original = config.read_bytes()
text = original.decode('utf-8-sig')
parsed = tomllib.loads(text)
assert parsed['mcp_servers']['rea']['env']['GHIDRA_INSTALL_DIR'] == old_path
old_line = "GHIDRA_INSTALL_DIR = '" + old_path + "'"
assert text.count(old_line) == 1
updated = text.replace(old_line, "GHIDRA_INSTALL_DIR = '" + new_path + "'")
expected = tomllib.loads(text)
expected['mcp_servers']['rea']['env']['GHIDRA_INSTALL_DIR'] = new_path
assert tomllib.loads(updated) == expected
backup = config.with_name('config.toml.rea-compatible-backup-' + datetime.now().strftime('%Y%m%d-%H%M%S'))
backup.write_bytes(original)
config.write_bytes(updated.encode('utf-8'))
assert tomllib.loads(config.read_text(encoding='utf-8')) == expected
result = {'evidence_id': 'REA-COMPATIBLE-CONFIG', 'config': str(config), 'backup': str(backup),
          'before_sha256': hashlib.sha256(original).hexdigest(),
          'after_sha256': hashlib.sha256(config.read_bytes()).hexdigest(),
          'env': expected['mcp_servers']['rea']['env'], 'other_values_verified_unchanged': True}
(output / 'compatible-config-change.json').write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
print(json.dumps(result, ensure_ascii=False))
