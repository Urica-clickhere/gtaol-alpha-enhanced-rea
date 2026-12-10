from pathlib import Path
from datetime import datetime
import hashlib
import json
import re
import tomllib

config = Path(r'C:\Users\cwy66\.codex\config.toml')
output = Path(r'C:\Users\cwy66\Documents\Alpha_RE_Analysis\configuration-20261104')
original = config.read_bytes()
parsed = tomllib.loads(original.decode('utf-8-sig'))
assert parsed['mcp_servers']['rea']['args'] == ['/d', '/c', 'npx', '-y', 'rea-agents@6.8.0', 'mcp']
assert 'env' not in parsed['mcp_servers']['rea'], 'Existing env requires a selective merge'
addition = r'''[mcp_servers.rea.env]
GHIDRA_INSTALL_DIR = 'C:\Users\cwy66\Downloads\ghidra_12.2_PUBLIC_20261016\ghidra_12.2_PUBLIC'
JAVA_HOME = 'C:\Program Files\Eclipse Adoptium\jdk-25.0.5.8-hotspot'

'''
text = original.decode('utf-8-sig')
anchor = '[mcp_servers.rea.tools.binary_session]'
assert text.count(anchor) == 1
updated = text.replace(anchor, addition + anchor)
after = tomllib.loads(updated)
expected = parsed.copy()
expected['mcp_servers'] = dict(parsed['mcp_servers'])
expected['mcp_servers']['rea'] = dict(parsed['mcp_servers']['rea'])
expected['mcp_servers']['rea']['env'] = {
    'GHIDRA_INSTALL_DIR': r'C:\Users\cwy66\Downloads\ghidra_12.2_PUBLIC_20261016\ghidra_12.2_PUBLIC',
    'JAVA_HOME': r'C:\Program Files\Eclipse Adoptium\jdk-25.0.5.8-hotspot'}
assert after == expected
backup = config.with_name('config.toml.rea-backup-' + datetime.now().strftime('%Y%m%d-%H%M%S'))
backup.write_bytes(original)
config.write_bytes(updated.encode('utf-8'))
assert tomllib.loads(config.read_text(encoding='utf-8')) == expected
result = {'evidence_id': 'REA-CONFIG-CHANGE', 'config': str(config), 'backup': str(backup),
          'before_sha256': hashlib.sha256(original).hexdigest(),
          'after_sha256': hashlib.sha256(config.read_bytes()).hexdigest(),
          'added_env': after['mcp_servers']['rea']['env'], 'other_values_verified_unchanged': True}
(output / 'config-change.json').write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
print(json.dumps(result, ensure_ascii=False))
