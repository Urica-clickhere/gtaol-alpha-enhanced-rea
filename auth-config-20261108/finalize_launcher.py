import hashlib
import json
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path

SCRATCH = Path(__file__).resolve().parent
ROOT = Path(r'C:\Users\cwy66\Documents\Alpha_RE_Analysis')
AUTH = ROOT / 'auth-config-20261108'
BUILD = SCRATCH / 'launcher-reconstruction'
DEST = ROOT / 'launcher-reconstruction-20261109'


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def load(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


def main():
    for name in ['src', 'verification']:
        (DEST / name).mkdir(parents=True, exist_ok=True)
    assert load(BUILD / 'self-test.json')['status'] == 'passed'
    assert load(BUILD / 'startup-test.json')['status'] == 'passed'
    assert load(BUILD / 'source-preservation.json')['source_config_unchanged']
    shutil.copy2(BUILD / 'AlphaLauncher.exe', DEST / 'AlphaLauncher.exe')
    shutil.copy2(BUILD / 'AlphaLauncher.cs', DEST / 'src/AlphaLauncher.cs')
    shutil.copy2(BUILD / 'build.ps1', DEST / 'build.ps1')
    for name in ['self-test.json', 'startup-test.json', 'source-preservation.json', 'render-test.png', 'render-test-1.png', 'render-test-2.png']:
        shutil.copy2(BUILD / name, DEST / 'verification' / name)
    for name in ['auth8-launcher-20261007-imports.json', 'auth8-launcher-20260923-imports.json']:
        shutil.copy2(SCRATCH / name, AUTH / name)
    shutil.copytree(SCRATCH / 'auth-next-20261108', AUTH / 'decoder-review', dirs_exist_ok=True)
    shutil.copy2(Path(__file__), AUTH / Path(__file__).name)

    config = Path(r'C:\Alpha_Enhanced\auth.ini')
    log = Path(r'C:\Alpha_Enhanced\Alpha_Enhanced.log')
    schema = load(AUTH / 'config-schema.json')
    recorded_log = load(AUTH / 'log-redacted.json')
    current_config = config.read_bytes()
    current_log = log.read_bytes()
    values = {}
    for line in current_config.decode('utf-8-sig').splitlines():
        if '=' in line:
            key, value = line.split('=', 1)
            values[key.strip()] = value.strip()
    current_config_sha = hashlib.sha256(current_config).hexdigest()
    current_log_sha = hashlib.sha256(current_log).hexdigest()
    identities_match = current_config_sha == schema['sha256'] and current_log_sha == recorded_log['sha256']
    matches = []
    if values.get('username'):
        offset = 0
        for number, line in enumerate(current_log.splitlines(keepends=True), 1):
            if values['username'] in line.decode(recorded_log['encoding'], errors='replace'):
                matches.append({'line': number, 'file_offset': offset, 'relation': 'exact_username_value_match'})
            offset += len(line)
    write_json(AUTH / 'config-log-relation.json', {
        'evidence_id': 'AUTH8-CONFIG-LOG-RELATION', 'config_sha256': current_config_sha,
        'log_sha256': current_log_sha, 'previous_config_sha256': schema['sha256'],
        'previous_log_sha256': recorded_log['sha256'], 'current_files_match_snapshots': identities_match,
        'username_matches': matches, 'values_disclosed': False,
        'scope': 'Same value in config and historical log. Producer, transfer direction and authorization outcome remain unknown.',
    })

    (AUTH / 'findings.md').write_text('''# 配置追踪与可运行客户端

## 已证实事实

- 本地 `auth.ini` 包含 `[Auth]` 段及 `username`、`password`、`ver` 三个字段。字段行的文件偏移依次为 8、30、59，已观测 `ver` 值为 118。字段的业务语义仍需要调用参数证据。原始账号字段值在交付证据中隐藏。证据 `AUTH8-CONFIG-001`。[配置结构](config-schema.json)
- 两版启动器都导入 `KERNEL32!GetPrivateProfileStringA`。2026.10.7 样本中的名称 VA 为 `0x14365c928`、文件偏移 `4861736`，IAT VA 为 `0x1431b9020`、文件偏移 `1056`。2026.9.23 名称 VA 为 `0x14529f508`、文件偏移 `34654984`。证据 `AUTH8-ANCHORS-LAUNCHER-20261007`、`AUTH8-ANCHORS-LAUNCHER-20260923`、REA `ev_07fa2da330239264596582a6b1b468e66fc660015cc5cf42c74537874efc72fe`、`ev_e51daaed6d7b85b3ef8f596c0d9c9f74f91c11b3113cc75a1cdd065b4d21c6cb`。[新版本锚点](launcher-20261007-anchors.json) [旧版本锚点](launcher-20260923-anchors.json)
- 复用 Ghidra 中 702,051 条已定义指令的启动器工程，检查名称、IAT 和外部符号后，只得到 IAT 指向外部符号的 DATA 引用，指令支持的调用者数量为零。该结果覆盖现有 Listing 与所列锚点范围。证据 `AUTH8-GHIDRA-PROFILE`。[状态](profile-api-status.txt) [引用](profile-api-xrefs.csv)
- 2026-11-08 保存的日志包含配置读取、模块初始化和欢迎信息。2026-11-09 收尾时发现本地文件组合的摘要已发生变化，已重新对当前配置用户名和当前日志进行等值检查。匹配数、位置及新旧摘要见关联 JSON。该检查仅建立值的相同关系，传递方向和写入模块尚未确定。证据 `AUTH8-LOG-001`、`AUTH8-CONFIG-LOG-RELATION`。[历史脱敏日志](log-redacted.json) [当前关联检查](config-log-relation.json)

微软文档将 GetPrivateProfileStringA 定义为按段名、键名与文件名读取字符串的接口。因此需要在实际调用点恢复文件名、段名和键名参数，才能把这一导入与 auth.ini 联系起来。[微软接口文档](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getprivateprofilestringa)

## 推断和未知

启动器可能通过 INI 配置与组件共享账号信息，但 API 导入和相同用户名尚不足以确定读写者。账号校验端点、密码处理方式、响应字段、Token、授权状态变量与加载条件均未恢复。两版启动器和两份 DLL 的精确配对仍待核验。

解码候选的起点直接调用与指针搜索目前只关联到异常展开元数据。进一步限定核验应围绕参数保存槽和函数内部入口进行。压缩输入和输出映像尚未确定。证据 `AUTH8-DECODER-NEXT`。[Astra 后续路线](decoder-review/decoder-next.md)

## 手工重构客户端

已根据观测到的配置格式实现 C# 桌面客户端，提供配置读取、配置副本保存、组件摘要和脱敏日志查看。界面和外围功能由本轮手工实现。真实认证接口和组件加载实现仍未恢复，当前客户端授权状态显示“未验证”。

可运行文件与完整源码位于 `../launcher-reconstruction-20261109`。证据 `AUTH8-CLIENT-BUILD`、`AUTH8-CLIENT-TEST`。[使用说明](../launcher-reconstruction-20261109/README.md)

本轮目标 EXE/DLL 按静态输入处理。新客户端的执行验证覆盖示例数据自检、实际本地文件读取、GUI 消息循环和自动退出。原始 auth.ini 在客户端测试前后摘要一致。
''', encoding='utf-8')

    (DEST / 'README.md').write_text('''# Alpha Launcher 复现开发版

构建日期为 2026-11-09。本目录提供可以直接双击的 Windows x64 EXE、C# 源码和构建脚本。本机使用 .NET Framework 4.8.09221 完成编译和测试。

## 启动

双击 `AlphaLauncher.exe`。默认读取 `C:\\Alpha_Enhanced`，也可通过“选择目录”切换。

```powershell
.\\AlphaLauncher.exe --root "C:\\Alpha_Enhanced"
```

## 已实现

- 读取 `auth.ini` 中的账户、密码字段和 `ver`，密码输入框采用遮罩显示。
- 修改字段后保存独立配置副本，保留已有的其他段、未知字段和注释。副本使用 UTF-8 编码。
- 显示本地组件文件大小、修改时间与 SHA-256。
- 显示日志，隐藏配置中的账号值、密码值及常见令牌字段。超过 2 MiB 的日志显示末尾内容。
- 处理缺失文件、读取错误和保存失败，界面采用异步文件读取。

## 当前恢复范围

本客户端属于依据已观测格式手工实现的功能复现。原始开发者源码、符号和认证协议仍未恢复。账号服务端验证、授权状态更新、下载、安装、卸载及组件加载功能尚未实现。界面显示“授权状态 · 未验证”。

`ver` 的数值来自配置文件，其具体业务含义仍待确认。脱敏覆盖明确列出的字段和模式。配置副本包含用户填写的账户字段。

## 源码与构建

源码位于 `src/AlphaLauncher.cs`。`AuthProfile` 处理配置格式，`LocalSnapshot` 读取组件和日志，`LauncherForm` 提供窗口。

在 PowerShell 中运行以下脚本，使用系统现有 C# 编译器生成 EXE 并执行示例数据自检。

```powershell
.\\build.ps1
```

## 已完成验证

- 11 项配置、脱敏、文件保留、编码和窗口创建自检通过。
- 与普通启动共用的窗口和消息循环成功读取本地配置、计算组件摘要、显示脱敏日志并自动退出。
- 三个页面已渲染检查，修正了 LF 日志换行显示。
- 本地 auth.ini 在验证前后 SHA-256 一致。

首次通过外部进程对象关闭隐藏窗口的测试超时，已清理该测试进程。后续通过客户端消息循环内部检查启动完成并关闭窗口，测试通过。结果保存在 `verification` 下。

相关静态证据及未解决问题见 `../auth-config-20261108/findings.md`。
''', encoding='utf-8')

    build = {
        'evidence_id': 'AUTH8-CLIENT-BUILD', 'build_date_local': '2026-11-09',
        'artifact': 'AlphaLauncher.exe', 'sha256': digest(DEST/'AlphaLauncher.exe'),
        'bytes': (DEST/'AlphaLauncher.exe').stat().st_size,
        'source_sha256': digest(DEST/'src/AlphaLauncher.cs'),
        'compiler': r'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe',
        'runtime_observed': '.NET Framework 4.8.09221', 'platform': 'Windows x64',
        'implementation_kind': 'handwritten reconstruction of observed configuration plus new desktop UI',
        'verified_features': ['config-read', 'config-copy-save', 'component-metadata', 'redacted-log-view'],
        'unimplemented': ['server-authentication', 'authorization-state-update', 'downloads', 'install-uninstall', 'component-loading'],
        'tests': load(DEST/'verification/self-test.json'),
        'startup_test': load(DEST/'verification/startup-test.json'),
    }
    write_json(DEST/'build-info.json', build)

    # Verify that no actual credential value was embedded in the distributed build or source.
    checked = []
    for path in DEST.rglob('*'):
        if path.is_file():
            data = path.read_bytes()
            for key in ['username', 'password']:
                value = values.get(key, '')
                if len(value) >= 3:
                    assert value.encode('utf-8') not in data, (path, key)
                    assert value.encode('utf-16le') not in data, (path, key)
            checked.append(path.relative_to(DEST).as_posix())
    write_json(DEST/'verification/credential-embedding-check.json', {'credential_values_embedded': False, 'files_checked': checked})

    index = {
        'AUTH8-CONFIG-001': 'config-schema.json', 'AUTH8-LOG-001': 'log-redacted.json',
        'AUTH8-CONFIG-LOG-RELATION': 'config-log-relation.json', 'AUTH8-GHIDRA-PROFILE': 'profile-api-status.txt',
        'AUTH8-GHIDRA-XREFS': 'profile-api-xrefs.csv', 'AUTH8-DECODER-NEXT': 'decoder-review/decoder-next.md',
        'AUTH8-CLIENT-BUILD': '../launcher-reconstruction-20261109/build-info.json',
        'AUTH8-CLIENT-TEST': '../launcher-reconstruction-20261109/verification/self-test.json',
    }
    for name in ['launcher-20261007', 'launcher-20260923', 'dll-current', 'dll-project']:
        index['AUTH8-ANCHORS-'+name.upper()] = name+'-anchors.json'
    for name in ['launcher-20261007', 'launcher-20260923']:
        file = 'auth8-'+name+'-imports.json'
        raw = load(AUTH/file)
        evidence = raw.get('structuredContent') or json.loads(next(block['text'] for block in raw['content'] if block['type'] == 'text'))
        evidence = evidence.get('result', evidence)
        index[evidence['evidence_id']] = file
    write_json(AUTH/'evidence-index.json', {'entries': [
        {'id': key, 'path': value, 'sha256': digest(AUTH/value)} for key, value in sorted(index.items())
    ]})
    for folder in [AUTH, DEST]:
        records = [
            {'path': path.relative_to(folder).as_posix(), 'bytes': path.stat().st_size, 'sha256': digest(path)}
            for path in sorted(folder.rglob('*')) if path.is_file() and path.name != 'artifact-hashes.json'
        ]
        write_json(folder/'artifact-hashes.json', {'created_utc': datetime.now(timezone.utc).isoformat(), 'files': records})
    print(json.dumps({'executable': str(DEST/'AlphaLauncher.exe'), 'bytes': build['bytes'],
                      'sha256': build['sha256'], 'tests': len(build['tests']['checks']),
                      'normal_startup': build['startup_test']['status'], 'config_log_matches': matches,
                      'snapshots_still_match': identities_match, 'actual_credentials_embedded': False}, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
