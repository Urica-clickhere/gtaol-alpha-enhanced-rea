import csv
import hashlib
import json
import re
import shutil
import struct
from datetime import datetime, timezone
from pathlib import Path

SCRATCH = Path(__file__).resolve().parent
OUT = SCRATCH/'core-static-20261111'
META = SCRATCH/'core-static-20261110b'
SOURCE = Path(r'C:\Alpha_Enhanced\Alpha_Enhanced.dll')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path, obj):
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')


raw = SOURCE.read_bytes()
assert hashlib.sha256(raw).hexdigest() == '8e3563c7473aa332bad14353ef5ea0b45cd3690913db3b2223b787ba557844ef'
streams = json.loads((OUT/'mapped-stream-probe.json').read_text())
for stream in streams['results']:
    assert stream['eof'] and stream['saved_artifact']
    assert sha(OUT/stream['saved_artifact']) == stream['output_sha256']
checks = []
for path in OUT.glob('*-body.txt'):
    count = 0
    for line in path.read_text().splitlines():
        match = re.match(r'^([0-9a-f]+) artifact=([^:]+):(\d+) bytes=([0-9a-f]+) ', line)
        if match:
            artifact = OUT/match[2]
            offset = int(match[3])
            encoded = bytes.fromhex(match[4])
            with artifact.open('rb') as file:
                file.seek(offset)
                assert file.read(len(encoded)) == encoded
            count += 1
    assert count > 0
    checks.append({'path': path.name, 'checked_instructions': count, 'mismatches': 0})
save(OUT/'byte-verification.json', {'evidence_id': 'CORE11-BYTE-VERIFY',
    'source_sha256': hashlib.sha256(raw).hexdigest(), 'streams_reached_end_marker': 6,
    'section_artifact_hashes_match': True, 'listing_checks': checks})

text = (OUT/'unpacked-text.bin').read_bytes()
rdata = (OUT/'unpacked-rdata.bin').read_bytes()
anchor_offset = 0x11fa728
assert rdata[anchor_offset:anchor_offset+24] == b'\\Alpha_Enhanced\\auth.ini'
save(OUT/'focus-seeds.json', {'evidence_id': 'CORE11-FOCUS-SEEDS',
    'original_source_sha256': hashlib.sha256(raw).hexdigest(),
    'auth_path': {'artifact': 'unpacked-rdata.bin', 'artifact_offset': anchor_offset,
                 'va': '0x18208a728', 'bytes': rdata[anchor_offset:anchor_offset+24].hex()},
    'main_candidate': {'start_va': '0x180caded0', 'end_va_exclusive': '0x180cb57f1',
       'original_exception_record_file_offset': 29392796, 'original_exception_record_bytes': raw[29392796:29392808].hex(),
       'signature_reference_va': '0x180cb4a9f', 'reference_artifact': 'unpacked-text.bin',
       'reference_artifact_offset': 0xcb4a9f-0x1000, 'reference_bytes': text[0xcb4a9f-0x1000:0xcb4a9f-0x1000+7].hex(),
       'signature_va': '0x18208a778', 'signature': 'unsigned long __cdecl AlphaMenu::Main(void *)',
       'qualification': 'Analyst identification from string reference plus exception-table containment. Not an original function symbol.'}})

total = sum(item['output_bytes'] for item in streams['results'])
rtti = json.loads((OUT/'rtti-index.json').read_text())
(OUT/'findings.md').write_text(f'''# Alpha 组件静态恢复进展

## 当前目标状态

功能完整的复现 EXE 尚未实现。登录请求、服务端响应、授权状态与组件加载之间的链条仍需恢复。本轮获得了此前缺失的代码和数据区，可以继续在独立工程中定位真实业务函数。

## 六个压缩数据流已静态恢复

原始 DLL 的 SHA-256 为 `8e3563c7473aa332bad14353ef5ea0b45cd3690913db3b2223b787ba557844ef`。文件偏移 `15859` 起的六组 RVA 对分别指向压缩数据和目标节。使用独立的 liblzma 原始 LZMA1 解码器，六个流均到达结束标记，共输出 {total:,} 字节。输出长度均位于相应节的页对齐范围内。

| 节 | 原始压缩数据偏移 | 消耗输入字节 | 恢复字节 |
|---|---:|---:|---:|
'''+''.join(f"| {item['section']} | {item['source_file_offset']} | {item['consumed_input_bytes']} | {item['output_bytes']} |\n" for item in streams['results'])+'''
证据 `CORE11-MAPPED-STREAMS` 保留全部参数、原始地址记录、结束状态及输出 SHA-256。`.data` 的恢复内容小于 VirtualSize，工程将其尾部保留为未初始化区域。其余节的恢复长度包含文件对齐填充。此前仅按 VirtualSize 设置的上限截断了部分有效流，本轮按 PE 页对齐范围修正上限。[解压证据](mapped-stream-probe.json)

后续加载器修改、符号绑定和代码变换仍待确认。这里的输出用于静态研究，尚未验证为可直接加载运行的 PE。解压过程没有执行目标指令。

## 配置路径与 Main 候选

恢复后的 `.rdata` 在偏移 `0x11fa728` 含有 `\\Alpha_Enhanced\\auth.ini`，对应 VA `0x18208a728`。其原始压缩数据区由文件偏移 `236741` 起的 LZMA 流提供。解压后地址与原始压缩文件之间无法逐字节一一对应，证据采用压缩源范围、解压文件哈希和解压偏移串联。

VA `0x180cb4a9f` 的指令引用 `unsigned long __cdecl AlphaMenu::Main(void *)`。原始异常表偏移 `29392796` 的记录将它包含在 `[0x180caded0,0x180cb57f1)` 内，因此将该范围标为 Main 候选。此名称是分析者依据签名字符串作出的识别。证据 `CORE11-FOCUS-SEEDS`。[原始记录及引用字节](focus-seeds.json)

在相邻数据中还发现 `login` 和两个 IPv4 文本，当前没有证据证明其实际网络用途。本轮没有请求这些地址。配置路径的精确 RIP 相对和地址字面值检索尚未得到引用，计算地址与混淆引用仍在检查范围之外。[字符串位置](keyword-strings.json) [限定引用检查](auth-ini-reference-candidates.json)

## 独立 Ghidra 工程

`project/Alpha-Unpacked-Static.gpr` 保存了六个恢复节及原始其余节。保存后已重新打开，核验 11 个内存块、5 个局部函数、228 条已定义指令，并从工程读回配置路径的字节。该统计对应本轮定点分析范围。证据 `CORE11-SAVED-PROJECT-VERIFY`。[重新打开核验](saved-project-verification.txt)

Main 候选目前只定义了 195 条可达指令，反编译器在跨入混淆区域后出现错误指令和重叠指令错误，完整伪代码生成失败。错误中涉及 `0x182b4b70e`、`0x182dc2d99` 等位置。其余四个关联片段生成了伪代码，其中 `0x180cb58a0` 的两条指令调整 RCX 后跳转至 `0x180cab890`，反编译器继续解释了目标处的代码。这份输出仍包含未解析调用和全局变量类型警告。证据 `CORE11-FOCUSED-GHIDRA`。[状态记录](unpacked-audit-status.txt) [Main 局部机器码](180caded0-body.txt) [回调伪代码](180cb58a0.c)

保存过程中修复了特殊节名称形成非法文件名、Ghidra 拒绝包含点开头目录的工程路径及对象关闭登记三个问题。最终独立工程已成功重新打开并正常关闭，完整日志保留在目录中。

## 类型与虚函数候选索引

'''+f'''从恢复的 `.data` 提取 {rtti['type_name_count']:,} 个 MSVC RTTI 类型名，结合 `.rdata` 中的签名、自身 RVA、类型描述符和类层次映射，验证 {rtti['validated_col_count']:,} 个 Complete Object Locator 及对应虚表候选。索引记录 {rtti['method_pointer_count']:,} 个指向恢复代码区域的虚函数槽位。重复指针、析构函数和跳板均可能出现，记录数不能当作已恢复的独立业务函数数量。

类型名称来自样本中的编译器元数据，各槽位的业务含义仍需代码核验。证据 `CORE11-RTTI-INDEX`。[类型与方法地址索引](rtti-method-index.csv) [结构验证依据](rtti-index.json)

## 前一阶段的符号关联表

已解析两份完全相同的 5268 字节符号关联表，共 12 个模块组、431 条记录。406 条记录使用编码名称，25 条使用序号，全部与对应本机 DLL 导出表匹配。`GetPrivateProfileStringA` 的记录把它与 VA `0x1829b3bd3` 关联，该处现已恢复出字节。第三字段和目标位置的写入合同仍待加载器代码确认。证据 `CORE10B-API-METADATA`，保存在相邻 `core-static-20261110b` 目录。

## 下一步待核验

- 解析 Main 候选跨入混淆区域后的实际控制流，恢复剩余主体。
- 研究符号关联记录如何修改恢复后的代码位置，再核验配置读取参数。
- 从配置读取结果追踪账号字段、请求构造、响应判断和授权状态的消费者。
- 在完整业务路径和依赖均得到证据前，复现 EXE 仍保持未完成状态。
''', encoding='utf-8')

for name in ['probe_mapped_streams.py','UnpackedAuthAudit.java','VerifyUnpackedProject.java','index_unpacked_rtti.py',Path(__file__).name]:
    shutil.copy2(SCRATCH/name, OUT/name)
shutil.copy2(SCRATCH/'recover_api_metadata.py', META/'recover_api_metadata.py')
entries = {'CORE11-MAPPED-STREAMS':'mapped-stream-probe.json','CORE11-FOCUS-SEEDS':'focus-seeds.json',
           'CORE11-FOCUSED-GHIDRA':'unpacked-audit-status.txt','CORE11-SAVED-PROJECT-VERIFY':'saved-project-verification.txt',
           'CORE11-RTTI-INDEX':'rtti-index.json','CORE11-BYTE-VERIFY':'byte-verification.json',
           'CORE11-KEYWORD-STRINGS':'keyword-strings.json','CORE11-AUTH-INI-REFS':'auth-ini-reference-candidates.json',
           'CORE11-AUTH-LITERAL-REFS':'auth-literal-reference-candidates.json'}
for path in OUT.glob('*-body.txt'):
    entries['CORE11-BODY-'+path.name.removesuffix('-body.txt')] = path.name
save(OUT/'evidence-index.json',{'entries':[{'id':key,'path':path,'sha256':sha(OUT/path)} for key,path in entries.items()]})
for folder in [META,OUT]:
    save(folder/'artifact-hashes.json',{'created_utc':datetime.now(timezone.utc).isoformat(),'files':[
        {'path':path.relative_to(folder).as_posix(),'bytes':path.stat().st_size,'sha256':sha(path)}
        for path in sorted(folder.rglob('*')) if path.is_file() and path.name!='artifact-hashes.json']})
print(json.dumps({'restored_bytes':total,'verified_listing_instructions':sum(item['checked_instructions'] for item in checks),
                  'main_decompilation':'incomplete','goal':'active'},indent=2))
