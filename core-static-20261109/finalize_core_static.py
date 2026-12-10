import csv
import hashlib
import json
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path

SCRATCH = Path(__file__).resolve().parent
ROOT = Path(r'C:\Users\cwy66\Documents\Alpha_RE_Analysis')
OUT = ROOT / 'core-static-20261109'


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def save(name, value):
    (OUT/name).write_text(json.dumps(value, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')


def main():
    checks = []
    sources = [
        ('decoder-body.txt', ROOT/'dll-20261107/evidence/imported-Alpha_Enhanced.dll', '5d9de092fc9b482c138fcfffd7406db3270f905ed7d293627a27d096bef27903'),
        ('current-decoder-body.txt', Path(r'C:\Alpha_Enhanced\Alpha_Enhanced.dll'), '8e3563c7473aa332bad14353ef5ea0b45cd3690913db3b2223b787ba557844ef'),
    ]
    for name, source, expected in sources:
        data = source.read_bytes()
        assert hashlib.sha256(data).hexdigest() == expected
        checked = 0
        for number, line in enumerate((OUT/name).read_text(encoding='utf-8').splitlines(), 1):
            match = re.match(r'^([0-9a-f]+) file=(\d+) bytes=([0-9a-f]+) ', line)
            if match:
                address, offset, encoded = match.groups()
                raw = bytes.fromhex(encoded)
                assert data[int(offset):int(offset)+len(raw)] == raw, (name, number, address)
                checked += 1
        checks.append({'listing': name, 'source': str(source), 'source_sha256': expected, 'checked_instructions': checked, 'mismatches': 0})
    save('byte-verification.json', {'evidence_id': 'CORE9-BYTE-VERIFY', 'checks': checks})

    parameter_labels = {
        'param_1': 'model_context', 'param_2': 'input_begin', 'param_3': 'arg3_unresolved',
        'param_4': 'consumed_input_out', 'param_5': 'output_begin',
        'param_6': 'arg6_unresolved', 'param_7': 'produced_output_out',
    }
    original = (OUT/'current-decoder.c').read_text(encoding='utf-8')
    annotated = re.sub(r'\bparam_[1-7]\b', lambda match: parameter_labels[match.group()], original)
    header = '''/* Analyst parameter labels derived from buffer accesses and output counters.
 * Generated operations and original synthesized FUN_184a38b0c name are preserved.
 * Argument 3/6 meaning and caller contract remain unresolved.
 * Ghidra pseudocode with unresolved types and register values. No claim of source recovery.
 * Evidence CORE9-CURRENT-DECODER / CORE9-CURRENT-DECODER-BODY.
 */\n'''
    (OUT/'current-decoder.annotated.c').write_text(header+annotated, encoding='utf-8')
    save('parameter-labels.json', {'evidence_id': 'CORE9-PARAMETER-LABELS', 'source': 'current-decoder.c',
                                 'sha256': sha(OUT/'current-decoder.c'), 'labels': parameter_labels,
                                 'scope': 'Analyst names. Does not repair all inferred types, unknown register sources or caller contract.'})
    with (OUT/'decoder-ranges.csv').open(newline='') as stream:
        ranges = list(csv.DictReader(stream))
    with (OUT/'decoder-incoming.csv').open(newline='') as stream:
        references = list(csv.DictReader(stream))
    for name in ['core_container_probe.py', 'DecoderBodyAudit.java', 'CurrentDecoderSlice.java', Path(__file__).name]:
        shutil.copy2(SCRATCH/name, OUT/name)
    review = SCRATCH/'core-static-20261109/decoder-semantics.md'
    if review.exists():
        shutil.copy2(review, OUT/'decoder-semantics.md')

    (OUT/'findings.md').write_text(f'''# 核心代码恢复核验

## 当前完成程度

Alpha 的账号验证、授权检查、下载更新、组件加载和游戏内业务功能仍未恢复。本轮继续处理阻挡业务代码定位的解码函数与数据区。此前生成的桌面客户端只实现了手工重构的配置和日志功能，其能力范围无法代表 Alpha 核心功能的恢复进度。

## 当前磁盘 DLL 的具体函数

当前磁盘 DLL 的 SHA-256 为 `8e3563c7473aa332bad14353ef5ea0b45cd3690913db3b2223b787ba557844ef`。本轮通过概率表规模常量与参数保存序列定位候选入口，文件偏移 `22926092`，VA `0x184a38b0c`。随后将该处 8192 字节放入隔离的 Ghidra 内存 Program，只对这个片段反汇编和反编译。已定义 1403 条指令，函数体 5131 字节，反编译器输出成功。证据 `CORE9-CURRENT-DECODER`。[状态记录](current-decoder-status.txt) [原始生成伪代码](current-decoder.c)

可以确认该函数初始化 16 位概率表为 `0x400`，按 `(range>>11)*probability` 分割区间，使用 `0x800` 总尺度和右移 5 位的概率更新，逐字节读取输入，并向输出写入字节及从已输出部分回拷。输入消耗量与输出计数通过指针返回。这些操作支持范围解码与字典解压的功能判断。具体输入块、输出映像和调用者仍未知。证据 `CORE9-CURRENT-DECODER-BODY`、`CORE9-PARAMETER-LABELS`。[完整机器码](current-decoder-body.txt) [带参数标注的伪代码](current-decoder.annotated.c)

标注版只增加分析者参数名称，保留 Ghidra 的操作和合成函数名。未定义寄存器来源、部分类型及参数 3/6 的调用约定仍需核验。该文件作为可阅读的反编译证据保存。

## 工程样本的内部入口

大V工程样本 SHA-256 为 `5d9de092fc9b482c138fcfffd7406db3270f905ed7d293627a27d096bef27903`。`FUN_1846b059c` 的整个函数体共 {len(ranges)} 个地址范围、5299 字节，导出 1425 条指令。逐字节检查整个函数体的外来引用，得到 {len(references)} 条 DATA 引用，来源为运行时函数表中的四项。当前保存 Listing 没有提供调用者代码引用。证据 `CORE9-DECODER-BODY`、`CORE9-DECODER-XREFS`。[地址范围](decoder-ranges.csv) [全部外来引用](decoder-incoming.csv)

输入结束值在 VA `0x1846b0761`、文件偏移 `21020513` 的真实指令中明确计算为 `R8-1`。输出循环在 VA `0x1846b197a`、偏移 `21025146` 比较输出计数与 `-1`。因此，先前把这些表达式直接视为反编译错误的判断需要修正。它们由机器码支持，是否属于以流结束标记终止的特化实现，需要结合结束分支与调用约定说明。证据 `CORE9-DECODER-BODY`。[指令](decoder-body.txt)

## 静态容器检查

分别检查工程样本的 76 个与当前 DLL 的 74 个标准容器头候选，覆盖本脚本规定的 LZMA-alone、属性前缀 raw LZMA1 和 XZ 格式。每个候选最多读取 8 MiB 输入、产生 4 MiB 输出，内存上限 128 MiB。唯一可结束解码的匹配位于文件偏移 786，对应 PE 节表区域，输出为 66 个零字节。这个结果没有提供可信的内层代码。自定义容器、变换后的头部和实际加密数据仍在该检查范围之外。证据 `CORE9-CONTAINER-PROJECT-DLL`、`CORE9-CONTAINER-CURRENT-DLL`。[工程样本完整结果](project-dll-container-probe-complete.json) [当前样本完整结果](current-dll-container-probe-complete.json)

本轮还检索了限定的 `GS:[0x60]` 指令编码及几个日志源文件名的 ASCII 字节，未命中。该范围不覆盖所有 PEB 访问或变换后的字符串。[锚点范围](current-dll-code-anchors.json)

## 校验和剩余缺口

两份函数 Listing 共 {sum(item['checked_instructions'] for item in checks)} 条指令的字节均与各自源样本匹配。字节一致性核验与语义推断分开记录。证据 `CORE9-BYTE-VERIFY`。[校验结果](byte-verification.json)

下一项真正影响业务恢复的缺口是解码函数的实际输入地址、输出地址与调用连接。当前尚未得到这些值，也没有得到可确认的登录函数或组件加载授权分支。目标样本在本轮仅作为静态输入读取。
''', encoding='utf-8')
    index = {
        'CORE9-CURRENT-DECODER': 'current-decoder-status.txt', 'CORE9-CURRENT-DECODER-BODY': 'current-decoder-body.txt',
        'CORE9-DECODER-BODY': 'decoder-body.txt', 'CORE9-DECODER-XREFS': 'decoder-status.txt',
        'CORE9-BYTE-VERIFY': 'byte-verification.json', 'CORE9-PARAMETER-LABELS': 'parameter-labels.json',
        'CORE9-CONTAINER-PROJECT-DLL': 'project-dll-container-probe-complete.json',
        'CORE9-CONTAINER-CURRENT-DLL': 'current-dll-container-probe-complete.json',
    }
    save('evidence-index.json', {'entries': [{'id': key, 'path': path, 'sha256': sha(OUT/path)} for key,path in index.items()]})
    save('artifact-hashes.json', {'created_utc': datetime.now(timezone.utc).isoformat(), 'files': [
        {'path': path.relative_to(OUT).as_posix(), 'bytes': path.stat().st_size, 'sha256': sha(path)}
        for path in sorted(OUT.rglob('*')) if path.is_file() and path.name != 'artifact-hashes.json'
    ]})
    print(json.dumps({'verified': checks, 'ranges': len(ranges), 'external_data_references': len(references),
                      'review_present': review.exists(), 'business_functions_recovered': 0}, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
