# 解码候选的静态续查路线

证据 ID `AUTH-NEXT-DECODER-REVIEW-001`。本轮复用既有伪代码、Listing、调用表和结构记录，并做限定目标的离线字节检查。启动器 SHA-256 为 `7b88206693abba5092666f0b20bd8d3ab5305cbbd36e4fd4945a08f19b1e25e9`，工程恢复 DLL 为 `5d9de092fc9b482c138fcfffd7406db3270f905ed7d293627a27d096bef27903`。两者均在本轮读取时复核一致。

## 当前能确定的参数用途

| 证据 | 支持的候选用途 | 尚缺信息 |
|---|---|---|
| 对象 +0、+4、+8 的字段参与模型索引，对象 +0x10 读取指针 | 属性字段及概率表对象 | 对象实例地址、字段初始化来源 |
| `param_2` 顺序读取字节，输入指针递增 | 输入缓冲区基址 | 具体 VA/RVA、输入长度、文件块归属 |
| `param_5+输出位置` 写字节，并从此前位置回拷 | 输出/字典缓冲区基址 | 具体地址、容量、分配来源及内容用途 |
| `*param_4=当前输入指针-param_2` | 已消费输入量输出 | 调用者如何使用该值 |
| `*param_7=输出位置相关变量` | 输出进度或计数输出 | 终止值和成功路径的完整语义 |

新 DLL 函数 VA `0x1846b059c`、文件偏移 `0x140bd9c`，对应伪代码第 52–60、79–88、465–489、520 行。旧启动器函数 VA `0x14596afad`、文件偏移 `0x27b15ad`，对应伪代码第 46–64、92–103、448–455、582–584 行。证据 `DLL-PSEUDO-1846b059c`、`AUTH4-DECODER-REVIEW`。[DLL 伪代码](C:/Users/cwy66/Documents/Alpha_RE_Analysis/dll-20261107/pseudocode/1846b059c.c:52) [启动器伪代码](C:/Users/cwy66/Documents/Alpha_RE_Analysis/pseudocode/startup/14596afad.c:46)

旧 Listing 进一步确认入口将 R9 保存到入场 RSP+0x20、R8 保存到 +0x18、RDX 保存到 +0x10。对应 VA `0x14596afad`、`0x14596afb6`、`0x14596afc3`，偏移 `0x27b15ad`、`0x27b15b6`、`0x27b15c3`。VA `0x14596b00a`、偏移 `0x27b160a` 确认 `MOV R15,[RCX+0x10]`，VA `0x14596b026`、偏移 `0x27b1626` 确认对象 +8 字段读取。可以优先追踪这些保存槽和 RCX 来源。入口前的实际调用约定、调用者栈布局仍需验证。证据 `AUTH4-LISTING-14596afad` 第 2、4、7、29、35 行。[启动器局部 Listing](C:/Users/cwy66/Documents/Alpha_RE_Analysis/authentication-followup-20261104/listing-14596afad.txt:2)

当前伪代码里的 `param_3`、`param_6` 没有可靠用途。`param_2-1` 输入终点、全一输出终止值、未定义来源寄存器和默认数据库签名都限制了接口恢复。输入/输出实例地址无法由这些形式参数单独确定。证据同上，新 DLL 第 3、6–7、41、47–49、73、475–489 行，旧第 83、574–584 行。

## 入向引用与展开记录复核

| 样本 | 解码候选起点 | 唯一已记录 RVA 字面量 | RUNTIME_FUNCTION 首段 | UnwindInfo |
|---|---|---|---|---|
| 启动器 | VA `0x14596afad`，偏移 `0x27b15ad` | VA `0x145e0ac70`，偏移 `0x2c51270` | `[0x14596afad,0x14596b1c3)`，534 字节 | VA `0x143325328`，偏移 `0x16b928` |
| 恢复 DLL | VA `0x1846b059c`，偏移 `0x140bd9c` | VA `0x184bd7664`，偏移 `0x1932e64` | `[0x1846b059c,0x1846b07bc)`，544 字节 | VA `0x1844d826c`，偏移 `0x1233a6c` |

- 既有 Ghidra 引用分别标记为 DATA，来源记录包含 BeginAddress、EndAddress、UnwindData。本轮在原始文件重读了这两个 12 字节记录，数值与表格一致。证据 `AUTH4-GHIDRA-FOCUS`、`DLL-INIT-XREFS-001`、`AUTH-NEXT-DECODER-LAUNCHER`、`AUTH-NEXT-DECODER-IMPORTED-DLL`。[旧引用记录](C:/Users/cwy66/Documents/Alpha_RE_Analysis/authentication-followup-20261104/anchor-references.csv:21) [DLL 引用记录](C:/Users/cwy66/Documents/Alpha_RE_Analysis/dll-20261107/callgraph/initialization-xrefs.csv:6)
- 两个 UnwindInfo 的头均为 `01 1e 08 00`，声明 version=1、flags=0、prologue size=30、unwind code count=8、frame register/offset=0。当前记录没有声明 CHAININFO，因此这条展开元数据无法直接提供链式父函数。数据一致性只用于描述元数据，代码关系和共同实现来源仍未知。证据为本目录 `decoder-probe.json` 的 `unwind_header`，地址与偏移见上表。
- 对各自所有带执行标志且有原始字节的节，逐个检查 E8/E9 的有符号 rel32 是否精确落到候选起点，两份样本均零命中。全文件精确匹配 64 位 VA 字面量均零命中，32 位 RVA 字面量分别只有上述运行时函数表记录。现有两份 `calls.csv` 中，指向上述首段半开区间的记录均为零。证据与检查范围保留在 `decoder-probe.json`。编码目标、间接调用、由返回地址构造的转移和内部入口均未被该精确字节检查覆盖。

数据库记录的函数体大小为启动器 5,255 字节、DLL 5,299 字节，明显大于各自首条展开记录的覆盖范围。该差异要求核对函数块集合及后继边界。现有首条记录对整个函数体的覆盖仍不完整。证据 `AUTH4-ASTRA-REVIEW`、`DLL-FUNCTION-INDEX` 第 26332 行。[旧复核](C:/Users/cwy66/Documents/Alpha_RE_Analysis/authentication-followup-20261104/astra-review-20261104.md:19) [DLL 函数索引](C:/Users/cwy66/Documents/Alpha_RE_Analysis/dll-20261107/functions/function-index.csv:26332)

## 最具体的后续检查

1. 在现有工程中导出两个首段的完整原始 Listing，保留每条指令字节、VA、文件偏移与所属块。优先范围为启动器 `0x14596afad–0x14596b1c3`、文件 `0x27b15ad–0x27b17c3`，以及恢复 DLL `0x1846b059c–0x1846b07bc`、文件 `0x140bd9c–0x140bfbc`，终点均不含。现有旧 Listing 止于 `0x14596b02c`，尚不足以独立验证输入终点和栈上输出参数的形成。
2. 结合这两个既有函数的块集合，核对 RDX/R8/R9 保存槽和从入场栈读取的值如何流入字节读取地址、结束比较和输出写址。具体需要还原 `param_2-1` 与全一输出终止值的机器级来源。若长度来自常量或栈槽改写，应据此修订函数签名，再回到调用关系。
3. 对两个函数块集合的所有入口核查入向代码引用，特别关注落在首地址以外的分支与经计算产生的目标。当前精确首地址检查已经完成，重复检查相同起点不会补齐调用者。
4. 一旦获得可核验的调用前状态，再将输入基址、长度与输出基址逐项映射到节和文件偏移。需要找到输入范围确实落在样本原始字节、输出地址确实指向待初始化映像的证据，才能判定解码对象和目的映像。当前缺少这些地址值与连接边。

以上路线在现有静态工程内继续，聚焦参数形成和真实入口。现有证据尚不能确定压缩输入块或目的映像，也未建立该候选与 `auth.ini`、授权结果或 DLL 加载之间的连接。

## 本轮产物

- `decoder-next.md` 为本报告。
- `decoder-probe.json` 保存两样本哈希、限定精确引用扫描、首段运行时函数表及 UnwindInfo 头和已有调用表查询结果。
- `decoder_probe.py` 保存精确 E8/E9、VA/RVA 与运行时函数表读取的离线脚本。追加的 UnwindInfo 头和调用 CSV 过滤结果已保留于 JSON。
