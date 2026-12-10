# Alpha 当前组件静态分析进展

## 本轮已证实

源文件为 `C:\Alpha_Enhanced\Alpha_Enhanced.dll`，SHA-256 为 `8e3563c7473aa332bad14353ef5ea0b45cd3690913db3b2223b787ba557844ef`。本轮读取当前 DLL，复用此前解码器位置，在隔离的 Ghidra 内存项目中检查邻接函数及少量调用候选。原始样本仅作为静态输入。

### 字符串解码比较函数

`FUN_184a3a0ed` 的入口文件偏移为 `22931693`，导出 112 条指令。函数逐字节读取两个参数指向的字符串，使用 `ROL32(0x9a16bf2f, i & 31)` 的低字节加上索引，将结果与第一侧字节异或。随后把两侧 ASCII 大写字母转换为小写并比较，遇到差异或第一侧结束符时返回。寄存器操作对应文件偏移 `22931840`、`22931859`、`22931870`、`22931881`。证据 `CORE10-BODY-184a3a0ed`。[机器码](184a3a0ed-body.txt) [Ghidra 伪代码](184a3a0ed.c) [分析者整理的 C 表达](encoded-compare.reconstructed.c)

按该变换规则扫描文件，得到 498 个“至少 8 个可打印 ASCII 字符后跟解码零字节”的候选。全部候选均逐字节复核。与本机 Windows DLL 导出表比较，其中 421 个出现位置、336 个不同名称获得精确匹配。候选扫描包含偶然匹配，索引保留了是否得到导出表佐证。证据 `CORE10-XOR-STRINGS`、`CORE10-EXPORT-NAME-VERIFY`、`CORE10-BYTE-VERIFY`。[可筛选索引](decoded-api-index.csv) [原始编码及偏移](decoded-string-candidates.json) [本机导出表依据](verified-decoded-names.json)

| 还原名称 | 原始文件偏移（十进制） |
|---|---|
| GetPrivateProfileStringA | 21004954 |
| GetAdaptersInfo | 20223000 |
| BCryptGenRandom | 233055 |
| CertOpenStore | 21013053 |
| GetProcAddress | 2259019、20988234、21206500 |
| LoadLibraryA | 20256356、20977022、21159641 |

表中名称的原始编码和偏移均见 `CORE10-XOR-STRINGS`。目前能够确认这些编码名称存在于 DLL 中，实际 API 解析与调用仍待定位。

### 字节模式匹配函数

`FUN_184a39f5a` 的入口文件偏移为 `22931290`，导出 100 条指令。它遍历输入缓冲区，以第三个参数作异或值，将读取的字节组与第四个参数指向结构中 `+0x1c` 至 `+0x38` 的字段比较。三个分支覆盖 10、6、9 字节模式，任一命中返回 1，遍历结束返回 0。目标模式的值及调用者未知。证据 `CORE10-BODY-184a39f5a`。[机器码](184a39f5a-body.txt) [Ghidra 伪代码](184a39f5a.c)

## 调用关系的现状

在 498 个字符串候选前检查恰好结束于字符串起始处的 `E8 rel32` 编码，共找到 93 处，其中 91 处的目的地址有原始文件映射。这些是静态字节候选，程序入口到这些位置的可达路径仍未知。证据 `CORE10-STRING-CALL-EDGES`。[候选关系](string-call-edges.json)

`GetAdaptersInfo` 前的候选位于 VA `0x1847a4c13`、文件偏移 `20222995`，指向 `0x184893b68`。`CertOpenStore` 前的候选位于 VA `0x184865a38`、文件偏移 `21013048`，指向 `0x184f35d0c`。另选了 13 处候选共同指向的 `0x184eb0881`。三个局部片段均出现反编译控制流截断，扩大到各 2 KiB 后仍未得到完整调用合同。其中 `0x184eb089e`、文件偏移 `27611294` 的机器码跳转到 `0x184cacb90`，该目标超出局部片段。证据 `CORE10-CALL-TARGETS`。这些尝试保留在诊断目录，函数索引只列入前述两个能够说明局部行为的函数。[诊断状态](expanded-call-targets/call-target-status.txt) [跳转机器码](expanded-call-targets/184eb0881-body.txt)

对解码器、模式匹配函数和字符串比较函数的直接相对调用、部分 RIP 相对取址及入口地址字面值进行了限定扫描。字符串比较函数和模式匹配函数未得到直接调用候选，仅找到异常表中的入口/边界记录。该检查不覆盖计算地址、编码引用及间接调用。证据 `CORE10-REFERENCES-COMPARE`、`CORE10-REFERENCES-PATTERN`。[比较函数引用](compare-references.json) [模式函数引用](pattern-references.json)

## 推断

编码的 DLL/API 名称与解码比较函数共同支持“存在隐藏名称的 API 解析机制”这一方向。当前证据尚未把解码比较函数、导出表遍历、解析结果保存和调用行为连成完整路径。字符串位置紧邻调用编码支持继续研究内嵌数据与返回地址的关系，实际用途仍需验证。

## 未解决事项

- 账号密码的请求格式、服务器地址、响应验证和会话字段仍未知。
- 登录成功状态与组件加载前授权分支仍未定位。
- 未确认 Alpha 游戏内业务函数，完整可运行的功能复现仍未实现。
- 解码器的实际输入数据、输出映像和调用合同仍未知。
- 两个新增函数的业务模块归属未知，邻接位置不足以建立调用关系。

此前的手工配置界面只能读取配置和日志，无法满足核心功能复现目标。本轮交付的是可核验的函数、隐藏名称索引和调用候选证据。后续业务追踪应优先解决 `GetPrivateProfileStringA` 编码名称的取址与解析结果去向，再从相关配置字段寻找授权状态。

## 复核范围

Ghidra 原始伪代码、分析者整理的 C 表达及未完成的调用目标诊断分别保留。C 表达省略了对比较结果无贡献的寄存器操作，尚未通过执行原函数验证所有副作用。所有导出 Listing 的字节与当前 SHA-256 对应样本一致。证据 `CORE10-BYTE-VERIFY`。[校验记录](byte-verification.json)

## REA 既有证据交叉核验

复用先前 REA 对相同 SHA-256 样本的导入表结果，Evidence ID 为 `ev_56a60bc2f2d9aff2c8922ffa2e64bfe6393e5c2c6b96f331810334ede1bc26ad`。该结果覆盖 11 个标准导入项和 1 个延迟导入项。本轮匹配到 Windows 导出表的名称中，有 326 个未出现在这些已声明的命名导入项中。证据 `CORE10-IMPORT-COMPARISON`。[REA 原始结果](prior-rea-imports.json) [名称集合比对](import-name-comparison.json)

## 独立复核

GPT-6 Astra 已逐条核验字符串比较函数的机器码、原始伪代码及整理后的 C 表达，确认合法可读输入下的返回值语义。统计全集和调用目标片段未纳入该项独立复核。历史 LZMA SDK 下载与精确版本比对尚未完成。证据 `CORE10-INDEPENDENT-SEMANTICS-001`。[独立复核报告](independent-review.md)
