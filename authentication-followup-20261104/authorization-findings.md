# Alpha 登录、授权状态与组件加载静态追踪

## 本轮结论

目前尚未从样本中恢复账号密码验证实现，也未建立“服务端响应 → 授权状态写入 → 加载前检查”的代码证据链。已完成现有工程的定向字符串、符号、交叉引用和入口控制流核验，发现当前可读入口含栈操作和混淆控制流。具体登录函数、状态变量、响应字段和组件加载条件仍未知。[AUTH4-EXACT-SEARCH，AUTH4-GHIDRA-FOCUS，AUTH4-ENTRY-BRANCHES]

目标 SHA-256 为 `7b88206693abba5092666f0b20bd8d3ab5305cbbd36e4fd4945a08f19b1e25e9`。此次复用 `../project/Alpha-Launcher-Analysis.gpr` 及同名 `.rep` 中的 `/Alpha2026.10.7.exe`，通过本机 Ghidra 12.2 Java Headless API 只读打开。原 EXE、保存的分析数据库和前几轮导出均作为输入使用。本轮没有运行 Auto Analyze。[AUTH4-GHIDRA-FOCUS，AUTH4-VERIFICATION]

## 用户提供的界面与使用观察

截图显示 Alpha 账户信息与“注入阿尔法”按钮。用户描述登录后才能注入，随后出现记录游戏工具日志的终端。这是功能定位线索。截图没有展示凭据提交内容、服务器响应、会话对象或加载前分支。截图与当前 EXE 的版本对应关系也未由二进制独立确认。[AUTH4-USER-UI，原始 EXE 偏移不适用]

## 已证实的分析结果

### 登录明文与已定义字符串

对原文件全范围进行了 58 个词项、174 个编码查询，编码为 UTF-8、UTF-16LE、GBK，使用明确大小写的精确字节匹配。词项包含登录、密码、授权、验证、个人中心、注入阿尔法、login、password、username、token、Authorization、access_token、refresh_token，以及网络、加载和终端相关 API 名称。全部查询及零命中项均保留在 `anchor-search.json`。[AUTH4-EXACT-SEARCH，范围为文件偏移 0–46637567]

上述登录和授权词项没有命中。4 个去重命中位置为 GetAdaptersInfo、BCryptGenRandom、CertOpenStore 的导入名称，以及 `FSL` 三字节。后者位于文件偏移 46344355、VA `0x145dec2a3`，其前方相邻可打印字符组成 `lFSL`，没有已定义字符串或引用支撑其业务含义。[AUTH4-EXACT-SEARCH，AUTH4-GHIDRA-FOCUS]

复查第二轮 ASCII 与 UTF-16 候选字符串，仅发现 `AuTh`、`MfSLE` 等短片段。当前 Ghidra 数据库导出 31 个 StringDataInstance 可识别记录，其中 3 个位于合成 `tdb` 区且无文件偏移。其余主要为导入名称和 Manifest，认证词项匹配数为 0。以上结论仅覆盖列出的明文编码、拼写及当前已定义数据，字符串缺失不能证明登录功能不存在。[AUTH4-EXACT-SEARCH，AUTH4-GHIDRA-FOCUS，`defined-strings.csv`、`anchor-search.json`]

### 导入与实际调用的区别

| 名称 | 名称文件偏移 | IAT 文件偏移 / VA | 本轮引用结果 |
|---|---:|---|---|
| GetAdaptersInfo | 1435736 | 1200 / `0x1431b90b0` | 名称及 IAT 槽无入向代码引用 |
| BCryptGenRandom | 4965026 | 1168 / `0x1431b9090` | 名称及 IAT 槽无入向代码引用 |
| CertOpenStore | 41590630 | 1216 / `0x1431b90c0` | 名称及 IAT 槽无入向代码引用 |

14 个外部符号各有一个由 IAT 槽产生的 DATA 引用。IAT 首槽另有两个来自 PE 头的 DATA 引用，文件偏移为 360 和 644。这些记录均未提供调用指令或实参。无法据此确认设备绑定、Token 随机数、证书校验或账号认证实现。[AUTH4-GHIDRA-FOCUS，`anchor-references.csv`、`database-anchors.csv`]

数据库将 WS2_32 序号 57 标为 `gethostname`。这是 Ghidra 数据库符号解析结果，原导入记录以序号声明，当前没有调用证据。[AUTH4-GHIDRA-FOCUS，`symbols.csv`，IAT 文件偏移 1232]

### 入口控制流

第一段可直接按机器码核验的链为下表。CALL 和 JMP 表示当前 Listing 中的静态转移目标。

| 指令 VA | 文件偏移 | 指令 |
|---|---:|---|
| `0x14332641a` | 1493530 | CALL `0x1432de1cd` |
| `0x1432de206` | 1198086 | CALL `0x145d040c8` |
| `0x145d040c8` | 45393608 | JMP `0x145be3b3a` |
| `0x145be3b3a` | 44212538 | CALL `0x145b1a069` |
| `0x145b1a06e` | 43386478 | CALL `0x145ad5e3e` |

来源为 `entry-flow-branches.txt`，上述指令的文件字节另经直接比对。此入口链尚未连接到登录界面、请求构造或加载授权检查。[AUTH4-ENTRY-BRANCHES，AUTH4-VERIFICATION]

在 VA `0x1432de1da`、文件偏移 1198042，`RCX` 已被清零，指令对栈中保存的返回地址加上 `-0x4332641f`。按首选映像基址，保存值 `0x14332641f` 变成 `0x100000000`。随后 `LEA RSP,[RSP+0x10]` 调整栈，下一条 CALL 会覆盖原返回地址槽，因此不能把 `0x100000000` 当作实际 RET 目的地。其后在 VA `0x145b1a069`、文件偏移 43386473，`MOV [RSP],R13` 又直接写入 CALL 保存的栈顶。[AUTH4-ENTRY-BRANCHES，静态栈语义推导，不包含运行时观测]

在 VA `0x145c6cf9d`、文件偏移 44774813，`OR BPL,0xA4` 后紧接 VA `0x145c6cfa1` 的 `JGE 0x145a31220`。OR 的结果最高位恒为 1，故 SF=1，OF=0，JGE 的 SF=OF 条件不满足。对这段顺序执行可以排除该跳转。落空路径的 MOVSXD 不改标志，后续 `JA` 使用 CF=0、ZF=0，因此该路径会取其跳转。该局部化简不能替代整个控制流的可达性证明。[AUTH4-ENTRY-BRANCHES，文件偏移 44774813–44774831]

扩展遍历包含条件分支两侧，最多 64 个块、每块 48 条指令，停止时仍有 2 个待检查目标。遇到计算跳转、RET、未定义指令或每块上限时无法仅凭 Listing 补齐后续边。CALL 返回侧没有展开。图中保留的候选分支包括静态不可行分支，不能视为已执行路径或完整调用图。[AUTH4-ENTRY-BRANCHES，`entry-flow-branches.txt`、`entry-edges.csv`、`entry-graph.dot`]

### 已有伪代码的含义

`FUN_14596afad` 位于 VA `0x14596afad`、文件偏移 41620909，既有输出包含按字节读取、16 位表更新、输出缓冲区回溯复制。该函数没有被定位为登录处理函数。其唯一已记录入向引用来自 VA `0x145e0ac70`、文件偏移 46469744 的 `_IMAGE_RUNTIME_FUNCTION_ENTRY`，它提供异常展开元数据，未提供代码调用关系。[AUTH4-DECODER-REVIEW，AUTH4-ENTRY-BRANCHES]

原文件 `../pseudocode/startup/14596afad.c` 的 `startup` 目录归类来自此前导出选样，不能作为该函数参与启动或授权的证据。新索引保留原名，并将语义标为待核验的数据解码候选。参数与算法推断详见 `decoder-review.md`。[AUTH4-DECODER-REVIEW]

## 推断

现有 `.text` 等多个节没有文件原始字节，当前数据库将其表示为未初始化块。入口存在返回地址覆盖、分散跳转与可化简的固定条件分支，另有数据解码候选。这些证据支持“还需恢复被转换的代码或数据，才能进入业务层”的工作假设。尚不足以确定具体保护器、完整解包算法、虚拟机指令集或所有代码的加密方式。[LOCAL-R2-STRUCTURE，`../evidence/round2/structure.json`，节表偏移 392 起；GHIDRA-R3-PROGRAM，`../metadata/blocks.csv`；AUTH4-ENTRY-BRANCHES，AUTH4-DECODER-REVIEW]

## 登录授权链的核验状态

| 要定位的环节 | 当前状态 | 缺少的具体证据 |
|---|---|---|
| 账号密码输入及提交 | 未定位 | 输入缓冲区、UI 回调、提交调用者 |
| 服务端验证请求 | 未定位 | 请求函数、端点、字段和编码 |
| 服务端响应解析 | 未定位 | 响应结构、成功码、失败分支 |
| 登录状态或 Token 保存 | 未定位 | 对象或全局地址、写入与清除交叉引用 |
| 加载前授权检查 | 未定位 | 条件值来源、成功和失败路径 |
| Alpha 组件加载入口 | 未定位 | 具体模块、加载入口与授权状态的数据依赖 |
| 终端日志 | 用户观察 | 创建终端的模块和调用位置 |

以上未知项没有可标注的函数地址或文件偏移，统一保留为未知。`module-relations.json` 分开记录用户观察、已核验静态事实和未建立的关联。

## 工具与交付边界

REA MCP 当前可用，Ghidra Provider 报告 `GHIDRA_INSTALL_DIR` 未配置，提示的支持目录为 12.1.x。本机 12.2 的直接 Headless API 已成功完成只读查询。此次复用该路径，没有新建 REA 原生分析会话。[AUTH4-REA-SESSION，`rea-session.json`；AUTH4-GHIDRA-FOCUS，`ghidra-focus.log`]

本轮没有新的可靠认证函数可供反编译。`focused-decompilation.csv` 只有表头，因为唯一具备指令的引用候选是已导出的 entry，脚本复用了其结果。已有伪代码属于 Ghidra 反编译输出，参数和边界仍需核验，原始开发者符号与注释没有恢复。GPT-6 Astra 已于 2026-11-04 完成独立静态复核，确认返回地址算式、局部固定分支判断和解码候选解释，补充了加载基址与函数边界的适用范围，详见 `astra-review-20261104.md`。[AUTH4-ASTRA-REVIEW]

`AUTH4-ENTRY-BRANCHES` 是 `evidence-index.json` 中的证据组标识，包含扩展 Listing、边表、图和日志。其原始 Listing 首行标识为 `AUTH4-ENTRY-FLOW`，二者通过证据索引的文件路径与 SHA-256 关联。原始导出内容保留其既有标识。

本轮产物与原始证据的 SHA-256 见 `evidence-index.json` 和 `artifact-hashes.json`。进一步静态工作需要先解析计算跳转和代码/数据恢复路径，取得可定位业务函数的内容；扩大普通字符串扫描或直接将初始函数记录分类无法补齐当前证据缺口。
