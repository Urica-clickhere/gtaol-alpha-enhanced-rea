# 数据解码候选复核

Evidence ID 为 AUTH4-DECODER-REVIEW。输入为 `../pseudocode/startup/14596afad.c`，函数原名 `FUN_14596afad`，VA `0x14596afad`，文件偏移 41620909。Ghidra 函数记录包含 1,417 条指令、5,255 字节函数体。[GHIDRA-R3-QUALITY，`../functions/function-index.csv`]

## 直接可见内容

- 伪代码第 46 行读取 `*(undefined2 **)(param_1 + 4)`。按当前 `uint *` 类型，相当于从候选对象偏移 0x10 读取一个表指针。第 47、56、62 行附近读取对象起始的 32 位字段。[AUTH4-DECODER-REVIEW，函数级文件偏移 41620909，伪代码行号]
- 第 66–78 行计算表项数量并写入初始值 0x400。第 112–130 行使用 0x1000000 阈值、8 位移位、`(range >> 11) * tableValue` 和向 0x800 靠近的 1/32 表更新。[AUTH4-DECODER-REVIEW，伪代码行号]
- 第 201 行向 `param_5 + uVar32` 写入字节。函数后段还从已输出位置减去距离读取一个字节，再写入当前位置。结尾向 `*param_4` 写入输入指针差值，向 `*param_7` 写入输出位置，返回 0。多个提前退出返回 1。[AUTH4-DECODER-REVIEW，伪代码第 201 行及末 35 行]
- 在 `entry-flow-branches.txt` 末部，文件偏移 46469744 起的结构数据为 `ad af 96 05 c3 b1 96 05 28 53 32 03`。按 Ghidra `_IMAGE_RUNTIME_FUNCTION_ENTRY`，BeginAddress 为 RVA 0x596afad，EndAddress 为 RVA 0x596b1c3，UnwindData 为 RVA 0x3325328。该 DATA 引用没有调用指令。[AUTH4-ENTRY-BRANCHES，AUTH4-GHIDRA-FOCUS]

## 推断与参数候选

概率表更新、字节补入和回溯复制共同支持区间解码加字典复制的解压候选解释。尚未使用已知输入输出验证，也未确定具体编码格式，不能将此函数命名为已确认的解包器。[AUTH4-DECODER-REVIEW]

| 原参数 | 候选作用 | 局限 |
|---|---|---|
| param_1 | 解码参数和概率表对象 | 结构体布局仅由伪代码推断 |
| param_2 | 输入字节起始地址 | 有顺序递增读取 |
| param_4 | 已消耗输入长度的输出指针 | 仅对应伪代码结尾赋值 |
| param_5 | 输出缓冲区起始地址 | 类型被恢复为 longlong，需机器码核验 |
| param_7 | 已产生输出长度的输出指针 | 仅对应伪代码结尾赋值 |
| param_3、param_6 | 未知 | 未建立可靠用途 |

伪代码中出现 `param_2 - 1` 作为输入终点、未初始化寄存器变量 `unaff_SI`、穿插的 `rdtsc()`。Ghidra 数据库函数记录的默认签名和反编译器推断签名也不同。这些现象要求先复核参数传播和函数边界，当前输出不适合作为可运行重构代码。[AUTH4-DECODER-REVIEW，`../functions/function-index.csv`，原伪代码]

目前未观察到账号比较、请求构造、响应字段解析或授权状态保存与此函数的连接。该候选的恢复价值在于可能帮助理解代码/数据恢复阶段，其与登录功能的关联仍未知。
