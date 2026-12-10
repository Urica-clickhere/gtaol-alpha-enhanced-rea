# 配置追踪与可运行客户端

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
