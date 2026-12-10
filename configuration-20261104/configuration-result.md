# REA Ghidra Provider 配置与验证结果

## 已完成

- 从 NSA 官方 Ghidra 发布页取得 12.1.4，ZIP 大小为 569,649,598 字节。SHA-256 为 `ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db`，与发布页及 GitHub 资产摘要一致。安装目录为 `C:\Users\cwy66\Tools\REA\ghidra_12.1.4_PUBLIC`。[REA-GHIDRA-INSTALL，installation.json，ghidra-release.json；官方来源](https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.1.4_build)
- 已在 `C:\Users\cwy66\.codex\config.toml` 的 `[mcp_servers.rea.env]` 设置 GHIDRA_INSTALL_DIR 为上述目录，JAVA_HOME 为 `C:\Program Files\Eclipse Adoptium\jdk-25.0.5.8-hotspot`。变更仅作用于 REA 启动环境。配置经 TOML 解析和逐项比对，两个阶段均留有备份。[REA-COMPATIBLE-CONFIG，compatible-config-change.json]
- Codex 自身的 `mcp get rea --json` 已读取到新配置，REA 处于 enabled 状态。[REA-CODEX-REGISTRATION，codex-mcp-registration.json]
- REA doctor 的所选范围检查全部通过，包括版本 12.1.4、Headless、原生反编译器、JDK 25.0.5、Windows 原生控制与 Codex 注册。[REA-PROVIDER-DOCTOR，doctor-compatible.json]
- 新启动的 MCP 连接完成初始化、工具清单、身份及 binary_session 请求检查。工具数为 229，提示模板为 6。[REA-MCP-HANDSHAKE，mcp-handshake.json]
- 通过 REA Ghidra Provider 对自建 1,024 字节 PE 测试文件进行静态反编译，得到 `return 0x2a`，符合原始机器码 `b8 2a 00 00 00 c3`。REA 证据 ID 为 `ev_034c62a50fdb22d0c92ac066a43bc34d93205e4a31d888d8d70fb0588e3cc586`。[provider-smoke-usercontext.json，smoke-fixture.json]

## 已定位并处理的问题

REA 6.8.0 的版本策略接受 12.1.x，并以 12.1.4 为验证版本。原安装 12.2 的路径、JDK、Headless 和原生反编译器检查通过，版本策略拒绝。获得用户授权后添加独立 12.1.4 安装并切换 REA 路径。[REA-INITIAL-DIAGNOSIS，doctor-process-env.json，REA-6.8.0-GhidraReleasePolicy.js]

首次微型文件测试在受限执行环境下失败，日志为 `Path element contains invalid character: '}'`，来源是运行环境分配的临时目录名。经执行审批改在正常用户环境中运行同一静态测试后成功。两个结果分别保留为 `provider-smoke.json` 和 `provider-smoke-usercontext.json`。Ghidra 仅解析测试文件，测试文件本身没有执行。

doctor 的 `healthy=true` 对应明确指定的 Ghidra 与 Codex 范围。`environment_healthy=false` 还汇总了未配置的其他 Provider 或客户端，详情保留在原始 JSON，不影响已通过的指定范围检查。

## 当前聊天待生效步骤

当前聊天连接的 REA 进程在配置写入前启动，binary_session 仍报告旧的未配置环境。[REA-CURRENT-CHAT-PROCESS，current-chat-session.json]

需要在 Codex 的 MCP 设置中重启 REA 连接，或重启 Codex，使该连接读取新配置。此后的 binary_session 应显示 Ghidra 12.1.4 可用。新进程已经通过 MCP 握手和独立 Provider 反编译测试。MCP 环境变量与重启配置方式参见官方文档。[OpenAI MCP 配置文档](https://learn.chatgpt.com/docs/extend/mcp?surface=cli)

## Alpha 工程与复核

本轮配置测试采用自建最小 PE，Alpha EXE 与其现有 Ghidra 工程没有参与新导入或全量分析。现有 12.2 工程仍可通过此前直接 Headless 流程读取。REA 的临时导入与现有工程复用是独立事项，此次验证未建立 REA 对既有 Alpha 数据库的直接复用能力。

GPT-6 Astra 已完成独立静态复核，确认返回地址推导、局部固定分支判断及解码候选解释，并补充边界条件。报告的证据标识关系和默认签名措辞已修订。复核文件位于 `C:\Users\cwy66\Documents\Alpha_RE_Analysis\authentication-followup-20261104\astra-review-20261104.md`，Evidence ID 为 AUTH4-ASTRA-REVIEW。

## 配置备份

- 首次变更前为 `C:\Users\cwy66\.codex\config.toml.rea-backup-20261104-224840`。
- 切换兼容版本前为 `C:\Users\cwy66\.codex\config.toml.rea-compatible-backup-20261104-225813`。

配置变更文件记录前后 SHA-256。证据文件摘要见 `artifact-hashes.json`。
