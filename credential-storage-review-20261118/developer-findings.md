# Alpha Windows 安装的凭据与组件文件权限

## 本机发现

现有启动器静态导出显示，组件操作路径构造 auth.ini、Auth、username 和 password，并向辅助函数传递这些参数。两个调用点的解压 .text 文件偏移分别为 7339890 和 7340063。底层写入 API 及返回值含义仍待核验。证据 LAUNCH11B-CREDENTIAL-HANDOFF 见[启动器取证报告](../launcher-static-20261111b/state-and-credential-report.md)。

既有脱敏归档在 auth.ini 的文件偏移 8 与 30 分别记录 username 和 password 字段，两条记录均有非空值。本次没有读取该文件内容；归档只证明当时存在这些字段，未测试值是否可用于登录。证据 AUTH8-CONFIG-001 见[字段记录](../auth-config-20261108/config-schema.json)。

| 本机对象 | 直接适用于对象的 Windows 允许规则 | 依据 |
|---|---|---|
| C:\Alpha_Enhanced\auth.ini | 内置 Users 组有读数据权限；Authenticated Users 组有修改权限。两项均为继承项。 | 掩码 0x001200A9、0x001301BF |
| C:\Alpha_Enhanced\Alpha_Enhanced.dll | 内置 Users 组有一项显式完全控制权限，另有继承的读取权限。 | 显式掩码 0x001F01FF |
| C:\Alpha_Enhanced | Authenticated Users 组具有适用于目录本身的修改权限，其中含创建文件权限。 | 继承掩码 0x001301BF |

证据 ALPHA18-CREDENTIAL-DACL 见[采集时间、对象属性、DACL 摘要及规则](acl-evidence.json)。这三个对象的规则中没有发现适用于该对象的显式或继承拒绝项。DACL 是文件系统安全元数据，无 PE 文件偏移。组 SID 的含义可查[微软 Windows 安全标识符说明](https://learn.microsoft.com/en-us/windows/win32/secauthz/well-known-sids)。

## 影响与适用范围

在多个用户共享这台机器的情况下，上述规则扩大了凭据文件的可读、可写范围，以及组件文件的可修改范围。目录与 DLL 本身均需检查。风险判断限于这次安装；规则由安装器、手动操作还是其他软件设置，目前未知。没有切换到其他用户测试实际访问，也没有观察到凭据泄露、组件被篡改或账号授权被绕过。

## 开发团队修复与验收

1. 将跨组件交接的内容缩减为由服务端签发、可撤销且限定用途和有效期的会话凭证。会话结束后清理；如需在 Windows 上跨启动持久化，采用当前用户范围的 DPAPI，并保存在其专属目录。迁移时处理旧 auth.ini 及升级失败、回滚场景。DPAPI 的保护边界是用户身份，同一用户上下文中的程序仍需按可信边界管理。[微软 CryptProtectData 文档](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)
2. 区分每用户数据目录与组件安装目录。为安装或更新身份赋予写入所需权限，为运行身份保留读取与执行；检查父目录的继承项以及现有 DLL 的显式 Users 完全控制项。在全新安装及从旧版升级两种路径中验证最终权限。
3. 在开发团队的隔离测试机上，以两个普通本地账号和合成凭据验收。用户 A 登录后，用户 B 应无法读写其凭据文件，也无法修改组件安装目录或 DLL；受支持的更新账户仍能正常升级。随后验证登出与撤销会话后旧凭证失效。以上为验收条件，未在用户本机执行。
