# WorkBuddy 接管层 · Windows x64

**当前只交付编译和离线复验。** [双击复验](../../dist/WorkBuddy-WFP-x64/01-Verify.cmd)不安装驱动、不操作 WorkBuddy，也不发送模型请求。可以使用普通账户运行。若要匹配本机应用，让原版 WorkBuddy 保持启动即可。

## 怎样判断结果

| 检查 | 实际调用 | 能证明的范围 |
|---|---|---|
| 应用身份 | WinVerifyTrust、FwpmGetAppIdFromFileName0 | 运行中的唯一版本目录、腾讯签名和 Windows AppId。未启动、存在多版本或校验失败就不准备规则 |
| 规则生成 | 两组 Windows 原生重定向和直连阻断结构 | 已匹配应用时在内存生成 4 条，写入 0 条。字段读取权限不足会单独报告 |
| 普通套接字反例 | IPv4 和 IPv6 本地 TCP、WSAIoctl | 缺少系统重定向上下文的连接被拒绝，合成的 48 字节仍在接收缓冲区 |
| 内核回调模拟 | 同一份 DriverEntry、连接判断、卸载代码，系统函数由测试实现替代 | 两个地址族的本地目标、原始地址记录、回环处理、异常拒绝、部分注册失败清理 |

默认程序的 `check` 和 `verify` 分别输出仅含状态的 JSON。即使组件存在，也始终返回 `protected=false`。本机包内的 `.sys` 未签名，禁止在工作机上加载。

## 重新编译

在仓库根目录用普通权限的 PowerShell 7 执行。本机已准备的专用临时工具目录可直接复用。

```powershell
.\windows\wfp\build.ps1 -ToolRoot "$env:LOCALAPPDATA\Temp\rustgateway-01a2c68f-core"
.\dist\WorkBuddy-WFP-x64\01-Verify.cmd --no-pause
```

换电脑时需要 x64 Windows Rust 工具链、Cargo、rust-lld 和 [Microsoft.Windows.WDK.x64 10.0.26100.6584](https://www.nuget.org/packages/Microsoft.Windows.WDK.x64/10.0.26100.6584)。本机验证使用 Rust 1.101.0、x86_64-pc-windows-gnu。可通过 `-WdkPackage` 传入该版本的原始 NuGet 包，或通过 `-WdkLibDir` 指向含两个 x64 导入库的目录。脚本核对散列，既不安装 WDK，也不签名或启动驱动。

```powershell
.\windows\wfp\build.ps1 -WdkPackage .\Microsoft.Windows.WDK.x64.10.0.26100.6584.nupkg
cargo test --locked --bin workbuddy-wfp --test wfp_classify --test windows_egress
cargo test --locked --features workbuddy-trial --bin workbuddy-wfp --test wfp_classify --test windows_egress
```

## 还差哪些真机证据

编译脚本把可写规则的测试版单独放在 Cargo 目标目录的 `wfp-build` 下，未放进复验包。该版本要求已运行的 RustGatewayWfp 内核服务、过滤层权限和交互确认。它只为当前受检的 WorkBuddy-app.exe 准备 TCP 443 重定向和非回环直连阻断。动态会话退出后临时规则撤销，不能保证应用不重试。

真实接管需要获得合规签名、安装授权并核实系统产生的重定向记录。未验证既有长连接、其他可执行文件、本机中继和全机覆盖。`trial --block-only` 即使收到有效记录也只关闭连接。

单独构建的 [WorkBuddy HTTPS 联调版](../https/INTEGRATION.md) 提供 `wfp-review`。它先验证系统交付的上下文、来源与目标，审查后在上游套接字上设置原重定向记录，再独立验证上游 TLS 身份。参阅微软的 [WFP 重定向记录](https://learn.microsoft.com/en-us/windows/win32/winsock/sio-query-wfp-connection-redirect-records)。本机仅验证普通连接缺少这些记录时会被拒绝。真实驱动交付、原模型正常回复及模型侧逐请求零字节证据都未通过验收。
