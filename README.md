# RustGateway 个人版

**Windows 本机审查复验**　[解压包](dist/RustGateway-HTTPS-x64.zip) · [HTTPS 与长连接](dist/RustGateway-HTTPS-x64/01-Verify-HTTPS.cmd) · [WorkBuddy 内置浏览器](dist/RustGateway-HTTPS-x64/02-WorkBuddy-Browser.cmd) · [结果及限制](docs/workbuddy-acceptance.md)。

本机接收端可按逻辑请求统计上游字节。**原版 WorkBuddy 的 Agent 消息、原模型回复和整机强制保护尚未验证。** 复验包不改系统 hosts、证书信任、网络过滤器或应用配置。请勿向真实模型发送机密资料做试验。

需要开发联调时，参见 [Windows 单服务 HTTPS 与 WFP](windows/https/INTEGRATION.md) 和 [macOS Network Extension](macos/README.md)。联调程序和未签名驱动均不在 HTTPS 复验包中。

**WorkBuddy 接管层 · Windows x64**　[双击只读复验](dist/WorkBuddy-WFP-x64/01-Verify.cmd) · [重新编译与验证边界](windows/wfp/README.md)。当前可核对应用身份、过滤规则和离线回调。驱动未签名、未加载，尚未接管真实消息。

**本机隔离验收版 0.1.0**　只审查到达本入口的请求。模拟接收端是独立进程，返回固定的 `Local receiver OK`。电脑上的其他流量仍按原路径发送。请只用合成数据。

## 在 Windows 上验收

从 [Windows x64 包](dist/RustGateway-Windows-x64.zip) 解压完整目录，或直接进入 [已解压目录](dist/RustGateway/)。无需管理员权限。

| 双击 | 可以检查什么 |
|---|---|
| [RustGateway.exe](dist/RustGateway/RustGateway.exe) | 打开本机页面，手动提交并查看接收端实际累计请求数和字节数 |
| [01-Verify.cmd](dist/RustGateway/01-Verify.cmd) | 自动检查普通消息、末段、工具回填、故障、附件、离线 OCR、WebSocket 与 Windows 右下角通知 |
| [02-Codex-CLI.cmd](dist/RustGateway/02-Codex-CLI.cmd) | 只在临时空目录里调用已安装的兼容 Codex CLI，检查正常、阻断及修改后重交 |
| [03-Benchmark.cmd](dist/RustGateway/03-Benchmark.cmd) | 对比十路并发下的直接访问、本机入口和核心审查耗时 |

手动验收时按顺序试“普通问题”“工具密钥”“普通问题”。三次点击“审查并发送”，累计请求数应依次为 **1、1、2**。第二次出现拦截提示，关闭提示不会重发。选择附件时可以从程序旁的 `examples` 同时选取 01、02、03 三份 Word。把第三份替换为 05 后重新选择整组再提交。

关闭启动窗口可结束本次会话。页面刷新后若凭证失效，重新启动即可。启动链接只供本人临时使用，请勿转发或录入日志。

## 在 macOS 上复核

[macOS 13.3+ 候选包](dist/RustGateway-macOS-preview.tar.gz) 包含 Apple Silicon 和 Intel 两个架构。已交叉构建，**尚无真机运行记录**，无开发者 ID 签名或公证。设备策略允许时，解压后在 `RustGateway-macOS` 目录运行 `./RustGateway verify`。出现 `FAILED` 或 `OCR SKIPPED` 都不能计为完整通过。若系统拒绝运行，请保留安全设置。详见[真机复核说明](packaging/macos/README.txt)。

两个压缩包的 [SHA-256 校验值](dist/SHA256SUMS.txt) 可用于核对文件完整性。

## 本机资料和接口

- 默认会话内置[合成登记策略](examples/synthetic/policy.json)、两份 Word、客户表和一张已单独核验的合成画面。修改样例文件不会改变内置快照。
- 在程序目录的交互终端运行 `./RustGateway.exe demo --policy ./examples/policy.json` 可登记磁盘上的合成资料，打开终端显示的临时链接。策略中引用同目录的文件。此配置未登记可放行画面。资料缺失或解析失败时不会启动半套策略。运行中源文件改变会阻止后续放行，重新加载需停止并再次启动。
- `serve 本机端口 --policy 策略文件` 面向自有隔离接收程序。目标固定为本机 IPv4 回环，端口范围 1024 至 65535。省略策略时仅启用通用规则。请先确认该端口由自己的受控进程独占。入口不代转认证头，不跟随重定向，不自动重发。
- 接入程序通过本次会话的 Bearer 凭证调用受限的 Responses、Chat Completions、Messages、Embeddings 或 Files 协议。仅支持一请求一连接的 HTTP/1.1 和逐条等待回复的 Responses WebSocket 子集。不支持的结构或无法完整验证的引用会被拒绝。

## 查验范围

[本次验收记录](docs/acceptance.md) · [规格和 66 个书面场景](openspec/README.md) · [开发约束](AGENTS.md) · [Windows 包内说明](packaging/windows/README.txt)

在已有 Rust 工具链的环境中，基础构建和验证使用 `cargo build --locked --release` 与 `cargo test --locked`。本地构建产物需要同目录的完整 `ocr` 文件夹才能验证图片。Windows 全量验收还需本项目的发行目录、交互桌面与兼容 Codex CLI，具体条件见验收记录。
