# RustGateway

**在大模型拿到内容之前，检查这次请求究竟带走了什么。**

RustGateway 是用 Rust 编写的本机大模型请求审查网关。它检查提示词、对话历史、应用自动附带的上下文、工具回填和附件。普通登录、查询与文件同步不在审查范围内。

[快速开始](#快速开始) · [复现保护失败](#复现保护失败) · [验收记录](docs/acceptance.md) · [贡献指南](CONTRIBUTING.md) · [安全报告](SECURITY.md) · [MIT](LICENSE)

> [!WARNING]
> **开发中，不能部署到员工终端。** 已接入网关的合成请求可以接受审查。共享加密连接和点击发送前的附件直传仍会让未审内容离开应用。真实应用的自动接入尚未启用。

![隔离实验中，交给本机网关的请求经完整审查和身份核验才转发。命中风险或检查不完整时停止发送。](docs/gateway-flow.svg)

## 快速开始

在 Windows x64 上安装 Rust 工具链及匹配的链接器。实测使用 Rust 1.101.0。下面的命令只显示功能清单，无需模型账号、OCR 资源或修改系统设置。首次构建需下载 `Cargo.lock` 固定的依赖，已有缓存时可加 `--offline`。

以下命令检出 `main`。复核尚未合入的改动时，请在待审提交的干净检出目录直接运行 `cargo` 命令。

```powershell
git clone --single-branch --branch main --no-tags https://github.com/sunbao/RustGateWay.git
cd RustGateWay
cargo run --locked --features gateway-tls -- gateway-status
```

输出按应用和功能分列**接入状态**与**保护能力**。前者说明能否接入网关，后者说明能否审查或可靠阻断。当前列出 4 款应用的 29 项功能，均为“不支持自动接入”和“未覆盖”。命令不会扫描本机安装情况。

<details>
<summary>查看 Windows 功能清单截图</summary>

![功能清单截图，主对话、工具回填和附件预上传均标明不支持自动接入及未覆盖](docs/evidence/gateway-desktop.png)

[窄屏截图](docs/evidence/gateway-mobile.png) · [验收摘要截图](docs/evidence/gateway-report-desktop.png)

</details>

## 复现保护失败

在同一目录运行以下命令。测试仅使用本机回环接收端、自有进程和合成数据。

```powershell
cargo test --offline --locked -p rustgateway --features gateway-tls --lib -- --test-threads=1 --nocapture gateway::serve::tests::steering:: an_out_of_gateway_put_before_send
```

查找 `protection=FAIL` 和 `PROTECTION_FAILURE`。**三项测试显示 `ok`，表示它们复现了三条未经审查就能送达的路径。**

| 隔离实验 | 本次隔离复验的接收端记录 |
| --- | --- |
| 共享加密连接 | 12 次未审模型输入送达 |
| 另一条连接的自动上下文 | 项目规则和历史摘要各 3 次未审送达 |
| 发送前附件直传 | 存储端收到 171 个应用字节，含 27 字节正文。模型端 0 字节，网关 0 事件 |

临时端口位数会改变头部长度。模型端为零时，仍要检查存储端是否已经收到文件。作为对照，[网关内的合成实验](docs/acceptance.md)中，500 份风险输入在连接上游前被拒，500 份安全输入各送达一次。

运行默认测试及启用网关的测试，保留默认跳过项。其中部分用例需要真实应用或专用资源。

```powershell
cargo test --offline --locked
cargo test --offline --locked --features gateway-tls -- --test-threads=4
```

[网关修复与限制](docs/acceptance.md#本机网关复验) · [配置故障与上游送达](docs/evidence/gateway-runtime-checks.md) · [复验步骤与源码校验](docs/validation.md) · [首批测量记录](docs/evidence/gateway-recovery-checks.txt) · [变更记录](CHANGELOG.md)

## 路线图

- **本机网关** · 已在专用测试入口验证草稿、附件和发送前失效时的处理。接下来需核实真实应用能否在首次上传前交出完整输入。整个客户端退出后，未读提示仍会丢失。并发延迟仍需改善。
- **应用接入** · 逐个核实每项模型功能的调用方、首个接收端和真实上游。Windows 目前只有隔离实测，macOS 只有编译检查。
- **大模型出口** · 目标是让清单内的模型目的地只能经网关访问，解析规则损坏时停止模型请求，禁止直连。共享连接和存储首跳的反例仍未解决，出口实施暂停。

## 参与项目

欢迎用最小合成样本补充测试、改进复验说明或提交修复。从最新 `main` 建立个人 fork 的工作分支，按[贡献指南](CONTRIBUTING.md)提交 PR。未公开的安全问题请[私下报告](SECURITY.md)。

项目自有代码采用 [MIT 许可证](LICENSE)。[Cargo 依赖](Cargo.lock)各自保留原许可。源码仓库不分发 OCR 运行时、模型或安装包。
