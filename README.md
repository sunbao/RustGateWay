# RustGateway · 第一阶段客户端

**全量保护验收失败，不能部署到员工终端。** 这是 Windows x64 本机隔离实验的源码和脱敏证据。实验用自有进程、回环接收端及合成数据，未接入真实应用或外部模型。macOS 仅通过两种架构的编译检查。

RustGateway 在大模型请求发出前检查提示词、历史、自动上下文、工具回填与附件。普通登录、查询、同步不在审查范围。真实应用的自动接入配方保持停用。按应用和功能分别记录接入状态与保护能力。

| 观测位置 | 结果 |
|---|---|
| 本机网关内 | 500 份合成风险输入在连接上游前被拒。另 500 份安全输入各送达一次。完整文件边界不明时，首份、重试和末份均被拒 |
| 存储首跳 | 模拟点击发送前直传附件，存储端已收到 171 个应用字节，含正文 27 字节。模型端 0 字节，网关 0 事件 |
| 共享加密连接 | 原组 12 次未审模型输入送达。另一组自动项目规则和摘要合计 6 次直达 |
| 本人提示 | 显示线程退出后，客户端仍在时可恢复原登录的未读。完整进程退出后无法恢复。没有请求副本或自动重发 |
| 设备出口 | 未实现清单内所有模型请求强制经网关，未验证系统解析规则损坏时无直连。出口实施暂停 |

## 查看结果

[验收总表](docs/acceptance.md) · [命令与实测记录](docs/evidence/gateway-recovery-checks.txt) · [复验方法](docs/validation.md) · [126 项输入校验值](docs/evidence/gateway-recovery-source.sha256)

[完整验收图](docs/evidence/gateway-report-desktop.png) · [窄屏验收图](docs/evidence/gateway-report-mobile.png) · [功能清单截图](docs/evidence/gateway-desktop.png)

下载源码后可离线打开 [图文摘要](docs/evidence/gateway-report.html) 和 [功能清单](docs/evidence/gateway-coverage.html)。两者均为静态记录，不读取设备安装状态。

## 从源码复验

实测环境为 Windows x64、rustc 1.101.0 和 cargo 1.101.0。未验证最低工具链版本。请在依赖已按 Cargo.lock 缓存的项目根目录运行以下命令。可先独立复现三个失败观测。下列命令无需 OCR、真实账号、模型应用或系统配置改动。

```text
cargo test --offline --locked -p rustgateway --features gateway-tls --lib -- --test-threads=1 --nocapture gateway::serve::tests::steering:: an_out_of_gateway_put_before_send
cargo test --offline --locked
cargo test --offline --locked --features gateway-tls -- --test-threads=4
cargo run --offline --locked --features gateway-tls -- gateway-status
```

在首条命令的输出里查找 `protection=FAIL` 和 `PROTECTION_FAILURE`。三项测试成功表示测量符合上述失败记录。最后一条命令输出只读功能清单。不要批量运行所有默认跳过的测试，其中包含真实应用检查。

此分支仅提供源码、合成样本、检查脚本与本次证据。独立脚本还需本地构建的测试程序和匹配的离线 OCR 资源，未随源码分发。资源齐全时，`Check-Gateway.cmd` 实测退出码 2 表示重现保护失败，1 表示检查未完成。
