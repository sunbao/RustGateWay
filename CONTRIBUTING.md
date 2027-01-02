# 参与 RustGateway

RustGateway 只审查大模型请求和为这些请求提交的内容。**当前源码仍有未经审查即可送达的路径，不能用作终端防护。** 安全问题请先看[私下报告方式](SECURITY.md)。

## 选择提交方式

- 普通问题可提 Issue。写明使用平台、版本或提交号、脱敏复现步骤、期望结果和实际结果。不要附真实提示词、业务文件、账号或凭据。
- 项目自有代码采用 [MIT 许可证](LICENSE)。请确认你有权公开提交并按 MIT 许可贡献的代码。如引入第三方材料，请注明来源、许可和所需声明。
- 在个人 fork 中从上游最新 `main` 开一个短分支。首次及每次向公开 fork 推送前，逐个检查新增提交、作者信息、文件元数据和日志，排除个人路径、真实数据与构建包。核对远端地址，推到自己的 fork，再[向上游提 PR](https://docs.github.com/en/pull-requests/how-tos/create-pull-requests/creating-a-pull-request-from-a-fork)。一次 PR 只解决一个问题。

| 类型 | 示例 |
|---|---|
| 功能或修复 | `feat/gateway-notices`、`fix/unread-recovery` |
| 测试或文档 | `test/upload-boundary`、`docs/quick-start` |
| 构建或依赖维护 | `chore/update-deps` |

## 提交前复验

只使用自有回环接收端和合成数据。不要修改日常应用、代理、证书或解析设置，也不要连接真实模型。先按[复验方法](docs/validation.md)核对干净的源码。修改后请标明变更文件，保留历史测量所用的校验清单。

- 纯文档改动核对渲染、链接和例子，说明未运行产品测试的原因。
- 代码改动先补能复现问题的测试，再验证修复与正常对照。在锁定依赖已缓存的 Windows x64 环境运行下列命令。所需资源或平台不具备时如实记录缺项。

```text
cargo test --offline --locked
cargo test --offline --locked --features gateway-tls -- --test-threads=4
```

涉及模型外发、预上传或故障停发时，按[三组测量命令](README.md#复现保护失败)分别记录原共享连接、自动上下文、存储直传的预期、实际接收端和应用字节。存储正文与模型端字节分列。缺项标待核，保留已确认的失败。补充正常请求、重试和故障对照。不要批量启用默认跳过的测试，其中有启动已安装应用的用例。

## 提交 PR

报告测试结果和保护结论各一项。测量程序执行成功也可能证明保护失败。保留已知反例，说明还有什么缺口。若改动影响用户，更新[变更记录](CHANGELOG.md)的 `Unreleased` 部分。
