# WorkBuddy 在首跳前能否交出完整请求

WB-NET-02/v1 · Windows · 2026-12-31 · 只读核对

**当前没有已确认可供 RustGateway 审查原模型完整请求的入口。** 自研驱动签名只影响现有 WFP 路线。先确认谁能在首个外部接收方之前提供完整内容并等待本机裁决，再选择导流方式。

[本次脱敏检查结果](workbuddy-visibility-20261231.json) · [此前官方快捷方式与 WFP 实测](workbuddy-desktop-egress-20261231-2146.json) · [联调入口说明](../../windows/https/INTEGRATION.md)

## 正文能否交给 RustGateway

| 候选路径 | 已核实 | 对本次原模型验收的判断 |
| --- | --- | --- |
| WorkBuddy 自带敏感保护 | [安全中心](https://www.workbuddy.cn/docs/workbuddy/From-Beginner-to-Expert-Guide/Function-Description/Permission-Modes)列出输入框、部分文件读取、执行命令等检测点，提供允许选项。文档还说明默认启用传输加密。 | 有内置保护能力。未找到授权第三方同步检查最终请求的公开约定。不能推断当前模型一定另有业务层加密。 |
| 腾讯 iOA 与 WorkBuddy 企业能力 | [iOA 更新记录](https://ioa.cloud.tencent.com/support/107783017909071872/)记载 11.8.1 起可对 WorkBuddy 发往模型的行为独立配置拦截。[数据安全说明](https://ioa.cloud.tencent.com/support/225746270137200640/)覆盖提问、文件及工具外发。[拦截策略](https://ioa.cloud.tencent.com/support/199737916315598848/)区分审计与拦截，还能配置超时处置。[企业版权益](https://cloud.tencent.com/document/product/1831/138277)另列实时脱敏和外发拦截。 | Windows 四处常规卸载登记未匹配 iOA，不能排除其他部署。没有当前策略、授权或第三方本地接口证据。厂商所称模型前检测未证明早于可能的同步或中转，也未证明交付全部自动上下文。 |
| 已有受信 HTTPS 入口 | [更新记录](https://www.workbuddy.cn/docs/workbuddy/Changelog)中 4.24.2 提及代理环境下支持系统 CA。本次 5.14.2.0 仅核对进程映像与签名。 | 尚无获准的纯 AI 首跳名称、原服务地址及对应审查入口的信任证明。项目与专用工具临时目录都未发现名为 `service.json` 的文件。未检查项目外私有目录、证书库或私钥。未确认真实请求协议。 |
| 自定义提供商和开放平台 | [自定义模型](https://www.workbuddy.cn/docs/workbuddy/From-Beginner-to-Expert-Guide/Function-Description/Model)要求配置提供商。[第三方应用](https://open.workbuddy.cn/docs/third-party-app)文档说明了授权后主动与助理交互的能力。 | 改提供商不符合保留原服务的约束。主动调用接口无法证明能审核用户在原桌面发起的每条消息。 |

## 导流能否直接启用

- **当前未启动。** 联调程序与[既有构建清单](workbuddy-windows-build-20261231.json)的摘要一致。检查时未见同名进程、本机双栈回环或任意地址 TCP 443 监听。未发现项目 hosts 标记，有限的厂商名称检查无匹配。这些观察只反映当时状态，未认定真实首跳域名。
- **已有代理，路径未证。** 当前用户 WinINet 手动代理标志为 1，存在代理服务器设置项。没有读取其值或联系代理。不能据此认定 WorkBuddy 使用该代理或该代理获准审查。普通 [HTTP 隧道](https://www.rfc-editor.org/rfc/rfc9110.html#section-3.7)只搬运数据。
- **现有 hosts 入口缺权限，且不能复用预置映射。** [联调程序](../../src/win_egress/transport.rs#L280)先加载授权配置，随后要求双栈监听，启动 hosts 分支时会写系统文件并检查解析结果。[映射检查](../../src/secure/hosts.rs#L81)遇同名映射或项目遗留标记就拒绝。本轮禁止改 hosts，未尝试写入或绑定。仅改变解析也管不到所有既有连接或不依赖本机解析的路径。
- **签名驱动也不能补齐正文。** [WFP 重定向](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/using-bind-or-connect-redirection)把连接交给代理。两个入口共用[发送进程核验](../../src/win_egress/transport.rs#L169)、[单服务配置](../../src/secure/profile.rs#L22)和 [TLS 审查](../../src/secure.rs#L241)。实际发包进程需匹配已核验的应用映像。当前实现限定单域名、固定公网地址、HTTP/1.1 和特定 WSS 路径。[报文解析](../../src/http.rs#L315)限制请求头且会处理认证头。不能以当前账号的真实凭据作测试，不能对混合服务解密。若只有不可识别的业务密文、其他发送进程或专用 HTTP/2 协议，当前实现不能完整审查。

## 下一次只验证一条正常问题

优先向已授权的服务管理方确认以下两项中的任一项。只需非秘密的能力说明和授权范围，不提交账号、令牌或私钥。

1. 厂商支持的本机同步审查接口，明确在用户内容首次离开本机前提供完整逻辑请求及自动上下文，隔离凭据，等待审查结果，故障拒绝。
2. 当前原服务已走的专用受信审查入口，提供可核验的首跳业务范围、协议、信任和原配置路由证明，支持本机审查且隔离凭据。如果入口在外部云端才看到正文，不能满足本机首跳前审查。

两者均须有独立出口观察点。先核对授权、关联标识及审查失败时的处置，满足条件后在空白任务发送一条无害随机标识题。按同一请求关联实际发送进程、正文及自动上下文检查完成时间、首个外发应用字节时间、独立接收次数与原模型回执。只保留脱敏结果。一次正常请求成功后才验风险、重试与工具回填。按 [REQ-002、REQ-003](../../openspec/specs/protocol-inspection/spec.md) 和 [NFR-001](../../openspec/README.md) 判定。

本轮未发题，未采集业务流量。上游字节、次数、原模型回执均未测。
