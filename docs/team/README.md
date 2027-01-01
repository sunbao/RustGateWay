# RustGateway 团队手册

主会话执行 [A00 分工规则](A00.md)，不另建调度角色。先看[本次配置验收](validation.md)了解哪些步骤已有证据。**需求只在 OpenSpec 管理，开发只用 Superpowers 技能**，环节与技能的对应见[协作流程](workflow.md)。RustGateway 开发者同时阅读项目根的 `AGENTS.md` 与 `openspec/README.md`。独立分享包不携带这两份项目文件，其他项目以自己的协作约定和正式规格为准。

## 按两个变更推进

在项目根运行 `openspec view` 看进度，`openspec list` 看完成数。正式行为查 `openspec/specs/<能力>/spec.md`。下表仅索引当前变更，路径相对于 `openspec/changes/`。先查各变更的 `tasks.md`，再查对应的 `specs/gateway-access/spec.md` 及相关能力增量。

| 顺序 | 变更目录 | 需求索引 | 场景索引 |
|---|---|---|---|
| 1 | `local-gateway-access` | REQ-017、REQ-018 | AC-067 至 AC-074 |
| 2 | `llm-egress-steering` | REQ-019 | AC-075 至 AC-080 |

A00 按[派单模板](handoff.md)引用变更、任务号和[适用技能](workflow.md)。只对已归档或已确认实施的变更安排授权范围内的开发。未决事项留在 OpenSpec 评审，任务勾选数不能替代验收证据。

## 选人和交接

先按[职责表](responsibility.md)选人，按[协作流程](workflow.md)安排依赖，用[派单与交接模板](handoff.md)记录结果。优先 A01、A02、A03、A07、A08。每批最多三名子角色，按可用名额缩减。A04 至 A06 按需选用。

所有角色只回复 A00。下表的下游角色由 A00 转交材料，无需同时在线。

| 编号与职责 | 角色（Codex · ZCode） | 交付内容与下游用途 |
|---|---|---|
| A01 Windows 出口控制与进程归属 | [rg_network](../../.codex/agents/rg_network.toml) · [zcode](../../.zcode/agents/rg_network.md) | 调用方归属、目的地清单与直连阻断，供 A02 关联请求 |
| A02 自动接入与逻辑请求 | [rg_protocol](../../.codex/agents/rg_protocol.toml) · [zcode](../../.zcode/agents/rg_protocol.md) | 各应用接入点与请求轮次，供 A03 设计配方 |
| A03 Rust 架构 | [rg_core](../../.codex/agents/rg_core.toml) · [zcode](../../.zcode/agents/rg_core.md) | 网关转发、配方格式、失败保护证据 |
| A04 数据安全 | [rg_data](../../.codex/agents/rg_data.toml) · [zcode](../../.zcode/agents/rg_data.md) | 资料、OCR 与同记录判定反例，供 A03 核对 |
| A05 桌面客户端 | [rg_desktop](../../.codex/agents/rg_desktop.toml) · [zcode](../../.zcode/agents/rg_desktop.md) | 通知时序和会话隔离，供 A07、A08 复核 |
| A06 macOS | [rg_macos](../../.codex/agents/rg_macos.toml) · [zcode](../../.zcode/agents/rg_macos.md) | 系统接入和真机条件，供 A07 复核 |
| A07 独立测试验收 | [rg_acceptance](../../.codex/agents/rg_acceptance.toml) · [zcode](../../.zcode/agents/rg_acceptance.md) | 只读核对正反例、回归和缺证，直接报 A00 |
| A08 安全审计 | [rg_audit](../../.codex/agents/rg_audit.toml) · [zcode](../../.zcode/agents/rg_audit.md) | 只读检查出域、权限、故障及隐私，直接报 A00 |

每个 ZCode 角色文件末尾的“ZCode 适配”段写明：需求以 `openspec/` 为准；开发角色按 `test-driven-development` 与 `verification-before-completion` 工作，A03 另用 `systematic-debugging`；A07、A08 只读按 `verification-before-completion` 取证。Codex 版 TOML 无此段，由派单引用[协作流程](workflow.md)。

工具回填疑似漏审时，A00 汇合 A01 的进程证据和 A02 的轮次清单，交 A03 核对放行依据。涉及整改时先请 A07 列反例、A08 查风险，整改后分别复核同一版本。若争议只涉及关闭提示，A00 将 A05 的事件时序分别交 A07 核对重发、A08 检查跨用户泄露。

## 可复制派单

以下示例会请求委派，仅在获准后使用。

> 请主会话担任 A00，委派 rg_protocol 负责工具回填边界复核。可写范围为空。输入为项目根约定和 REQ-003。按首轮、预上传、自动上下文、第二轮工具返回及重试列出接收方、审查点、最早外发点和证据缺口。每项需给出规格位置，无法确定就标未验证。禁止运行产品、接触真实数据、联网验证、改配置或再委派。只在回复中移交 A00，由 A00 转给 rg_core 核对失败分支。

> 请 A00 将上一批同一版本的脱敏证据分别交给 rg_acceptance 和 rg_audit。两人可写范围均为空，禁止改动、运行产品、读取真实数据或再委派。前者逐项报告预期、实际、正反例和回归缺口，后者独立报告出域、权限、失效和隐私风险。每项附证据位置或标明缺证，分别直接回复 A00。没有材料就报告待核。由 A00 汇总结论和下一位责任人。

## 加载和复用

1. 同项目分享时保留隐藏目录中的八份角色定义、整个团队手册及根入口。Codex 读 `.codex/agents/*.toml`，ZCode 读 `.zcode/agents/*.md`，两份正文同源，改动任一角色时同步更新；ZCode 版写明了 model 并按角色分档（优先角色与独立复核用旗舰，按需角色用上一代），换环境时改为当地可用模型。分别对照 [Codex 官方格式与权限说明](https://learn.chatgpt.com/docs/agent-configuration/subagents)与 ZCode 角色 frontmatter 检查同名角色冲突。不要覆盖已有配置。职责只读不提供操作系统隔离：ZCode 版以 tools 白名单移除写入和派单工具，Bash 仍是 shell；Codex 版完全继承主会话权限。
2. 在目标项目根打开支持自定义角色的客户端。目录未受信任或组织策略禁用时，保持原设置，不能假定配置生效。若客户端提供角色列表，逐项核对注册名和描述。能读文件或复述名称仅证明文件可见。
3. 仅在另获运行授权后，用上面的第一单试派，核对客户端实际选用的角色类型、活动记录和交接内容。Codex CLI 的 `/subagents` 可查看活动线程；ZCode 在设置 → Subagents 核对八个注册名，活动以后台任务通知为准。逐个核对其余角色，记录版本和结果。若只显示通用角色或无法确认类型，保留未验证结论。
4. 无法加载时，由主会话按对应 TOML 的指令逐项人工走查，注明单人代行。需要独立判断的两项留给独立复核者，不宣称多人已运行。
5. 跨项目先审阅目标规则，再选择性复制角色和手册，按 [A00 说明](A00.md)合并入口。替换领域术语、核心目标、规格链接和派单输入，保留当地授权边界。没有 OpenSpec 时映射到目标项目已批准的需求和验收材料。缺少依据时仅列待确认项，不沿用本项目开发授权。复制后重新验收。
