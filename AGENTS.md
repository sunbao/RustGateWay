# RustGateway 项目协作约定

## 当前阶段

**个人版接入模型重建：本机网关、客户端自动接入、大模型出口控制。** 用户于 2026-12-31 至 2027-01-01 确认新方向。顶层目标：终端上任意形式的 Agent、网页、桌面应用发出的大模型请求都须经审查识别才放行，且不改动第三方产品结构。产品是被动安全：终端使用者只负责按公司安排安装，不配置、不选择，安装即受规则约束。v0.4 的整机接管路线（驱动重定向、本机根证书、全通道默认拒绝）在自身约束下无法落地，原配置真实应用的首跳接管证据为零，已退出个人版范围，接管层代码保留不删除。

方向通过两个 OpenSpec 变更落地：先 `local-gateway-access`（网关、自动接入配方），再 `llm-egress-steering`（出口控制，使改回配置等于阻断）。两者都落地后被动原则才成立。实施按各变更的 tasks.md 推进，先验证失败再实现，交付前复验。企业平台仍为设计范围。

- 允许编写 Rust 核心及其必要的测试、运行入口、自动接入配方与验收材料。用隔离的本机接收端和合成数据，限定开发工具在项目或专用临时目录，禁止修改全局环境。
- 不接触真实对话、凭据和业务库，不采集日常流量。开发期间不修改第三方软件配置、系统代理、证书信任、解析规则、驱动或整机网络；实测接入点或解析规则前先征得同意，并只在本机隔离环境进行。不得绕过应用保护，不得修改任何应用的程序、二进制或安全选项。
- 按真实证据区分已验证可审查、仅能阻断、待验证、未覆盖。不得把一个本地入口写成全机保护，不得用规格校验或跨平台编译代替功能实测。
- 真实上游验收需要测试账号与网络授权，另行取得。
- 新产品范围仍先讨论和明确决定。需求确认本身不自动开启变更任务清单以外的开发。

## 先读什么

1. [规格与追踪总表](openspec/README.md)列出需求来源、优先级、主规格、关联验收、非功能目标和待评审边界。结合当前问题只读取相关能力与交叉引用。
2. [产品设计](docs/design.md)解释背景、用户流程与候选技术路线。[内容审查说明](docs/content-review.md)解释资料处理和示例。[验收方法](docs/validation.md)说明未来如何取证。
3. 正式产品行为和验收场景以 `openspec/specs/<能力>/spec.md` 为准。未决提议放在 `openspec/changes/`。设计稿、策略样例和讨论记录不得覆盖规格。发现矛盾时标明具体编号，按用户最新决定处理，未决定的差异保留待评审。

## Superpowers 如何管理讨论与开发

需求规格只在 OpenSpec 中管理，开发只用 Superpowers 流程。两者都是本机已安装的技能，不得另起一套流程或在 OpenSpec 之外维护需求正文。

- **OpenSpec 管需求。** 提案、差异规格、设计说明、任务清单都在 `openspec/changes/` 下，用 `openspec-propose` 创建、`openspec-validate --strict` 校验、`openspec-update-change` 更新、`openspec-archive-change` 归档。正式行为以 `openspec/specs/<能力>/spec.md` 为准。手册、设计稿、验收方法只指向 OpenSpec，不复制需求正文。
- **Superpowers 管开发。** 按 `using-superpowers` 的顺序推进：`brainstorming` 澄清需求 → `writing-plans` 从变更的 tasks.md 出实施计划 → `executing-plans` 或 `subagent-driven-development` 执行 → 每个任务先 `test-driven-development`（先写失败测试再实现）→ 遇故障用 `systematic-debugging` → 完成后 `requesting-code-review` 与 `receiving-code-review` → `verification-before-completion` 复验 → `finishing-a-development-branch` 收尾。并行只读调查可用 `dispatching-parallel-agents`。

使用 Superpowers 的需求澄清、设计复核、按范围制定计划、先验证失败再实现及交付前复验。OpenSpec 承载正式需求，避免重复维护。
1. **理解情境。** 先读已有规格和结论。确认谁在什么操作中遇到了什么问题。已确定的事项不重复询问，明确的整理任务直接处理。
2. **澄清影响。** 只有缺失信息会改变产品行为时才提问。优先用一个具体场景区分选项，例如关闭提示后原请求是否仍被阻断。清楚区分用户决定、设计推导、待验证能力和建议值。
3. **讨论取舍。** 对影响范围、数据出域、用户体验或兼容性的选择，说明正常、风险与故障三种结果，给出建议和代价。不要把建议写成用户已确认的要求。
4. **记录与复核。** 已授权整理的结论进入 OpenSpec 变更。新增或改变产品行为时先写变更理由、涉及的既有编号和场景差异。请独立读者按用户视角查找歧义、遗漏和冲突，记录需用户决定的问题。文档复核不执行代码。
5. **按授权范围执行。** 只对已归档或已确认实施的变更推进，记录可复验的输入、期望结果和实际证据。新提议仍停在 OpenSpec 设计评审。

## OpenSpec 维护要求

- 使用本项目本地 OpenSpec 根目录，正文用简体中文，保留规范要求的英文结构标题、SHALL 或 MUST 和场景关键字。不得切换到其他项目的共享规格库。
- 每项功能用稳定的 REQ 编号，每项非功能目标用 NFR 编号。每个 AC 对应同号 TC，TC 仅作未来验证的引用。每个编号只有一个正文定义，跨能力引用回原场景。旧编号不改名、不复用。
- 规格写清主体、触发条件、动作、信息可见范围和异常边界。验收写成可观察的前提、操作和结果。区分“命中风险”“检查未完成”“只可阻断”“保护失效”。
- 提议改变既有行为时，通过 OpenSpec 创建独立变更，按需维护提案、差异规格与设计说明。不得把提议当作已交付能力。已经确认的既有行为可按当前范围实施。单纯纠错、链接修复和用户明确委托的既有结论整理可以直接维护目标文档。
- 保持总表和引用同步。用 OpenSpec 的严格模式检查规格结构，再核对需求到场景的双向关系、编号唯一性、跨平台一致性及未决项。文档校验不能证明网络接管、识别率或兼容性。

## 产品边界

- Rust 为约定开发语言，个人版先覆盖 Windows 和 macOS，企业版后续统一下发策略。不改动任何第三方产品结构：不修改应用的程序、二进制或安全选项，不注入，不绕过应用保护。客户端可以自动写入应用文档化的接入配置，记录原值，卸载恢复，并向使用者披露。
- 被动安全。终端使用者只负责安装，不配置、不选择、不逐项同意，安装即受规则约束。不提供使用者级暂停或临时绕过。使用者改回接入配置的结果是阻断而非绕过。
- 任意形式的大模型请求都须经审查识别才放行。发往大模型目的地的请求只能经网关离开终端，读不到的一律阻断。只管大模型目的地，不恢复全机默认拒绝，不以扩大普通业务解密范围换取兼容性。固定证书、自带根证书、端到端加密的应用只能阻断。
- 外发前检查所有内容与附件，包含图中文字、工具回填和预上传。仅已完整审查通过的内容可发往外部。命中即终止原请求，右下角仅向本人提示，关闭不放行，修改后重新提交。
- 如实披露覆盖。按应用和功能分别显示已验证可审查、仅能阻断、待验证、未覆盖，没有全局“受保护”指示。
- 禁止把真实秘密、原始对话、图片、凭据或个人记录写进文档、日志和示例。

## 团队协作

主会话担任 A00 技术总监，按[团队手册](docs/team/README.md)管理授权、优先级、派单、文件冲突、证据复核和最终结论。仅在明确获准委派时启用专业角色，每批最多三名且不超过可用名额。子角色不得再委派。团队配置不扩大上述授权。

<!-- CODEGRAPH_START -->
## CodeGraph

In repositories indexed by CodeGraph (a `.codegraph/` directory exists at the repo root), reach for it BEFORE grep/find or reading files when you need to understand or locate code:

- **MCP tool** (when available): `codegraph_explore` answers most code questions in one call — the relevant symbols' verbatim source plus the call paths between them, including dynamic-dispatch hops grep can't follow. Name a file or symbol in the query to read its current line-numbered source. If it's listed but deferred, load it by name via tool search.
- **Shell** (always works): `codegraph explore "<symbol names or question>"` prints the same output.

If there is no `.codegraph/` directory, skip CodeGraph entirely — indexing is the user's decision.
<!-- CODEGRAPH_END -->
