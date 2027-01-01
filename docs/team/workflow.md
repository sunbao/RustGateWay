# 从派单到复核

由 [A00](A00.md) 在主会话维护任务状态。需求只在 OpenSpec 管理，开发只用 Superpowers 技能。每个环节对应下表的技能，子角色在派单中收到技能名时按该技能执行。任何一步都受原授权限制。

## 环节、技能与角色

| 环节 | OpenSpec / Superpowers 技能 | 主责 | 只读参与 | 产出 |
|---|---|---|---|---|
| 1 澄清需求 | `brainstorming` → `openspec-propose` | A00 | A02、A03 | proposal.md，用户确认、设计推导、未决分列 |
| 2 差异规格 | `openspec-propose`（specs）→ `openspec validate --strict` | A00 | A07 列正常、风险、故障反例；A08 标禁止路径 | 增量规格，编号不复用 |
| 3 设计说明 | `openspec-propose`（design） | A03 提方案 | A01、A02、A08 查接口与出域点 | design.md，备选与否决理由 |
| 4 实施计划 | `writing-plans`，从 tasks.md 出发 | A00 | — | 可执行计划，每步含失败测试 |
| 5 实施 | `executing-plans` 或 `subagent-driven-development`，每任务 `test-driven-development` | A01 至 A06 按职责表 | — | 代码与测试，先失败再通过 |
| 6 故障排查 | `systematic-debugging` | 实施者 | — | 根因，不打补丁绕过 |
| 7 代码复核 | `requesting-code-review` → `receiving-code-review` | A00 派，实施者收 | A08 | 复核意见与处置 |
| 8 独立验收与审计 | `verification-before-completion` | — | A07 验收，A08 审计 | 两份独立报告 |
| 9 归档与收尾 | `openspec-archive-change` → `finishing-a-development-branch` | A00 | A07 核对编号追踪 | 总表同步，分支收尾 |
| 并行只读调查 | `dispatching-parallel-agents` | A00 派 | A01、A02、A07、A08 | 各自结论，不互看 |

`using-superpowers` 是入口：会话开始先加载，再按上表进入具体技能。`test-driven-development` 与 `verification-before-completion` 不可跳过。

## 跨角色整改流程

1. **拆分独立问题。** A00 按[职责表](responsibility.md)分配任务编号、前置输入、可写范围和验收标准。每批最多三名子角色，按剩余名额缩减。只启动输入已齐的任务。
2. **提前列反例。** 例如工具回填疑似漏审，A01 查连接归属，A02 列请求轮次，A07 从规格列正常、风险和故障用例。三者可用 `dispatching-parallel-agents` 并行。A00 汇合后，A03 提出关联规则，A08 独立检查最早出域点和失效路径。
3. **确认接口再并写。** A00 记录接口的输入、输出、标识对应关系、失败语义和版本。分歧未解时只暂停依赖该决定的部分。一个文件同时只有一个写入者。接口改变时通知受影响任务，旧版本结果不得直接沿用。
4. **实施并取证。** 仅在获准开发时执行。各责任人按 `test-driven-development` 先写失败测试再实现并复验，用[交接模板](handoff.md)只向 A00 回报。缺少测试授权时明确写未执行。
5. **独立复核。** A00 固定版本和脱敏证据清单，分别交 A07、A08，不预填对方结论。两人各按 `verification-before-completion` 取证后报告，A00 按下表处理。

| 触发条件 | A00 如何处理 |
|---|---|
| 待派单且输入齐全 | 指定唯一责任人，转执行中 |
| 缺输入、超授权或写入冲突 | 标已阻塞，记录缺口、补齐人和恢复条件。条件满足后重新派单 |
| 责任人交付 | 核对版本与证据，齐全转待复核，缺证退回补齐 |
| 验收失败或审计发现阻塞项 | 退回原责任人整改，保留问题编号，更新版本后复核受影响项及相关回归 |
| 两方结论不同 | 保留各自依据，定位争议观测点。证据不足标待核，风险未消除保持阻塞，不按多数表决 |
| 独立复核齐全且验收满足、阻塞项已关闭 | A00 写明通过的范围、版本、证据和未覆盖项。受控验证只能在受控范围内结案 |

## 没有委派权限时

A00 单人按上表逐环节走查，注明单人代行。需要独立判断的两项（验收、审计）保留待核，不宣称多人已运行。
