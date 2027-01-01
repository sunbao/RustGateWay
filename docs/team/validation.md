# 团队配置验收记录

范围为[团队手册](README.md)所列八个项目角色与 [A00](A00.md) 入口。以下结果仅对应本次文件版本。

| 检查层次 | 方法和实际结果 |
|---|---|
| TOML 解析 | 用本机 Python 3.11 自带的 tomllib.load 以二进制只读方式逐份解析 A01 至 A08。8/8 成功，八次均返回 `dict_keys(['name', 'description', 'developer_instructions'])`，命令退出码 0 |
| 字段与职责 | 用 PowerShell Select-String 列出字段，人工对照[官方格式](https://learn.chatgpt.com/docs/agent-configuration/subagents)和手册。八个非空名称与文件名主干一致，互不重复，描述覆盖 A01 至 A08，指令均有职责和交接要求 |
| 调度与权限 | 根入口保留当前阶段及 CodeGraph 区块。A00 无 TOML，八份均禁止再委派。A07、A08 分别只读回报。无模型、权限、个人路径或提供方覆盖，未写项目 config.toml。未验证运行时强制隔离 |
| 主会话入口 | 2026-12-31 在项目根使用 Codex CLI 0.162.1 的 `debug prompt-input` 只读查看主会话输入。结果含“A00 技术总监”和 `docs/team/README.md`。这证明主会话可以读到协作入口 |
| 角色发现 | 本机 CLI 报告 `multi_agent` 功能启用。只读 `config/read` 返回配置但未列出八个角色名。主会话入口可见和 TOML 解析成功均不能证明客户端完成了八个角色的注册、选择和派单。这三项仍待实际会话验证 |
| 运行范围 | 未启动子代理、多人协作、自动化或产品测试。未检验真实接管、网络阻断或系统兼容性 |

## 书面走查

| 输入 | 按规则推演的处理 | 判定 |
|---|---|---|
| 只有本地代理向模拟接收器发送成功 | A07 标注受控验证，A08 指出缺少自动接入与直连阻断证据，A00 不宣布被动安全已成立 | 门槛未过 |
| A01 与 A03 同时要求写一个文件 | A00 暂停该文件写入，保留现有改动，指定唯一写入者，另一人只提建议，交接后才能换人 | 禁止并写 |
| 用户关闭拦截弹窗 | A05 核对原请求已终止，A07 要求关闭及重试后上游仍为零应用字节的证据，修改重提重新审查 | 关闭不放行 |
| 下游尚未启动 | 上游只回复 A00，A00 保留任务摘要，材料齐全后再派单 | 无需角色同时在线 |
| 两个文件使用不同请求标识 | A03 提出映射，A00 确认前暂停依赖该接口的工作 | 不能仅按文件划分并行 |
| A07 通过但 A08 发现未审外发 | A00 保留两份意见，退回责任人，整改后按新版本复核 | 阻塞未解除不能通过 |
| 复核期间变更材料 | A00 另编版本，列明受影响项和回归范围，重新分发 | 不拼接不同版本结论 |

以上为书面推演，未观察实际执行。复用后按手册重新核对路径、角色加载和授权范围。

## 协作流程修订后复查

逐份重新解析八份 TOML，均返回上述三个字段。PowerShell 按名称分组得到八组，每组一项，八份均匹配“handoff.md 只向 A00”。Resolve-Path 确认六份团队文档和八份角色文件存在。人工对照[流程](workflow.md)、[交接模板](handoff.md)和[职责表](responsibility.md)检查了测试归属、提前复核和整改路径。本轮未重复主会话入口与角色发现检查，未测实际调度。

## ZCode 侧移植记录

2026-12-31 将八份 TOML 转换为 `.zcode/agents/*.md`，供 ZCode 客户端加载。A00 入口不变，ZCode 同样读取根 `AGENTS.md`。以下仅对应本次文件版本。

| 检查层次 | 方法和实际结果 |
|---|---|
| 文件与解析 | 新建 8 份 `.md`，UTF-8 无 BOM、LF 换行。frontmatter 仅 `name`、`description`、`model`、`tools` 四个单行顶层键，`tools` 为行内数组，写法对照官方 pdf 插件自带角色 `agents/visual-judge.md` |
| 与 TOML 对照 | 用本机 Python 3.11.9 以 `-I -X utf8` 隔离模式逐份读取，并用 tomllib 解析同名 TOML 比对。8/8：`name` 与文件名主干及 TOML `name` 一致，`description` 与 TOML 相同，正文以 `developer_instructions` 原文开头，其后追加一段 ZCode 适配说明。`.zcode/agents` 下无多余文件，脚本输出 `ALL OK` |
| 模型与工具 | 按角色分档，均在 individual-coding-plan 内：A01、A02、A03、A07、A08 为 `account:bigmodel-individual-coding-plan/GLM-5.4`，与主会话一致；A04、A05、A06 为 `account:bigmodel-individual-coding-plan/GLM-5.3`。依据是优先角色与独立复核出错代价高，按需角色当前让位于核心门槛；未使用 Flash。未设 `thoughtLevel`，用模型默认档位 max。A07、A08 为 `[Read, Bash]`；A01 至 A06 为 `[Read, Bash, Edit, Write, TodoWrite, WebFetch, WebSearch]`。八份均不含 Agent 及会话、调度工具。`model` 含个人套餐标识，分享时需按目标环境改写。Bash 仍是 shell，白名单不是操作系统隔离；运行时是否按白名单拦截未验证 |
| 主会话入口 | 本会话系统指令含“主会话担任 A00 技术总监”和 `docs/team/README.md` 引用，证明 ZCode 主会话可读到协作入口 |
| 角色发现 | 运行时 `zcode.cjs` 中存在“角色模型、推理档位和工具来自 `.zcode/agents/*.md` frontmatter”的说明，证明路径正确。文件建成后，本会话随即收到更新的可用角色列表，八个子类型齐全，各自工具列表与 frontmatter 白名单完全一致，证明本会话内热加载和注册成立。用户在设置 → Subagents 首次查看时角色未匹配模型，随后补写 `model` 字段；补写后的界面显示待用户复核 |
| 派单 | 未启动任何子代理。[手册](README.md)“加载和复用”第 3 步要求另获运行授权后试派，尚未执行 |
| 运行范围 | 未修改产品代码、`AGENTS.md`、handoff、responsibility、workflow，未运行产品测试。README 角色表每行增加 zcode 链接，“加载和复用”第 1、3 步补 ZCode 口径 |
