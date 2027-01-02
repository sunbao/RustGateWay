//! In-memory coverage for one user's gateway. Decisions never depend on this display.
//! Recreate rows on session, policy, provider, recipe or application changes.
use super::config::Protocol;
use crate::Verdict;
use serde::Serialize;
use std::{
    fmt::Write,
    hash::{BuildHasher, RandomState},
    path::Path,
    sync::{Arc, LazyLock},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

const PLATFORM: &str = match () {
    _ if cfg!(windows) => "Windows",
    _ if cfg!(target_os = "macos") => "macOS",
    _ => "其他平台",
};

/// Display keys are process-local. Neither a file path nor a provider address is retained.
/// They are never used to authenticate a process or a service.
static DISPLAY_KEYS: LazyLock<RandomState> = LazyLock::new(RandomState::new);

struct Identity {
    version: String,
    image: u64,
    service: u64,
    function: Option<Function>,
}

pub struct Scope {
    application: &'static str,
    function: &'static str,
    // Only the current, narrowly scoped CLI adapter can report observations.
    // Display-only inventory rows have no route, service or protocol evidence.
    identity: Option<Identity>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Function {
    Conversation,
    ToolResult,
    Draft,
    Summary,
}

impl Scope {
    /// Apply only when the adapter can attribute the specific function.
    /// Multiple operations can legitimately share a single Responses endpoint.
    pub fn for_function(mut self, function: Function) -> Self {
        if let Some(identity) = &mut self.identity {
            identity.function = Some(function);
            self.function = match function {
                Function::Conversation => "主对话",
                Function::ToolResult => "工具回填",
                Function::Draft => "模型草稿",
                Function::Summary => "模型摘要",
            };
        }
        self
    }

    fn has_function(&self) -> bool {
        self.identity
            .as_ref()
            .is_some_and(|id| id.function.is_some())
    }
    pub fn codex_cli(version: &str, image: &Path, service: &str) -> Option<Self> {
        if version.split('.').count() != 3
            || !version
                .split('.')
                .all(|n| n.parse::<u32>().is_ok_and(|v| v.to_string() == n))
            || image.as_os_str().is_empty()
            || service.trim().is_empty()
        {
            return None;
        }
        Some(Self {
            application: "Codex CLI",
            function: "Responses 模型入口",
            identity: Some(Identity {
                version: version.to_owned(),
                image: DISPLAY_KEYS.hash_one(image),
                service: DISPLAY_KEYS.hash_one(service),
                function: None,
            }),
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Unsupported,
    Configured,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Unsupported,
    Pending,
    Connected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protection {
    Uncovered,
    Pending,
    Reviewable,
    BlockOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalidation {
    FormatChanged,
    EvidenceExpired,
    ConfigurationDrift,
    GatewayStopped,
    WriterConflict,
    InvalidStateDirectory,
    Unavailable,
    ReviewInterrupted,
    UpstreamUnavailable,
    Uncontrolled,
    DirectDelivery,
}

/// Kept separately from request outcomes. Only a scheduled reconciliation
/// can restore access after an application fault.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum AccessFault {
    Configuration,
    Receipt,
    Temporary,
    Persistent,
}

impl Invalidation {
    fn needs_delivery(self) -> bool {
        matches!(self, Self::UpstreamUnavailable | Self::ReviewInterrupted)
    }

    fn terminal(self) -> bool {
        !matches!(
            self,
            Self::FormatChanged
                | Self::EvidenceExpired
                | Self::ConfigurationDrift
                | Self::ReviewInterrupted
                | Self::UpstreamUnavailable
        )
    }
}

pub struct Status {
    pub access: Access,
    pub protection: Protection,
    pub issue: Option<Invalidation>,
}

/// Only independent verification of the current, attributed model path may supply
/// these facts. A successful return, a timeout and a single refusal prove none of them.
pub enum Proof {
    DeliveredOnce,
    RiskStoppedBeforeFirstByte,
    StableDenial,
}

/// Distinguish a terminal local outage from a single interrupted review.
/// Provider failures have their own verdict.
pub(super) enum Outage {
    Session,
    Review,
}

#[derive(Clone, Serialize)]
pub struct Observation {
    application: &'static str,
    platform: &'static str,
    version: String,
    image: u64,
    function: Option<Function>,
    protocol: &'static str,
    time: u128,
    count: u64,
    complete: bool,
    // An in-process receipt binds independent evidence to the exact observation.
    // It never leaves the process and is not a grant to send anything.
    #[serde(skip)]
    receipt: Arc<Verdict>,
}

#[derive(Default)]
struct Checks {
    delivered: bool,
    stopped_risk: bool,
    block_only: bool,
}

pub struct Coverage {
    scope: Scope,
    mode: Mode,
    count: u64,
    // A late completion is still a diagnostic, but cannot take the place
    // of a current observation awaiting independent confirmation.
    latest: Option<Observation>,
    current_receipt: Option<Arc<Verdict>>,
    checks: Checks,
    period: Arc<()>,
    // At most one monotonic timestamp per busy worker. No input, credential
    // or caller reference is needed to retire evidence during a stalled check.
    reviews: Vec<Instant>,
    issue: Option<Invalidation>,
    access_fault: Option<AccessFault>,
}

impl Coverage {
    pub fn latest(&self) -> Option<&Observation> {
        self.latest.as_ref()
    }
    pub fn new(scope: Scope, mode: Mode) -> Self {
        Self {
            scope,
            mode,
            count: 0,
            latest: None,
            current_receipt: None,
            checks: Checks::default(),
            period: Arc::new(()),
            reviews: Vec::new(),
            issue: None,
            access_fault: None,
        }
    }

    /// Call only after authenticating the session, process, operation and model route.
    /// This recipe covers one protocol. Discovery, ordinary traffic and other paths
    /// create no event. An early risk finding is not proof of complete parsing.
    pub fn observe(&mut self, path: &str, verdict: Verdict) -> Option<Observation> {
        // A provider attempt follows a complete review, even if its connection
        // failed before the first application byte.
        self.observe_review(
            path,
            verdict,
            matches!(
                verdict,
                Verdict::Sent | Verdict::UpstreamError | Verdict::UpstreamUnreachable
            ),
            Outage::Session,
            self.period(),
        )
    }

    // Keep the old allocation alive until the last in-flight request ends.
    // This identity is process-local, display-only and cannot wrap or be reused.
    pub(super) fn period(&self) -> Arc<()> {
        self.period.clone()
    }

    pub(super) fn watch_review(&mut self, end: Instant) {
        self.reviews.push(end);
    }

    /// The scheduler and worker can both notice a timeout. Only the first
    /// observer consumes the deadline and retires the current proof period.
    pub(super) fn expire_reviews(&mut self, now: Instant) -> bool {
        let count = self.reviews.len();
        self.reviews.retain(|end| *end > now);
        if count == self.reviews.len() {
            return false;
        }
        self.invalidate(Invalidation::ReviewInterrupted);
        true
    }

    pub(super) fn finish_review(&mut self, end: Instant, unavailable: bool) -> bool {
        // Deadlines with identical instants expire together. A timely
        // completion consumes exactly one slot even when instants coincide.
        if let Some(position) = self.reviews.iter().position(|e| *e == end) {
            self.reviews.swap_remove(position);
            if unavailable {
                self.invalidate(Invalidation::ReviewInterrupted);
                return true;
            }
        }
        false
    }

    // A cancelled or disconnected client may not produce another observation.
    // Retire the old receipt too, without clearing a pre-existing outage.
    pub(super) fn discard_proofs(&mut self) {
        self.latest = None;
        self.current_receipt = None;
        self.period = Arc::new(());
        self.checks = Checks::default();
    }

    pub(super) fn set_access_fault(&mut self, fault: Option<AccessFault>) -> bool {
        if self.access_fault == fault || self.issue.is_some_and(Invalidation::terminal) {
            return false;
        }
        // Also reset on recovery: a worker that began during the gap must
        // never be able to certify the new configuration.
        self.discard_proofs();
        self.access_fault = fault;
        true
    }

    pub(super) fn observe_access_fault(&mut self, fault: AccessFault) -> bool {
        // A request may detect a gap but cannot undo the scheduler's escalation.
        if self.access_fault.is_some() && fault == AccessFault::Temporary {
            return false;
        }
        self.set_access_fault(Some(fault))
    }

    pub(super) fn observe_review(
        &mut self,
        path: &str,
        verdict: Verdict,
        fully_parsed: bool,
        outage: Outage,
        started: Arc<()>,
    ) -> Option<Observation> {
        let identity = self.scope.identity.as_ref()?;
        if self.issue.is_some_and(Invalidation::terminal)
            || Protocol::for_path(path) != Some(Protocol::Responses)
        {
            return None;
        }
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_millis();
        self.count = self.count.saturating_add(1);
        let eligible = self.access_fault.is_none() && Arc::ptr_eq(&self.period, &started);
        let observation = Observation {
            application: "codex_cli",
            platform: PLATFORM,
            version: identity.version.clone(),
            image: identity.image,
            function: identity.function,
            protocol: "responses",
            time,
            count: self.count,
            complete: fully_parsed,
            receipt: Arc::new(verdict),
        };
        // A local refusal or a delayed reply from an older request cannot
        // demonstrate recovery. Failures can still reduce the reported scope.
        let needs_delivery = self.issue.is_some_and(Invalidation::needs_delivery);
        if eligible && (!needs_delivery || verdict == Verdict::Sent) {
            self.issue = None;
        }
        match verdict {
            // The review failure retired its period before the local reply.
            // Its delayed callback cannot invalidate a later verified delivery.
            Verdict::Unavailable if !eligible && matches!(outage, Outage::Review) => (),
            Verdict::Unavailable => self.invalidate(match outage {
                Outage::Session => Invalidation::Unavailable,
                Outage::Review => Invalidation::ReviewInterrupted,
            }),
            // The gateway already retired this period at the transport
            // failure. A late, owned callback is diagnostic only.
            Verdict::UpstreamUnreachable if eligible => {
                self.invalidate(Invalidation::UpstreamUnavailable)
            }
            Verdict::UpstreamError | Verdict::Incomplete => self.discard_proofs(),
            _ if eligible => self.checks.block_only = false,
            _ => (),
        }
        // Preserve this observation for diagnosis, never the pre-outage
        // proofs. A terminal issue keeps the row ineligible for new evidence.
        if eligible && self.issue.is_none() {
            self.current_receipt = Some(observation.receipt.clone());
        }
        self.latest = Some(observation.clone());
        Some(observation)
    }

    pub fn confirm(&mut self, observation: &Observation, proof: Proof) -> bool {
        let Some(receipt) = &self.current_receipt else {
            return false;
        };
        if self.issue.is_some()
            || !self.scope.has_function()
            || !Arc::ptr_eq(receipt, &observation.receipt)
        {
            return false;
        }
        match (**receipt, proof) {
            (Verdict::Incomplete, Proof::StableDenial) => self.checks.block_only = true,
            (Verdict::Sent, Proof::DeliveredOnce) if self.mode == Mode::Configured => {
                self.checks.delivered = true;
            }
            (
                Verdict::Privacy
                | Verdict::Credential
                | Verdict::SingleColumn
                | Verdict::SameRecord
                | Verdict::Document,
                Proof::RiskStoppedBeforeFirstByte,
            ) if self.mode == Mode::Configured => self.checks.stopped_risk = true,
            _ => return false,
        }
        true
    }

    /// A stopped service or lost control needs a new, self-checked runtime.
    /// Format and evidence changes start a fresh proof cycle on this path.
    pub fn invalidate(&mut self, reason: Invalidation) {
        if !self.issue.is_some_and(Invalidation::terminal) || reason == Invalidation::DirectDelivery
        {
            self.discard_proofs();
            if reason.terminal() {
                self.access_fault = None;
            }
            // Repairing an application file cannot establish that the
            // provider or the reviewer recovered. Still retire old receipts.
            if reason.terminal()
                || reason.needs_delivery()
                || !self.issue.is_some_and(Invalidation::needs_delivery)
            {
                self.issue = Some(reason);
            }
        }
    }

    pub fn status(&self) -> Status {
        if let Some(fault) = self.access_fault {
            return Status {
                access: if fault == AccessFault::Temporary {
                    Access::Pending
                } else {
                    Access::Unsupported
                },
                protection: Protection::Uncovered,
                issue: Some(Invalidation::ConfigurationDrift),
            };
        }
        let access = match self.mode {
            Mode::Unsupported => Access::Unsupported,
            Mode::Configured
                if self.issue.is_none()
                    && self.current_receipt.is_some()
                    && self.scope.has_function() =>
            {
                Access::Connected
            }
            Mode::Configured => Access::Pending,
        };
        let protection = if self.checks.block_only {
            Protection::BlockOnly
        } else if self.mode == Mode::Unsupported
            || matches!(
                self.issue,
                Some(
                    Invalidation::ConfigurationDrift
                        | Invalidation::ReviewInterrupted
                        | Invalidation::UpstreamUnavailable
                )
            )
            || self.issue.is_some_and(Invalidation::terminal)
        {
            Protection::Uncovered
        } else if self.checks.delivered && self.checks.stopped_risk {
            Protection::Reviewable
        } else {
            Protection::Pending
        };
        Status {
            access,
            protection,
            issue: self.issue,
        }
    }
}

/// The validation matrix is a list of paths to verify, not an installed-app scan.
pub fn unverified_apps() -> Vec<Coverage> {
    const MATRIX: &[(&str, &[&str])] = &[
        (
            "Codex CLI",
            &[
                "模型草稿",
                "自动项目指令",
                "工具回填",
                "历史重放",
                "压缩摘要",
                "附件预上传",
            ],
        ),
        (
            "Codex 桌面端",
            &[
                "模型草稿",
                "工具回填",
                "附件预上传",
                "后台摘要",
                "工具自调模型",
            ],
        ),
        (
            "ZCode",
            &[
                "向模型引用代码",
                "子智能体",
                "向模型上传截图",
                "远程项目模型调用",
            ],
        ),
        (
            "WorkBuddy",
            &[
                "向模型提交文档",
                "标题生成",
                "摘要",
                "记忆筛选",
                "模型回退",
                "加密推理",
            ],
        ),
    ];
    let mut rows = Vec::new();
    for &(application, functions) in MATRIX {
        for function in std::iter::once("主对话")
            .chain(functions.iter().copied())
            .chain(["其他模型功能"])
        {
            rows.push(Coverage::new(
                Scope {
                    application,
                    function,
                    identity: None,
                },
                Mode::Unsupported,
            ));
        }
    }
    rows
}

struct View {
    app: &'static str,
    feature: &'static str,
    access: &'static str,
    protection: &'static str,
    tone: &'static str,
    note: &'static str,
    details: String,
}

// These are checks to perform, not claims about an installed application's behavior.
fn pending_check(function: &str) -> &'static str {
    match function {
        "主对话" => "提交提示词前能否确认网关的接收方身份",
        "模型草稿" => "首次发送的草稿片段是否经过审查",
        "自动项目指令" => "自动附加的项目指令是否完整送审",
        "工具回填" => "工具结果回填后是否逐轮重新审查",
        "历史重放" => "重新提交时是否检查全部历史消息",
        "压缩摘要" => "压缩上下文时是否另行调用模型",
        "附件预上传" => "到达首个接收点前是否已审查完整附件",
        "后台摘要" => "后台摘要是否发起独立调用并经过网关",
        "工具自调模型" => "工具直接调用模型时是否单独送审",
        "向模型引用代码" => "引用的代码与附带上下文是否一并送审",
        "子智能体" => "子智能体使用独立模型时是否经过审查",
        "向模型上传截图" => "发送截图前能否检查图中文字",
        "远程项目模型调用" => "远程执行时由谁在发送前审查模型输入",
        "向模型提交文档" => "文档正文和内嵌图片是否完整送审",
        "标题生成" => "生成标题时提交给模型的内容是否送审",
        "摘要" => "生成摘要的请求是否单独经过网关",
        "记忆筛选" => "是否能核实模型读取的记忆范围",
        "模型回退" => "切换到备用模型时是否重新审查",
        "加密推理" => "无法读取模型输入时能否稳定阻断",
        _ => "还有哪些功能会独立提交模型输入",
    }
}

const PENDING_SCOPE: &str = "版本、执行位置、服务、协议与映像待核实";
const SNAPSHOT: &str = "本版本待核范围快照";
const DISCLAIMER: &str = "未检测本机安装情况，不反映实时运行状态。普通登录和查询不参与统计。";

fn inventory_only(rows: &[Coverage]) -> bool {
    !rows.is_empty() && rows.iter().all(|row| row.scope.identity.is_none())
}

impl Coverage {
    fn view(&self) -> View {
        let status = self.status();
        let access = match status.access {
            Access::Unsupported => "不支持自动接入",
            Access::Pending => "待验证",
            Access::Connected => "已接入",
        };
        let (protection, tone) = match status.protection {
            Protection::Uncovered => ("未覆盖", "none"),
            Protection::Pending => ("待验证", "pending"),
            Protection::Reviewable => ("已验证可审查", "review"),
            Protection::BlockOnly => ("仅能阻断", "block"),
        };
        let note = match status.issue {
            Some(Invalidation::FormatChanged) => "格式变化，需重新验证",
            Some(Invalidation::EvidenceExpired) => "证据已过期",
            Some(Invalidation::ConfigurationDrift) => match self.access_fault {
                Some(AccessFault::Configuration) => "应用配置无法安全改写，已保留原文件",
                Some(AccessFault::Receipt) => "接入记录无法核实，未自动还原",
                Some(AccessFault::Temporary) => "暂时无法核对，期间未覆盖，将自动重试",
                Some(AccessFault::Persistent) => "持续无法核对应用配置，将自动重试",
                None => "配置变更期间未覆盖，原证据已过期",
            },
            Some(Invalidation::GatewayStopped) => "保护异常 · 网关已停止",
            Some(Invalidation::WriterConflict) => {
                "保护异常 · 网关已停止，另一实例正在管理同一接入配置"
            }
            Some(Invalidation::InvalidStateDirectory) => {
                "保护异常 · 网关已停止，接入状态目录不符合要求"
            }
            Some(Invalidation::Unavailable) => "保护异常 · 审查不可用",
            Some(Invalidation::ReviewInterrupted) => "保护异常 · 本次审查未完成，需重新验证",
            Some(Invalidation::UpstreamUnavailable) => "保护异常 · 上游不可用，需重新验证",
            Some(Invalidation::Uncontrolled) => "调用未经过已核实的入口",
            Some(Invalidation::DirectDelivery) => "保护失效 · 发现未经审查的直连",
            None => match status.protection {
                Protection::BlockOnly => "无法完整审查，已核实稳定阻断",
                Protection::Reviewable => "已核实正常送达与风险阻断",
                Protection::Uncovered if self.scope.identity.is_none() => {
                    pending_check(self.scope.function)
                }
                Protection::Uncovered => "此路径尚未验证",
                Protection::Pending if self.current_receipt.is_none() => "尚无调用观测",
                Protection::Pending => match self.current_receipt.as_deref() {
                    Some(Verdict::UpstreamError) => "发送中断，送达状态未知",
                    _ if !self.scope.has_function() => "已观测模型入口，具体功能待核实",
                    Some(Verdict::Incomplete) => "检查未完成，阻断能力待核实",
                    _ => "已核实调用，审查证据不足",
                },
            },
        };
        let details = match &self.scope.identity {
            Some(path) => format!(
                "平台 {PLATFORM} · 版本 {} · 执行位置 本机 · 服务 #{:016x} · 协议 Responses · 映像 #{:016x}",
                path.version, path.service, path.image,
            ),
            None => format!("平台 {PLATFORM} · {PENDING_SCOPE}"),
        };
        View {
            app: self.scope.application,
            feature: self.scope.function,
            access,
            protection,
            tone,
            note,
            details,
        }
    }
}

const EMPTY: &str = "尚无模型路径可供核实";

pub fn render_text(rows: &[Coverage]) -> String {
    let inventory = inventory_only(rows);
    let mut out = if inventory {
        format!(
            "RustGateway · 大模型调用范围（{SNAPSHOT}）\n{DISCLAIMER}\n平台 {PLATFORM} · {PENDING_SCOPE}\n应用\t模型功能\t接入状态\t保护能力\t待核事项\n"
        )
    } else {
        String::from(
            "RustGateway · 大模型调用范围（只读快照）\n应用\t模型功能\t接入状态\t保护能力\t核实情况\t适用范围\n",
        )
    };
    for row in rows {
        let v = row.view();
        write!(
            out,
            "{}\t{}\t{}\t{}\t{}",
            v.app, v.feature, v.access, v.protection, v.note
        )
        .unwrap();
        if !inventory {
            write!(out, "\t{}", v.details).unwrap();
        }
        out.push('\n');
    }
    if rows.is_empty() {
        writeln!(out, "{EMPTY}").unwrap();
    }
    out
}

pub fn render_html(rows: &[Coverage]) -> String {
    let inventory = inventory_only(rows);
    let (kind, scope, heading) = if inventory {
        (
            SNAPSHOT,
            format!("平台 {PLATFORM} · {PENDING_SCOPE}"),
            "待核事项",
        )
    } else {
        ("只读快照", String::new(), "核实情况与适用范围")
    };
    let mut body = String::new();
    let mut previous = None;
    for row in rows {
        let v = row.view();
        let group = if previous == Some(v.app) {
            "app-more"
        } else {
            "app-start"
        };
        previous = Some(v.app);
        // Every label is a fixed literal. Dynamic parts are numeric versions
        // and process-local display keys, never raw provider or path strings.
        write!(body,
            r#"<tr class="{group}"><th scope="row">{}</th><td>{}</td><td data-label="接入状态">{}</td><td data-label="保护能力"><span class="{}">{}</span></td><td>{}"#,
            v.app, v.feature, v.access, v.tone, v.protection, v.note,
        ).unwrap();
        if !inventory {
            write!(body, "<small>{}</small>", v.details).unwrap();
        }
        body.push_str("</td></tr>\n");
    }
    if rows.is_empty() {
        write!(body, r#"<tr><td colspan="5">{EMPTY}</td></tr>"#).unwrap();
    }
    include_str!("../../assets/gateway-coverage.html")
        .replace("<!--kind-->", kind)
        .replace("<!--scope-->", &scope)
        .replace("<!--disclaimer-->", DISCLAIMER)
        .replace("<!--heading-->", heading)
        .replace("<!--rows-->", &body)
}
