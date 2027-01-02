use rustgateway::{Event, Location, Operation, Part, Verdict};
use std::time::{Duration, Instant};

#[cfg(any(windows, all(feature = "gateway-tls", target_os = "macos")))]
pub(crate) mod shared;

#[cfg(feature = "gateway-tls")]
mod gateway;
#[cfg(all(feature = "gateway-tls", target_os = "macos"))]
pub(crate) mod macos;
#[cfg(all(feature = "gateway-tls", windows))]
pub(crate) use gateway::start_gateway;
#[cfg(all(feature = "gateway-tls", target_os = "macos"))]
pub(crate) use macos::start_gateway;

#[cfg(all(feature = "gateway-tls", not(any(windows, target_os = "macos"))))]
pub(crate) fn start_gateway() -> std::io::Result<fn(Event)> {
    // A process without verified interactive-session attribution must not
    // disclose an event via stderr or another user's desktop.
    Err(std::io::ErrorKind::Unsupported.into())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Card {
    pub operation: Operation,
    pub verdict: Verdict,
    pub location: Location,
    pub part: Option<Part>,
    pub source: &'static str,
    pub times: u32,
}
impl Card {
    pub fn message(&self) -> String {
        // An independent upload has no reliable batch position or history.
        // Explain the possibility without asserting that an earlier file exists.
        const PRIOR: &str = "若此前有单独获准的上传，文件可能已送达。";
        let upload = self.operation == Operation::FileUpload;
        let place = match self.location {
            Location::Request => "本次请求",
            Location::Input => "用户消息",
            Location::Instructions => "系统指令",
            Location::History => "历史消息",
            Location::Tool => "工具返回",
            Location::Metadata => "元数据",
            Location::Attachment(_) => "附件",
            Location::Image(_) => "图片",
        };
        let cause = match self.verdict {
            Verdict::Privacy => "检测到疑似个人信息",
            Verdict::Credential => "检测到疑似密钥或凭据",
            Verdict::SingleColumn => "命中受保护的单列",
            Verdict::SameRecord => "命中同一条记录的多列组合",
            Verdict::Document => "命中登记的保密资料",
            Verdict::Incomplete => "未完成内容检查",
            Verdict::Cancelled if upload => "连接已关闭或提交已取消",
            Verdict::Cancelled => return "连接已关闭或提交已取消，本次请求未发送。".into(),
            Verdict::Unavailable => "审查服务不可用",
            Verdict::UpstreamUnreachable => {
                let message = Verdict::UPSTREAM_UNREACHABLE_MESSAGE;
                return if upload {
                    format!("本次文件上传 · {message}。\n{PRIOR}")
                } else {
                    format!("{message}。")
                };
            }
            Verdict::UpstreamError if upload => {
                return format!(
                    "本次文件上传中断，无法确认是否已部分送达。\n不会自动重试，请先核对接收情况。\n{PRIOR}"
                );
            }
            Verdict::UpstreamError => {
                return "发送中断，无法确认是否已部分送达。不会自动重试。".into();
            }
            Verdict::Sent => return String::new(),
        };
        let item = self
            .location
            .item()
            .map(|i| format!(" {i}"))
            .unwrap_or_default();
        let detail = match self.part {
            Some(Part::HeaderImage) => " 的页眉图片",
            Some(Part::Header) => " 的页眉",
            Some(Part::Footer) => " 的页脚",
            Some(Part::Name) => " 的文件名",
            Some(Part::EmbeddedImage) => " 的内嵌图片",
            Some(Part::Body) => " 的正文",
            Some(Part::Comment) => " 的批注",
            Some(Part::Revision) => " 的修订内容",
            Some(Part::Properties) => " 的属性",
            Some(Part::Note) => " 的脚注或尾注",
            Some(Part::Table) => " 的表格",
            None => "",
        };
        if upload {
            let location = match self.location {
                Location::Request | Location::Attachment(_) => {
                    format!("文件{}", detail.trim_start())
                }
                _ => format!("{place}{item}{detail}"),
            };
            let advice = match self.verdict {
                Verdict::Cancelled => "如需继续请重新提交",
                Verdict::Unavailable => "请在服务恢复后重试",
                Verdict::Incomplete => "请检查文件后重新提交",
                _ => "请修改后重新提交",
            };
            return format!("{location} · {cause}。\n本次文件上传未发送，{advice}。\n{PRIOR}");
        }
        format!("{place}{item}{detail} · {cause}。\n本次请求未发送，请修改后重新提交。")
    }
    #[cfg(any(windows, all(feature = "gateway-tls", target_os = "macos")))]
    pub fn title(&self) -> String {
        let status = match self.verdict {
            Verdict::UpstreamUnreachable => "模型服务不可达",
            Verdict::UpstreamError => "发送状态未知",
            _ => "请求已拦截",
        };
        let count = if self.times > 1 {
            format!(" × {}", self.times)
        } else {
            String::new()
        };
        let source = self.source;
        format!("RustGateway   /   {source}   /   {status}{count}")
    }
}
#[derive(Default)]
struct State {
    last: Option<(Instant, Card)>,
    cli: bool,
    source: &'static str,
}
impl State {
    fn on(&mut self, event: Event, now: Instant) -> Option<Card> {
        if event.operation == Operation::FileUpload {
            self.last = None;
        }
        if event.verdict == Verdict::Sent {
            return None;
        }
        let mut card = Card {
            operation: event.operation,
            verdict: event.verdict,
            location: event.location,
            part: event.part,
            source: self.source,
            times: 1,
        };
        // Only the isolated CLI check has a known, repeated operation.
        // Two desktop submissions with the same reason can be unrelated.
        if self.cli
            && card.operation == Operation::Request
            && let Some((ts, last)) = self.last
            && now.saturating_duration_since(ts) < Duration::from_secs(10)
            && (card.verdict, card.location, card.part) == (last.verdict, last.location, last.part)
        {
            card.times = last.times.saturating_add(1);
        }
        self.last = (self.cli && card.operation == Operation::Request).then_some((now, card));
        Some(card)
    }
}

pub fn start(quiet: bool, cli: bool) -> Option<std::sync::mpsc::SyncSender<Event>> {
    start_as(quiet, cli, if cli { "Codex CLI" } else { "本机入口" })
}

pub fn start_as(
    quiet: bool,
    cli: bool,
    source: &'static str,
) -> Option<std::sync::mpsc::SyncSender<Event>> {
    if quiet {
        return None;
    }
    let (tx, rx) = std::sync::mpsc::sync_channel(16);
    std::thread::Builder::new()
        .name("local-notice".into())
        .spawn(move || {
            let mut state = State {
                cli,
                source,
                ..State::default()
            };
            #[cfg(windows)]
            let mut popup = crate::win_notice::Window::create();
            loop {
                #[cfg(windows)]
                crate::win_notice::pump();
                match rx.recv_timeout(Duration::from_millis(40)) {
                    Ok(e) => {
                        if let Some(card) = state.on(e, Instant::now()) {
                            #[cfg(windows)]
                            if let Some(p) = popup.as_mut() {
                                p.show(card);
                                continue;
                            }
                            eprintln!("{}", card.message());
                        }
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => (),
                }
            }
        })
        .ok()?;
    Some(tx)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn event(v: Verdict, loc: Location) -> Event {
        Event {
            operation: Operation::Request,
            verdict: v,
            location: loc,
            part: None,
            elapsed_us: 7,
            inspection_us: 2,
        }
    }
    #[test]
    fn local_submissions_do_not_share_a_retry_identity() {
        let mut state = State::default();
        let e = event(Verdict::Privacy, Location::Input);
        let now = Instant::now();
        assert_eq!(state.on(e, now).unwrap().times, 1);
        assert_eq!(
            state.on(e, now + Duration::from_millis(100)).unwrap().times,
            1
        );
    }
    #[test]
    fn coalesce_only_the_known_cli_operation_and_recent_reason() {
        let mut state = State {
            cli: true,
            ..State::default()
        };
        let now = Instant::now();
        assert!(
            state
                .on(event(Verdict::Sent, Location::Input), now)
                .is_none()
        );
        let e = event(Verdict::Privacy, Location::History);
        let first = state.on(e, now).unwrap();
        assert!(first.message().contains("历史") && first.message().contains("个人信息"));
        assert_eq!(state.on(e, now + Duration::from_secs(2)).unwrap().times, 2);
        assert_eq!(
            state
                .on(
                    event(Verdict::Credential, Location::Tool),
                    now + Duration::from_secs(3)
                )
                .unwrap()
                .times,
            1
        );
        assert_eq!(state.on(e, now + Duration::from_secs(25)).unwrap().times, 1);
    }
    #[test]
    fn upstream_failure_never_claims_zero_delivery() {
        let mut state = State::default();
        let card = state
            .on(
                event(Verdict::UpstreamError, Location::Request),
                Instant::now(),
            )
            .unwrap();
        assert!(card.message().contains("无法确认"));
        assert!(!card.message().contains("未发送"));
    }

    #[test]
    fn an_independent_upload_never_shares_a_cli_retry_with_an_inline_attachment() {
        let now = Instant::now();
        let mut state = State {
            cli: true,
            ..State::default()
        };
        let request = event(Verdict::Privacy, Location::Attachment(1));
        let upload = Event {
            operation: Operation::FileUpload,
            ..request
        };
        let first = state.on(request, now).unwrap();
        assert!(first.message().contains("本次请求未发送"));
        assert!(!first.message().contains("上传"));
        let second = state.on(upload, now).unwrap();
        assert_eq!(second.operation, Operation::FileUpload);
        assert_eq!(second.times, 1);
        assert_eq!(state.on(upload, now).unwrap().times, 1);
        assert_eq!(state.on(request, now).unwrap().times, 1);
    }

    #[test]
    fn upload_feedback_distinguishes_previous_approvals_from_current_delivery() {
        let mut state = State::default();
        let now = Instant::now();
        for verdict in [
            Verdict::Privacy,
            Verdict::Cancelled,
            Verdict::Unavailable,
            Verdict::Incomplete,
            Verdict::UpstreamError,
        ] {
            let upload = Event {
                operation: Operation::FileUpload,
                part: Some(Part::HeaderImage),
                ..event(verdict, Location::Attachment(1))
            };
            let text = state.on(upload, now).unwrap().message();
            assert!(text.contains("本次文件上传") && text.contains("若此前有单独获准的上传"));
            assert!(text.contains("可能已送达") && !text.contains("已撤回"));
            assert!(!text.contains("附件 1"));
            if verdict == Verdict::UpstreamError {
                assert!(text.contains("无法确认") && text.contains("部分送达"));
                assert!(!text.contains("未发送"));
            } else {
                assert!(text.contains("本次文件上传未发送"));
            }
            if verdict == Verdict::Privacy {
                assert!(text.contains("疑似个人信息") && text.contains("页眉图片"));
                assert!(text.contains("修改后重新提交"));
            }
        }
    }
}
