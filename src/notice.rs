use rustgateway::{Event, Location, Part, Verdict};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Card {
    pub verdict: Verdict,
    pub location: Location,
    pub part: Option<Part>,
    pub source: &'static str,
    pub times: u32,
}
impl Card {
    pub fn message(&self) -> String {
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
            Verdict::Cancelled => return "连接已关闭或提交已取消，本次请求未发送。".into(),
            Verdict::Unavailable => "审查服务不可用",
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
        format!("{place}{item}{detail} · {cause}。\n本次请求未发送，请修改后重新提交。")
    }
    #[cfg(windows)]
    pub fn title(&self) -> String {
        let status = if self.verdict == Verdict::UpstreamError {
            "发送状态未知"
        } else {
            "请求已拦截"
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
        if event.verdict == Verdict::Sent {
            return None;
        }
        let mut card = Card {
            verdict: event.verdict,
            location: event.location,
            part: event.part,
            source: self.source,
            times: 1,
        };
        // Only the isolated CLI check has a known, repeated operation.
        // Two desktop submissions with the same reason can be unrelated.
        if self.cli
            && let Some((ts, last)) = self.last
            && now.saturating_duration_since(ts) < Duration::from_secs(10)
            && (card.verdict, card.location, card.part) == (last.verdict, last.location, last.part)
        {
            card.times = last.times.saturating_add(1);
        }
        self.last = Some((now, card));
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
}
