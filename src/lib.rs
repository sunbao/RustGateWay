//! RustGateway reviews complete model requests before making a release decision.
#![forbid(unsafe_code)]

mod attachments;
#[cfg(feature = "gateway-tls")]
pub mod gateway;
mod http;
mod ocr;
mod opc;
mod policy;
mod profile;
mod protocol;
mod sheet;
mod word;
mod ws;
pub use policy::Policy;
mod review;

use std::net::TcpStream;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Sent,
    Privacy,
    Credential,
    SingleColumn,
    SameRecord,
    Document,
    Incomplete,
    Cancelled,
    Unavailable,
    UpstreamUnreachable,
    UpstreamError,
}
impl Verdict {
    pub const UPSTREAM_UNREACHABLE_MESSAGE: &'static str = "模型服务不可达，本次未发送";

    pub fn label(self) -> &'static str {
        match self {
            Self::Sent => "allowed",
            Self::Privacy => "privacy",
            Self::Credential => "credential",
            Self::SingleColumn => "protected_column",
            Self::SameRecord => "same_record",
            Self::Document => "protected_document",
            Self::Incomplete => "incomplete",
            Self::Cancelled => "cancelled",
            Self::Unavailable => "review_unavailable",
            Self::UpstreamUnreachable => "upstream_unreachable",
            Self::UpstreamError => "delivery_interrupted",
        }
    }
    pub fn status(self) -> u16 {
        match self {
            Self::Sent => 200,
            Self::Privacy
            | Self::Credential
            | Self::SingleColumn
            | Self::SameRecord
            | Self::Document => 403,
            Self::Incomplete => 422,
            Self::Cancelled => 409,
            Self::Unavailable => 503,
            Self::UpstreamUnreachable | Self::UpstreamError => 502,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Location {
    Request,
    Input,
    Instructions,
    History,
    Tool,
    Metadata,
    Attachment(u16),
    Image(u16),
}
impl Location {
    pub fn item(self) -> Option<u16> {
        match self {
            Self::Attachment(i) | Self::Image(i) => Some(i),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Input => "input",
            Self::Instructions => "instructions",
            Self::History => "history",
            Self::Tool => "tool_result",
            Self::Metadata => "metadata",
            Self::Attachment(_) => "attachment",
            Self::Image(_) => "image",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    Name,
    Body,
    Header,
    Footer,
    HeaderImage,
    EmbeddedImage,
    Revision,
    Comment,
    Note,
    Properties,
    Table,
}
impl Part {
    pub fn label(self) -> &'static str {
        match self {
            Self::Name => "filename",
            Self::Body => "body",
            Self::Header => "header",
            Self::Footer => "footer",
            Self::HeaderImage => "header_image",
            Self::EmbeddedImage => "embedded_image",
            Self::Revision => "revision",
            Self::Comment => "comment",
            Self::Note => "note",
            Self::Properties => "properties",
            Self::Table => "table",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Finding {
    verdict: Verdict,
    location: Location,
    part: Option<Part>,
}
impl Finding {
    const fn new(verdict: Verdict, location: Location) -> Self {
        Self {
            verdict,
            location,
            part: None,
        }
    }
    fn at(self, part: Part) -> Self {
        Self {
            part: Some(part),
            ..self
        }
    }
    const fn invalid(location: Location) -> Self {
        Self::new(Verdict::Incomplete, location)
    }
}

/// What this submission attempted, independent of where a finding occurred.
/// An inline attachment is still part of a model request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Request,
    FileUpload,
}

/// Closed set of fields. No free text or request data in the audit event.
#[derive(Clone, Copy, Debug)]
pub struct Event {
    pub operation: Operation,
    pub verdict: Verdict,
    pub location: Location,
    pub part: Option<Part>,
    pub elapsed_us: u128,
    pub inspection_us: u128,
}
#[derive(Default)]
struct Transfer {
    response_started: bool,
    inspection_us: u128,
}

pub struct Gateway {
    port: u16,
    ready: bool,
    policy: Policy,
    inspection_limit: Duration,
    destination: Option<Box<dyn Fn() -> bool + Send + Sync>>,
}
impl Gateway {
    pub fn with_policy(port: u16, policy: Policy) -> Self {
        Self {
            port,
            ready: true,
            policy,
            inspection_limit: Duration::from_secs(15),
            destination: None,
        }
    }
    pub fn new(upstream_port: u16) -> Self {
        Self::with_policy(upstream_port, Policy::empty())
    }
    pub fn with_inspection_limit(mut self, duration: Duration) -> Self {
        self.inspection_limit = self.inspection_limit.min(duration);
        self
    }
    pub fn with_destination_check(
        mut self,
        check: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Self {
        self.destination = Some(Box::new(check));
        self
    }
    pub fn unavailable(upstream_port: u16) -> Self {
        Self {
            ready: false,
            ..Self::new(upstream_port)
        }
    }
    pub fn serve_one(&self, mut stream: TcpStream) -> Event {
        let start = Instant::now();
        let request = http::receive(&stream, None);
        self.dispatch(&mut stream, request, start)
    }
    /// Only for the single-run synthetic local-provider compatibility check.
    /// Discovery and its precise empty warm-up probe are served entirely here.
    pub fn serve_fixture(&self, mut stream: TcpStream, scope: &str) -> Option<Event> {
        let start = Instant::now();
        let request = http::isolated(&stream, scope);
        match request.as_ref(){
            Err(e) if e.kind()==std::io::ErrorKind::PermissionDenied=>{
                let _=http::local(&mut stream,401,"application/json",r#"{"error":"unauthorized"}"#);
                return None
            }
            Ok(r) if r.path=="/v1/models"=>{
                let _=http::local(&mut stream,200,"application/json",r#"{"object":"list","data":[{"id":"local-test","object":"model","owned_by":"local","created":0}]}"#);
                return None
            }
            Ok(r) if r.path=="/v1/responses" && r.body.len()<128 &&
                protocol::json(&r.body).is_ok_and(|v|v==serde_json::json!({"model":"local-test","input":"","max_output_tokens":1}))=>{
                let _=http::local(&mut stream,200,"application/json",r#"{"id":"warmup","object":"response","output":[],"status":"completed"}"#);
                return None
            }
            _=>()
        }
        Some(self.dispatch(&mut stream, request, start))
    }
    /// Local browser/API endpoint. The launch secret is only for this hop.
    pub fn serve_session(
        &self,
        mut stream: TcpStream,
        token: &str,
        metrics: impl FnOnce() -> Option<String>,
        observed: impl Fn(Event),
    ) -> Option<Event> {
        if !self.policy.bind_session(token) {
            return None;
        }
        let start = Instant::now();
        let request = http::receive(&stream, Some(token));
        match &request {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionAborted => return None,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                let _ = http::local(
                    &mut stream,
                    401,
                    "application/json",
                    r#"{"error":"unauthorized"}"#,
                );
                return None;
            }
            Err(_) => {
                return Some(self.dispatch(&mut stream, request, start));
            }
            Ok(r) if r.websocket.is_some() => {
                if let Some(accept) = r.websocket.as_deref() {
                    self.socket_session(stream, accept, observed)
                }
                return None;
            }
            Ok(r) if r.path == "/" => {
                let _ = http::local(
                    &mut stream,
                    200,
                    "text/html",
                    include_str!("../assets/index.html"),
                );
                return None;
            }
            Ok(r) if r.path == "/metrics" => {
                let data = metrics().unwrap_or_else(|| r#"{"available":false}"#.into());
                let _ = http::local(&mut stream, 200, "application/json", &data);
                return None;
            }
            _ => (),
        }
        Some(self.dispatch(&mut stream, request, start))
    }
    fn dispatch(
        &self,
        stream: &mut TcpStream,
        request: std::io::Result<http::Request>,
        start: Instant,
    ) -> Event {
        let mut state = Transfer::default();
        let operation = if request.as_ref().is_ok_and(|r| r.path == "/v1/files") {
            Operation::FileUpload
        } else {
            Operation::Request
        };
        let outcome = request
            .map_err(|_| Finding::invalid(Location::Request))
            .and_then(|r| self.handle(&mut &*stream, stream, r, &mut state));
        let finding = match outcome {
            Ok(()) => Finding::new(Verdict::Sent, Location::Request),
            Err(f) => {
                if !state.response_started {
                    let _ = http::reject(stream, f);
                }
                f
            }
        };
        Event {
            operation,
            verdict: finding.verdict,
            location: finding.location,
            part: finding.part,
            elapsed_us: start.elapsed().as_micros(),
            inspection_us: state.inspection_us,
        }
    }
    fn handle(
        &self,
        stream: &mut impl std::io::Write,
        origin: &TcpStream,
        request: http::Request,
        state: &mut Transfer,
    ) -> Result<(), Finding> {
        if !self.ready
            || self.port == 0
            || !origin.local_addr().is_ok_and(|a| a.port() != self.port)
        {
            return Err(Finding::new(Verdict::Unavailable, Location::Request));
        }
        let started = Instant::now();
        let review = inspect_request(&self.policy, &request);
        state.inspection_us = started.elapsed().as_micros();
        let streaming = review?;
        let current = || {
            if started.elapsed() >= self.inspection_limit
                || self.destination.as_ref().is_some_and(|healthy| !healthy())
            {
                return Err(Finding::new(Verdict::Unavailable, Location::Request));
            }
            if !http::waiting(origin) {
                return Err(Finding::new(Verdict::Cancelled, Location::Request));
            }
            Ok(())
        };
        current()?;
        let upstream = http::connect(self.port)
            .map_err(|_| Finding::new(Verdict::UpstreamError, Location::Request))?;
        // Check again after connect, immediately before the first write.
        current()?;
        http::forward(
            stream,
            upstream,
            request,
            streaming,
            &mut state.response_started,
        )
        .map_err(|_| Finding::new(Verdict::UpstreamError, Location::Request))
    }
}

/// The same immutable request is reviewed and then serialized by each transport.
fn inspect_request(policy: &Policy, request: &http::Request) -> Result<bool, Finding> {
    let streaming = if let Some(b) = request.boundary.as_deref() {
        attachments::multipart(policy, b, &request.body)?;
        false
    } else {
        protocol::inspect(policy, &request.path, &request.body)?
    };
    if policy.sources.as_ref().is_some_and(|s| !s.valid()) {
        return Err(Finding::new(Verdict::Unavailable, Location::Request));
    }
    Ok(streaming)
}
