#![deny(unsafe_code)]
mod bench;
mod codex_check;
#[cfg(all(target_os = "macos", feature = "gateway-tls"))]
#[allow(unsafe_code)]
mod mac_notice;
mod notice;
mod receiver;
mod server;
mod verify;
#[cfg(windows)]
#[allow(unsafe_code)]
mod win_notice;

fn main() {
    std::panic::set_hook(Box::new(|_| {
        eprintln!("Review interrupted. 未记录请求内容。")
    }));
    let args: Vec<_> = std::env::args().skip(1).collect();
    let result = match args.as_slice() {
        [] => server::run(None, false, true, false, None),
        [s, rest @ ..] if s == "demo" => launch(None, rest),
        [s, p, rest @ ..] if s == "serve" => launch(Some(p), rest),
        #[cfg(feature = "gateway-tls")]
        [s, p] if s == "gateway" => run_gateway(std::path::Path::new(p)),
        #[cfg(feature = "gateway-tls")]
        [s] if s == "gateway-status" => gateway_status(false),
        #[cfg(feature = "gateway-tls")]
        [s, format] if s == "gateway-status" && format == "--html" => gateway_status(true),
        [s] if s == "__receiver" => receiver::child(),
        [s] if s == "verify" => verify::run(false),
        #[cfg(windows)]
        [s, q] if s == "verify" && q == "--desktop" => verify::run(true),
        [s] if s == "bench" => bench::run(false),
        [s, q] if s == "bench" && q == "--quick" => bench::run(true),
        #[cfg(windows)]
        [s] if s == "verify-codex" => codex_check::installed(false),
        #[cfg(windows)]
        [s, q] if s == "verify-codex" && q == "--quiet" => codex_check::installed(true),
        [s, p] if s == "verify-codex" => codex_check::run(std::path::Path::new(p), false),
        [s, p, q] if s == "verify-codex" && q == "--quiet" => {
            codex_check::run(std::path::Path::new(p), true)
        }
        _ => {
            #[cfg(feature = "gateway-tls")]
            eprintln!("Gateway: RustGateway gateway FILE | gateway-status [--html]");
            eprintln!(
                "Usage: RustGateway verify [--desktop] | verify-codex ABSOLUTE_CLI_PATH [--quiet] | bench [--quick] | demo [--quiet] [--policy FILE] | serve LOCAL_PORT [--quiet] [--policy FILE]"
            );
            std::process::exit(2)
        }
    };
    if result.is_err() {
        eprintln!("Local verification failed. No input recorded.");
        std::process::exit(1)
    }
}
#[cfg(feature = "gateway-tls")]
fn gateway_status(html: bool) -> std::io::Result<()> {
    use rustgateway::gateway::coverage;
    use std::io::Write;
    let inventory = coverage::unverified_apps();
    let view = if html {
        coverage::render_html(&inventory)
    } else {
        coverage::render_text(&inventory)
    };
    std::io::stdout().lock().write_all(view.as_bytes())
}
#[cfg(feature = "gateway-tls")]
fn run_gateway(path: &std::path::Path) -> std::io::Result<()> {
    use rustgateway::gateway::LocalGateway;
    let exe = std::env::current_exe()?;
    let assets = exe
        .parent()
        .ok_or(std::io::ErrorKind::NotFound)?
        .join("ocr");
    let gateway = LocalGateway::load(path, assets.try_exists()?.then_some(assets.as_path()))
        .inspect_err(|_| {
            eprintln!(
                "gateway=unavailable 配置、策略、索引或本机审查自检未通过。未开启入口，尚未保护。"
            )
        })?;
    if !gateway.has_verified_route() {
        eprintln!(
            "gateway=unverified 本机审查自检通过，尚无已核实接收方的配方。未开启入口，尚未保护。"
        );
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    // Never open an application endpoint without a session-bound inbox.
    #[cfg(windows)]
    let (notices, session) = notice::start_gateway()?;
    #[cfg(all(target_os = "macos", feature = "gateway-tls"))]
    mac_notice::bootstrap()?;
    #[cfg(all(target_os = "macos", feature = "gateway-tls"))]
    let (notices, session) = notice::start_gateway()?;
    #[cfg(not(any(windows, target_os = "macos")))]
    let notices = notice::start_gateway()?;
    let report = |state: &str| {
        use std::io::Write;
        let _ = writeln!(std::io::stdout().lock(), "{state}");
    };
    #[cfg(windows)]
    let result = gateway.run_on_desktop(notices, report);
    #[cfg(all(target_os = "macos", feature = "gateway-tls"))]
    let result = {
        let worker = std::thread::Builder::new()
            .name("gateway-service".into())
            .spawn(move || gateway.run_on_desktop(notices, report))?;
        let ui = mac_notice::run_loop();
        let service = worker
            .join()
            .unwrap_or_else(|_| Err(std::io::ErrorKind::Other.into()));
        // The gateway has already stopped. Only the original notification
        // session can drain here, and an earlier gateway failure always wins.
        let finished = session.finish();
        mac_notice::stop();
        ui.and(service).and(finished)
    };
    #[cfg(not(any(windows, target_os = "macos")))]
    let result = gateway.run(notices, report);
    // The gateway has already stopped. Only the original notification
    // session can drain here, and an earlier gateway failure always wins.
    #[cfg(windows)]
    let result = result.and(session.finish());
    result
}
fn launch(port: Option<&str>, args: &[String]) -> std::io::Result<()> {
    let mut flags = args.iter();
    let mut quiet = false;
    let mut private_pipe = false;
    let mut path = None;
    while let Some(flag) = flags.next() {
        match flag.as_str() {
            "--quiet" if !quiet => quiet = true,
            "--private-pipe" if !private_pipe => private_pipe = true,
            "--policy" if path.is_none() => {
                path = Some(std::path::Path::new(
                    flags.next().ok_or(std::io::ErrorKind::InvalidInput)?,
                ))
            }
            _ => return Err(std::io::ErrorKind::InvalidInput.into()),
        }
    }
    server::run(port, quiet, false, private_pipe, path)
}
