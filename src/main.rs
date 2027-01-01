#![deny(unsafe_code)]
mod bench;
mod codex_check;
mod notice;
mod receiver;
mod server;
#[cfg(feature = "tls-lab")]
mod tls_lab;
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
        [s] if s == "__receiver" => receiver::child(),
        #[cfg(feature = "tls-lab")]
        [s] if s == "__tls-receiver" => tls_lab::receiver_child(),
        #[cfg(feature = "tls-lab")]
        [s] if s == "verify-https" => tls_lab::run(false),
        #[cfg(all(feature = "tls-lab", windows))]
        [s, q] if s == "verify-https" && q == "--desktop" => tls_lab::run(true),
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
