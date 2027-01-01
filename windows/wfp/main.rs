//! Separate diagnostic entry. No demo server, no auto-elevation, no installer.
#![deny(unsafe_op_in_unsafe_fn)]
#[cfg(all(
    windows,
    target_arch = "x86_64",
    any(feature = "workbuddy-routed", feature = "workbuddy-local")
))]
#[path = "../../src/notice.rs"]
#[allow(dead_code)]
mod notice;
#[cfg(all(windows, target_arch = "x86_64", feature = "workbuddy-local"))]
#[path = "../../src/receiver.rs"]
#[allow(dead_code)]
mod receiver;
#[cfg(all(windows, target_arch = "x86_64"))]
#[path = "../../src/win_egress/mod.rs"]
mod win_egress;
#[cfg(all(
    windows,
    target_arch = "x86_64",
    any(feature = "workbuddy-routed", feature = "workbuddy-local")
))]
#[path = "../../src/win_notice.rs"]
#[allow(dead_code)]
mod win_notice;

#[cfg(all(windows, target_arch = "x86_64"))]
fn main() {
    std::panic::set_hook(Box::new(|_| {
        eprintln!("WorkBuddy WFP check interrupted. No request content recorded.")
    }));
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let result = match args.as_slice() {
        [] => {
            #[cfg(feature = "workbuddy-routed")]
            println!("单次正文审查需要已有的获准本机路由。仅在交互终端使用 routed-review 加专用服务配置目录绝对路径。");
            win_egress::report()
        },
        [c] if c == "check" => win_egress::check(),
        [c] if c == "verify" => win_egress::verify(),
        #[cfg(feature = "workbuddy-agent")]
        [c] if c == "verify-agent" => win_egress::agent::run(false),
        #[cfg(feature = "workbuddy-agent")]
        [c] if c == "verify-acp" => win_egress::agent::run(true),
        #[cfg(feature = "workbuddy-agent")]
        [c] if c == "desktop-trial" => win_egress::agent::desktop::run(false),
        #[cfg(feature = "workbuddy-agent")]
        [c] if c == "desktop-connect" => win_egress::agent::desktop::run(true),
        #[cfg(feature = "workbuddy-agent")]
        [c] if c == "desktop-check" => win_egress::agent::desktop::check(),
        #[cfg(feature = "workbuddy-agent")]
        [c] if c == "__agent-receiver" => receiver::tool_child(),
        #[cfg(feature = "workbuddy-source")]
        [c] if c == "verify-source" => win_egress::pair_check(),
        #[cfg(feature = "workbuddy-source")]
        [c] if c == "__source-pair" => win_egress::pair_child(),
        #[cfg(feature = "workbuddy-local")]
        [c] if c == "verify-foreign" => win_egress::local::foreign(),
        #[cfg(feature = "workbuddy-local")]
        [c] if c == "verify-browser" => win_egress::local::browser(),
        #[cfg(feature = "workbuddy-local")]
        [c] if c == "__receiver" => receiver::child(),
        #[cfg(feature = "workbuddy-routed")]
        [c, p] if c == "routed-review" => win_egress::transport::routed(std::path::Path::new(p)),
        #[cfg(feature = "workbuddy-tls")]
        [c, p] if c == "hosts-review" => win_egress::transport::run(std::path::Path::new(p), false),
        #[cfg(feature = "workbuddy-tls")]
        [c, p] if c == "wfp-review" => win_egress::transport::run(std::path::Path::new(p), true),
        #[cfg(feature = "workbuddy-tls")]
        [c, h] if c == "hosts-restore" => win_egress::transport::restore(h),
        #[cfg(feature = "workbuddy-trial")]
        [c, scope] if c == "trial" && scope == "--block-only" => win_egress::run_trial(),
        _ => {
            eprintln!("Usage: workbuddy-wfp [check|verify]");
            std::process::exit(2);
        }
    };
    if let Err(e) = result {
        eprintln!("WorkBuddy 审查未启用或已中断。保护未确认。({:?})", e.kind());
        std::process::exit(1);
    }
}
#[cfg(not(all(windows, target_arch = "x86_64")))]
fn main() {
    eprintln!("The WorkBuddy WFP component requires x64 Windows.");
    std::process::exit(2);
}
