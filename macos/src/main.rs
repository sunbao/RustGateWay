#[cfg(target_os = "macos")]
fn main() {
    rustgateway_ne::run()
}
#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("Requires a signed macOS Network Extension.");
    std::process::exit(2);
}
