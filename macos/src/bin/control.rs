//! The containing app only requests changes from Apple's public APIs.
#![deny(unsafe_op_in_unsafe_fn)]
#[cfg(target_os = "macos")]
#[path = "../manager.rs"]
mod manager;

#[cfg(target_os = "macos")]
fn main() {
    manager::run()
}
#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("Requires a signed macOS containing app.");
    std::process::exit(2);
}

#[cfg(any(target_os = "macos", test))]
fn allowed(cmd: &str, terminal: bool, bundle: &str, confirmed: &str) -> bool {
    terminal
        && !bundle.is_empty()
        && matches!(
            cmd,
            "activate" | "enable" | "stop" | "remove" | "deactivate"
        )
        && confirmed.trim_end() == format!("{cmd} {bundle}")
}
#[cfg(any(target_os = "macos", test))]
fn selection(ours: &str, existing: &[Option<&str>], create: bool) -> Option<Option<usize>> {
    match existing {
        [] if create => Some(None),
        [Some(id)] if *id == ours => Some(Some(0)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_network_or_extension_changes_without_interactive_confirmation() {
        for cmd in ["activate", "enable", "stop", "remove", "deactivate"] {
            assert!(!allowed(
                cmd,
                false,
                "com.example.RustGateway",
                &format!("{cmd} com.example.RustGateway")
            ));
            assert!(!allowed(cmd, true, "com.example.RustGateway", "yes"));
            assert!(!allowed(
                cmd,
                true,
                "com.example.RustGateway",
                &format!("{cmd} com.example.other")
            ));
            assert!(allowed(
                cmd,
                true,
                "com.example.RustGateway",
                &format!("{cmd} com.example.RustGateway")
            ));
        }
        assert!(!allowed(
            "install",
            true,
            "com.example.RustGateway",
            "install com.example.RustGateway"
        ));
    }
    #[test]
    fn never_repurpose_an_existing_unrelated_configuration() {
        let ours = "com.example.RustGateway.Filter";
        assert_eq!(selection(ours, &[], true), Some(None));
        assert_eq!(selection(ours, &[], false), None);
        assert_eq!(selection(ours, &[Some(ours)], false), Some(Some(0)));
        assert_eq!(selection(ours, &[Some("com.example.Other")], true), None);
        assert_eq!(selection(ours, &[None], true), None);
        assert_eq!(selection(ours, &[Some(ours), Some(ours)], false), None);
    }
}
