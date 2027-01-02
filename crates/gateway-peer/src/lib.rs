//! No platform may treat a loopback address as proof of caller identity.
#![deny(unsafe_code)]
#[cfg(windows)]
#[allow(unsafe_code)]
#[path = "windows.rs"]
mod platform;

#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod platform;

#[cfg(not(any(windows, target_os = "macos")))]
mod platform {
    use std::{io, net::TcpStream, path::Path};

    pub struct Peer;

    impl Peer {
        pub fn identify(_: &TcpStream) -> io::Result<Self> {
            Err(io::ErrorKind::PermissionDenied.into())
        }

        pub fn allows(&self, _: &TcpStream, _: &Path) -> bool {
            false
        }
    }
}

pub use platform::Peer;
#[cfg(windows)]
pub use platform::RejectionOrigin;

#[cfg(windows)]
#[path = "lifecycle_windows.rs"]
mod lifecycle;
#[cfg(target_os = "macos")]
#[path = "lifecycle_macos.rs"]
mod lifecycle;
#[cfg(any(windows, target_os = "macos"))]
mod lifecycle_common;

#[cfg(not(any(windows, target_os = "macos")))]
mod lifecycle {
    use std::io;

    pub struct ChangeGuard(());

    impl ChangeGuard {
        pub fn arm() -> io::Result<Self> {
            Err(io::ErrorKind::Unsupported.into())
        }

        pub fn current(&self) -> bool {
            false
        }
    }
}

pub use lifecycle::ChangeGuard;
