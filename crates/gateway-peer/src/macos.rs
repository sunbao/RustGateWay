//! macOS has no verified caller adapter for this TCP recipe. The LOCAL_PEER*
//! options in Darwin's sys/un.h are for Unix-domain sockets. XNU's private
//! TCP_PEER_PID returns last_pid, not a process instance and login session.
//! Never substitute a client assertion, enumerate processes or inspect traffic.
use std::{io, net::TcpStream, path::Path};

// Keep this type uninhabited until a supported adapter can bind the actual
// stream to a live process instance, image, user, and active session.
pub enum Peer {}

impl Peer {
    pub fn identify(_: &TcpStream) -> io::Result<Self> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub fn allows(&self, _: &TcpStream, _: &Path) -> bool {
        match *self {}
    }
}
