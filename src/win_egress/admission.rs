//! The kernel is the only source of redirect information. Application bytes
//! cannot create either of these Winsock results.
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, TcpStream};
use std::os::windows::io::AsRawSocket;
use std::ptr::{null, null_mut};
use std::time::Duration;
use windows_sys::Win32::Networking::WinSock::{
    SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT, SIO_QUERY_WFP_CONNECTION_REDIRECT_RECORDS,
    WSAGetLastError, WSAIoctl,
};

fn query(stream: &TcpStream, operation: u32, dst: &mut [u8]) -> io::Result<usize> {
    let mut count = 0u32;
    // SAFETY: synchronous, query-only operation on a borrowed live socket.
    // There is no input buffer and the output slice owns its full capacity.
    let result = unsafe {
        WSAIoctl(
            stream.as_raw_socket() as usize,
            operation,
            null(),
            0,
            dst.as_mut_ptr().cast(),
            dst.len() as u32,
            &mut count,
            null_mut(),
            None,
        )
    };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    if count == 0 || count as usize > dst.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(count as usize)
}

use super::receipt::{SIZE as CONTEXT_SIZE, decode};

pub(super) fn admit(stream: &TcpStream, rule: u64) -> io::Result<super::route::Route> {
    Ok(handoff(stream, rule)?.route)
}

pub(super) struct Handoff {
    pub route: super::route::Route,
    #[cfg(feature = "workbuddy-tls")]
    records: Vec<u8>,
}

pub(super) fn handoff(stream: &TcpStream, rule: u64) -> io::Result<Handoff> {
    let local = stream.local_addr()?;
    if !local.ip().is_loopback() || !stream.peer_addr()?.ip().is_loopback() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut context = [0u8; CONTEXT_SIZE];
    if query(
        stream,
        SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT,
        &mut context,
    )? != CONTEXT_SIZE
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut records = vec![0u8; 16384];
    let n = query(
        stream,
        SIO_QUERY_WFP_CONNECTION_REDIRECT_RECORDS,
        &mut records,
    )?;
    let route = decode(
        &context,
        &records[..n],
        super::route::owner(std::process::id(), local.port()),
        rule,
        if local.is_ipv4() { 2 } else { 23 },
    )
    .ok_or(io::ErrorKind::PermissionDenied)?;
    records.truncate(n);
    Ok(Handoff {
        route,
        #[cfg(feature = "workbuddy-tls")]
        records,
    })
}

#[cfg(feature = "workbuddy-tls")]
impl Handoff {
    pub fn matches(&self, peer: std::net::SocketAddr) -> bool {
        !self.records.is_empty()
            && self.route.port == peer.port()
            && match peer.ip() {
                IpAddr::V4(ip) => self.route.family == 2 && self.route.ip[..4] == ip.octets(),
                IpAddr::V6(ip) => self.route.family == 23 && self.route.ip == ip.octets(),
            }
    }

    /// WFP records are opaque and specific to this proxied connection.
    /// If the kernel will not bind them to the new socket, never connect.
    pub fn connect(self, peer: std::net::SocketAddr) -> io::Result<TcpStream> {
        use socket2::{Domain, Protocol, Socket, Type};
        use windows_sys::Win32::Networking::WinSock::SIO_SET_WFP_CONNECTION_REDIRECT_RECORDS;
        if !self.matches(peer) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let sock = Socket::new(Domain::for_address(peer), Type::STREAM, Some(Protocol::TCP))?;
        let mut returned = 0;
        // SAFETY: one synchronous Winsock operation, on the new unconnected
        // socket, with the unmodified records from the original live socket.
        let result = unsafe {
            WSAIoctl(
                sock.as_raw_socket() as usize,
                SIO_SET_WFP_CONNECTION_REDIRECT_RECORDS,
                self.records.as_ptr().cast(),
                self.records.len() as u32,
                null_mut(),
                0,
                &mut returned,
                null_mut(),
                None,
            )
        };
        if result != 0 {
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
        }
        sock.connect_timeout(&peer.into(), Duration::from_secs(4))?;
        Ok(sock.into())
    }
}

fn ordinary_connection(ip: IpAddr) -> io::Result<()> {
    let listener = TcpListener::bind((ip, 0))?;
    let limit = Duration::from_secs(2);
    let mut local = TcpStream::connect_timeout(&listener.local_addr()?, limit)?;
    let (mut accepted, peer) = listener.accept()?;
    if peer != local.local_addr()? {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    accepted.set_read_timeout(Some(limit))?;
    local.set_write_timeout(Some(limit))?;
    // A syntactically valid context, supplied in the wrong channel.
    let mut fake = [0u8; CONTEXT_SIZE];
    fake[..4].copy_from_slice(b"RGW1");
    let owner = super::route::owner(std::process::id(), accepted.local_addr()?.port());
    let family = if ip.is_ipv4() { 2u16 } else { 23u16 };
    let sender = if std::process::id() == 42 {
        43u32
    } else {
        42u32
    };
    fake[4..8].copy_from_slice(&sender.to_le_bytes());
    fake[8..16].copy_from_slice(&owner.to_le_bytes());
    fake[16..24].copy_from_slice(&1u64.to_le_bytes());
    if family == 2 {
        fake[24..28].copy_from_slice(&[192, 0, 2, 1]);
    } else {
        fake[24..28].copy_from_slice(&[32, 1, 13, 184]);
        fake[39] = 1;
    }
    fake[40..42].copy_from_slice(&family.to_le_bytes());
    fake[42..44].copy_from_slice(&443u16.to_le_bytes());
    if decode(&fake, &[1], owner, 1, family).is_none() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    local.write_all(&fake)?;
    if admit(&accepted, 1).is_ok() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // The synthetic input is still waiting on the socket. Only this negative
    // control reads it after rejection. The real admission check never does.
    let mut untouched = [0; CONTEXT_SIZE];
    accepted.read_exact(&mut untouched)?;
    if fake != untouched {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

pub(super) fn negative_control() -> io::Result<&'static str> {
    let schema = match super::Engine::open()
        .map_err(|rc| io::Error::from_raw_os_error(rc as i32))
        .and_then(|e| e.validate_layers())
    {
        Ok(()) => "compatible",
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => "access_denied",
        Err(e) => return Err(e),
    };
    ordinary_connection(Ipv4Addr::LOCALHOST.into())?;
    ordinary_connection(Ipv6Addr::LOCALHOST.into())?;
    Ok(schema)
}
pub fn verify() -> io::Result<()> {
    let schema = negative_control()?;
    let result = serde_json::json!({
        "mode":"negative_control", "protected":false,
        "layer_schema":schema,
        "ipv4":"rejected_without_redirect", "ipv6":"rejected_without_redirect"
    });
    writeln!(io::stdout().lock(), "{result}")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[cfg(feature = "workbuddy-tls")]
    fn proof_is_bound_to_the_exact_approved_address_before_any_outbound_socket() {
        let mut route = super::super::route::Route {
            family: 2,
            port: 443,
            ..Default::default()
        };
        route.ip[..4].copy_from_slice(&[192, 0, 2, 8]);
        let proof = Handoff {
            route,
            records: vec![42],
        };
        assert!(proof.matches("192.0.2.8:443".parse().unwrap()));
        for other in ["192.0.2.8:80", "192.0.2.9:443", "[::ffff:192.0.2.8]:443"] {
            assert!(!proof.matches(other.parse().unwrap()));
        }
        let addr = "2001:db8::8".parse::<Ipv6Addr>().unwrap();
        route.family = 23;
        route.ip = addr.octets();
        let proof = Handoff {
            route,
            records: vec![42],
        };
        assert!(proof.matches((addr, 443).into()));
        assert!(!proof.matches("[2001:db8::9]:443".parse().unwrap()));
        assert!(
            !Handoff {
                route,
                records: Vec::new()
            }
            .matches((addr, 443).into())
        );
    }
    #[test]
    fn missing_records_and_foreign_or_stale_redirect_contexts_are_rejected() {
        let owner = super::super::route::owner(1000, 50001);
        let mut proof = [0u8; 48];
        let records = [0x81, 0xf2];
        proof[..4].copy_from_slice(b"RGW1");
        proof[4..8].copy_from_slice(&42u32.to_le_bytes());
        proof[8..16].copy_from_slice(&owner.to_le_bytes());
        proof[16..24].copy_from_slice(&417u64.to_le_bytes());
        proof[24..28].copy_from_slice(&[203, 0, 113, 17]);
        proof[40..42].copy_from_slice(&2u16.to_le_bytes());
        proof[42..44].copy_from_slice(&443u16.to_le_bytes());
        assert_eq!(
            decode(&proof, &records, owner, 417, 2).unwrap().source_pid,
            42
        );
        assert!(decode(&proof, &records, owner, 418, 2).is_none());
        assert!(decode(&proof, &records, owner, 417, 23).is_none());
        assert!(decode(&proof, &records, owner + 1, 417, 2).is_none());
        assert!(decode(&proof, &[], owner, 417, 2).is_none());
        assert!(decode(&proof, &[0; 16385], owner, 417, 2).is_none());
    }
}
