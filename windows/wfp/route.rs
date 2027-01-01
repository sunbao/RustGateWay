//! v1 redirect record. Shared by the Win64 callout and its Rust receiver.
//! Integers use the host ABI except IP bytes which stay in network order.
pub const V4_ID: u128 = 0xbb6d48da_5b21_4a8b_919e_b3c9fa383a14;
pub const V6_ID: u128 = 0xb6cae8d5_d7ae_4115_9414_68152c8d2932;
pub const PROVIDER_ID: u128 = 0xa384b650_40e2_4158_b8b5_f0d35034d0e1;
pub const PORT: u16 = 443;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Route {
    pub magic: [u8; 4],
    pub source_pid: u32,
    pub owner: u64,
    pub filter: u64,
    pub ip: [u8; 16],
    pub family: u16,
    pub port: u16,
    pub reserved: u32,
}
const _: () = assert!(size_of::<Route>() == 48);

pub fn owner(pid: u32, port: u16) -> u64 {
    0x5247_0000_0000_0000 | (port as u64) << 32 | pid as u64
}

impl Route {
    pub fn valid(&self, expected_owner: u64, rule: u64, family: u16) -> bool {
        let target = self.owner as u32;
        let local_port = (self.owner >> 32) as u16;
        if self.magic != *b"RGW1"
            || self.reserved != 0
            || self.port != PORT
            || self.owner != expected_owner
            || self.owner != owner(target, local_port)
            || target == 0
            || local_port < 1024
            || self.source_pid == 0
            || self.source_pid == target
            || self.filter == 0
            || self.filter != rule
            || self.family != family
        {
            return false;
        }
        // A v4 record is padded with zeroes. IPv6 loopback, unspecified,
        // mapped v4, multicast and link-local addresses are out of scope.
        match family {
            2 => !matches!(self.ip[0], 0 | 127 | 224..=255) && self.ip[4..] == [0; 12],
            23 => {
                self.ip[..12] != [0; 12]
                    && self.ip[..12] != [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255]
                    && self.ip[0] != 255
                    && !(self.ip[0] == 254 && self.ip[1] & 0xc0 == 0x80)
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Route {
        Route {
            magic: *b"RGW1",
            source_pid: 4312,
            owner: 0x5247_c350_0000_012c,
            filter: 77,
            ip: [192, 0, 2, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            family: 2,
            port: 443,
            reserved: 0,
        }
    }
    #[test]
    fn only_the_current_rule_target_and_process_can_accept_the_handoff() {
        let r = fixture();
        assert!(r.valid(owner(300, 50000), 77, 2));
        assert!(!r.valid(owner(302, 50000), 77, 2));
        assert!(!r.valid(owner(300, 50001), 77, 2));
        assert!(!r.valid(owner(300, 50000), 78, 2));
        assert!(!r.valid(r.owner, 77, 23));
        for bad in [
            Route {
                magic: *b"RGW0",
                ..r
            },
            Route { port: 80, ..r },
            Route { source_pid: 0, ..r },
            Route {
                source_pid: 300,
                ..r
            },
            Route { reserved: 1, ..r },
            Route { ip: [0; 16], ..r },
            Route {
                ip: [127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                ..r
            },
            Route { ip: [1; 16], ..r },
        ] {
            assert!(!bad.valid(r.owner, 77, 2));
        }
    }
    #[test]
    fn ipv6_is_distinct_and_mapped_addresses_cannot_launder_a_local_target() {
        let mut r = Route {
            family: 23,
            ip: [32, 1, 13, 184, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            ..fixture()
        };
        assert!(r.valid(r.owner, 77, 23));
        r.ip = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1];
        assert!(!r.valid(r.owner, 77, 23));
        r.ip = [0; 16];
        r.ip[15] = 1;
        assert!(!r.valid(r.owner, 77, 23));
    }
}
