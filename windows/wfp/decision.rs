//! Pure checks used inside the connect callout. No sockets, data buffers,
//! strings from the network, allocation, or user-mode handles.
use super::route::{PORT, Route};

pub struct Connect<'a> {
    pub app_id: &'a [u8],
    pub family: u16,
    pub tcp: bool,
    pub remote: &'a [u8; 128],
    pub source_pid: u64,
    pub destination: u64,
    pub filter_id: u64,
}
/// WFP also compares the complete AppId. Independently limit this callout to
/// the versioned desktop image even if an incorrect filter is registered.
pub fn image_matches(bytes: &[u8]) -> bool {
    if !(4..=65536).contains(&bytes.len())
        || !bytes.len().is_multiple_of(2)
        || !bytes.starts_with(&[b'\\', 0])
        || !bytes.ends_with(&[0, 0])
    {
        return false;
    }
    let (pairs, _) = bytes.as_chunks::<2>();
    let Some((_, path)) = pairs.split_last() else {
        return false;
    };
    let mut chars = path.iter().rev().map(|b| {
        if b[1] == 0 {
            b[0].to_ascii_lowercase()
        } else {
            0xff
        }
    });
    for &expected in br"\workbuddy-app.exe".iter().rev() {
        if chars.next() != Some(expected) {
            return false;
        }
    }
    let mut digit = false;
    let mut version_len = 0;
    loop {
        match chars.next() {
            Some(b'0'..=b'9') => digit = true,
            Some(b'.') if digit => digit = false,
            Some(b'\\') if digit => break,
            _ => return false,
        }
        version_len += 1;
        if version_len > 48 {
            return false;
        }
    }
    for &expected in br"\workbuddy\versions".iter().rev() {
        if chars.next() != Some(expected) {
            return false;
        }
    }
    !chars.any(|c| c == 0)
}

pub fn prepare(original: &Connect<'_>) -> Option<(Route, [u8; 128])> {
    let remote = original.remote;
    let family = u16::from_le_bytes([remote[0], remote[1]]);
    let port = u16::from_be_bytes([remote[2], remote[3]]);
    if !original.tcp || original.family != family || port != PORT || !image_matches(original.app_id)
    {
        return None;
    }
    let mut route = Route {
        magic: *b"RGW1",
        source_pid: u32::try_from(original.source_pid).ok()?,
        owner: original.destination,
        filter: original.filter_id,
        family,
        port,
        ..Route::default()
    };
    let mut local = [0u8; 128];
    local[..2].copy_from_slice(&family.to_le_bytes());
    local[2..4].copy_from_slice(&((original.destination >> 32) as u16).to_be_bytes());
    match family {
        2 => {
            route.ip[..4].copy_from_slice(&remote[4..8]);
            local[4] = 127;
            local[7] = 1;
        }
        23 => {
            route.ip.copy_from_slice(&remote[8..24]);
            local[23] = 1;
        }
        _ => return None,
    }
    route
        .valid(original.destination, original.filter_id, original.family)
        .then_some((route, local))
}

#[cfg(test)]
mod tests {
    use super::super::route::owner;
    use super::*;
    fn app(name: &str) -> Vec<u8> {
        name.encode_utf16()
            .chain(Some(0))
            .flat_map(u16::to_le_bytes)
            .collect()
    }
    fn example<'a>(id: &'a [u8], address: &'a [u8; 128]) -> Connect<'a> {
        Connect {
            app_id: id,
            family: 2,
            tcp: true,
            remote: address,
            source_pid: 65,
            destination: owner(1234, 51122),
            filter_id: 42,
        }
    }
    #[test]
    fn kernel_accepts_only_the_matching_target_executable_and_preserves_the_original_address() {
        let image =
            app(r"\device\harddiskvolume3\programs\workbuddy\versions\5.13.2\workbuddy-app.exe");
        let mut address = [0u8; 128];
        address[..8].copy_from_slice(&[2, 0, 1, 187, 192, 0, 2, 17]);
        let c = example(&image, &address);
        let (route, local) = prepare(&c).unwrap();
        assert_eq!(&local[..8], &[2, 0, 0xc7, 0xb2, 127, 0, 0, 1]);
        assert!(local[8..].iter().all(|b| *b == 0));
        assert_eq!(&route.ip[..4], &[192, 0, 2, 17]);
        assert_eq!(route.source_pid, 65);
        assert!(route.valid(owner(1234, 51122), 42, 2));
        for path in [
            r"\device\volume\other.exe",
            r"\device\volume\workbuddy-app.exe",
            r"\device\volume\workbuddy\versions\5.13.2\not-workbuddy-app.exe",
            r"\device\volume\workbuddy\versions\5.13.2\workbuddy-app.exe.old",
            r"\device\volume\workbuddy\versions\garbage\workbuddy-app.exe",
        ] {
            assert!(prepare(&example(&app(path), &address)).is_none());
        }
        assert!(
            prepare(&Connect {
                source_pid: u64::MAX,
                ..c
            })
            .is_none()
        );
        assert!(prepare(&Connect { tcp: false, ..c }).is_none());
        assert!(prepare(&Connect { filter_id: 0, ..c }).is_none());
        assert!(prepare(&Connect { family: 23, ..c }).is_none());
        let mut different = address;
        different[3] = 0;
        assert!(prepare(&example(&image, &different)).is_none());
    }
    #[test]
    fn v6_keeps_the_full_target_and_zeroes_scope_and_flow_label() {
        let image = app(r"\device\volume\WorkBuddy\versions\5.13.2\WorkBuddy-app.exe");
        let mut address = [0u8; 128];
        address[..8].copy_from_slice(&[23, 0, 1, 187, 1, 2, 3, 4]);
        address[8..24].copy_from_slice(&[0x20, 1, 13, 184, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 20]);
        let (route, local) = prepare(&Connect {
            family: 23,
            ..example(&image, &address)
        })
        .unwrap();
        assert_eq!(&route.ip, &address[8..24]);
        let mut expected = [0u8; 128];
        expected[0] = 23;
        expected[2] = 0xc7;
        expected[3] = 0xb2;
        expected[23] = 1;
        assert_eq!(local, expected);
    }
}
