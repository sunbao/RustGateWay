//! Only consume bytes returned by Windows on the accepted socket. The record
//! chain is opaque. It must be present independently of the local context.
use super::route::Route;
pub(super) const SIZE: usize = 48;

pub(super) fn decode(
    context: &[u8],
    records: &[u8],
    owner: u64,
    filter: u64,
    family: u16,
) -> Option<Route> {
    if records.is_empty() || records.len() > 16384 {
        return None;
    }
    let b: &[u8; SIZE] = context.try_into().ok()?;
    // Decode independently of the producer layout. A changed struct order
    // must fail the cross-boundary test, even if total size stays constant.
    let r = Route {
        magic: b[0..4].try_into().ok()?,
        source_pid: u32::from_le_bytes(b[4..8].try_into().ok()?),
        owner: u64::from_le_bytes(b[8..16].try_into().ok()?),
        filter: u64::from_le_bytes(b[16..24].try_into().ok()?),
        ip: b[24..40].try_into().ok()?,
        family: u16::from_le_bytes(b[40..42].try_into().ok()?),
        port: u16::from_le_bytes(b[42..44].try_into().ok()?),
        reserved: u32::from_le_bytes(b[44..48].try_into().ok()?),
    };
    r.valid(owner, filter, family).then_some(r)
}
