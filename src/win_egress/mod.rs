//! WorkBuddy Windows Filtering Platform (WFP) integration.
mod admission;
#[cfg(feature = "workbuddy-agent")]
pub mod agent;
mod filters;
mod identity;
#[cfg(feature = "workbuddy-local")]
pub mod local;
mod receipt;
#[cfg(feature = "workbuddy-source")]
mod source;
#[cfg(feature = "workbuddy-routed")]
pub mod transport;
#[cfg(feature = "workbuddy-source")]
pub use source::{pair_check, pair_child};
#[cfg(feature = "workbuddy-trial")]
mod trial;
#[cfg(feature = "workbuddy-trial")]
pub use trial::run_trial;
#[path = "../../windows/wfp/decision.rs"]
mod decision;
#[path = "../../windows/wfp/route.rs"]
mod route;
pub use admission::verify;
use identity::Target;
use std::io::{self, Write};
use std::ptr::{null, null_mut};
use windows_sys::{
    Win32::{
        Foundation::{E_ACCESSDENIED, ERROR_ACCESS_DENIED, FWP_E_CALLOUT_NOT_FOUND, HANDLE},
        NetworkManagement::WindowsFilteringPlatform::*,
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
    core::GUID,
};

const V4: GUID = GUID::from_u128(route::V4_ID);
const V6: GUID = GUID::from_u128(route::V6_ID);
const PROVIDER: GUID = GUID::from_u128(route::PROVIDER_ID);
fn same(a: GUID, b: GUID) -> bool {
    (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4)
}

unsafe fn free_wfp<T>(ptr: *mut T) {
    let mut erased = ptr.cast();
    // SAFETY: called only on successful Fwpm allocation outputs.
    unsafe {
        FwpmFreeMemory0(&mut erased);
    }
}

struct Engine(HANDLE);
impl Engine {
    fn open() -> Result<Self, u32> {
        let mut raw = null_mut();
        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            txnWaitTimeoutInMSec: 1500,
            ..Default::default()
        };
        // SAFETY: local machine, current identity. The session never creates
        // persistent objects, and is closed even on an early return.
        let status =
            unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut raw) };
        if status == 0 && !raw.is_null() {
            Ok(Self(raw))
        } else {
            Err(status)
        }
    }
    fn registered(&self, key: &GUID, layer: GUID) -> Result<bool, u32> {
        let mut found = null_mut();
        // SAFETY: the returned object belongs to WFP until FwpmFreeMemory0.
        unsafe {
            let status = FwpmCalloutGetByKey0(self.0, key, &mut found);
            if status == FWP_E_CALLOUT_NOT_FOUND as u32 {
                return Ok(false);
            }
            if status != 0 || found.is_null() {
                return Err(status);
            }
            let active = (*found).flags & FWPM_CALLOUT_FLAG_REGISTERED != 0
                && (*found)
                    .providerKey
                    .as_ref()
                    .is_some_and(|p| same(*p, PROVIDER))
                && same((*found).applicableLayer, layer);
            free_wfp(found);
            Ok(active)
        }
    }
    fn ready(&self) -> Result<bool, u32> {
        for family in filters::FAMILIES {
            if !self.registered(&family.key, family.redirect)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}
impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: sole owner of a successful FwpmEngineOpen0 result.
        unsafe {
            FwpmEngineClose0(self.0);
        }
    }
}
struct Snapshot {
    identity: &'static str,
    app_id: bool,
    filters_prepared: usize,
    filters_applied: usize,
    wfp: &'static str,
}

fn snapshot() -> io::Result<Snapshot> {
    let target = Target::discover();
    let prepared = match &target {
        Ok(t) => filters::dry_run(&t.app_id)?,
        Err(_) => 0,
    };
    let engine = match Engine::open().and_then(|e| e.ready()) {
        Ok(true) => "registered",
        Ok(false) => "driver_unavailable",
        Err(code) if code == ERROR_ACCESS_DENIED || code == E_ACCESSDENIED as u32 => {
            "access_denied"
        }
        Err(_) => "engine_unavailable",
    };
    Ok(Snapshot {
        identity: target.as_ref().err().copied().unwrap_or("verified"),
        app_id: target.is_ok_and(|t| !t.app_id.is_empty()),
        filters_prepared: prepared,
        filters_applied: 0,
        wfp: engine,
    })
}
pub fn check() -> io::Result<()> {
    let s = snapshot()?;
    let json = serde_json::json!({
        "mode":"read_only","application":"WorkBuddy","protected":false,
        "identity":s.identity,"app_id":s.app_id,"wfp":s.wfp,
        "filters_prepared":s.filters_prepared,"filters_applied":s.filters_applied
    });
    writeln!(io::stdout().lock(), "{json}")
}
pub fn report() -> io::Result<()> {
    let mut out = io::stdout().lock();
    writeln!(out, "RustGateway  |  WorkBuddy  |  Windows x64")?;
    writeln!(out, "本次只读复验未接管 WorkBuddy，未审查真实消息。")?;
    let result = snapshot()?;
    let identity = match result.identity {
        "verified" => "已核对腾讯签名和 Windows 应用标识",
        "not_running" => "未发现运行中的 WorkBuddy，跳过应用匹配",
        "ambiguous" => "有多个版本在运行，无法确定来源",
        _ => "应用身份核验未通过，未生成规则",
    };
    writeln!(out, "[1] {identity}")?;
    writeln!(
        out,
        "[2] 内存中准备了 {} 条过滤规则，本次写入系统 {} 条。",
        result.filters_prepared, result.filters_applied
    )?;
    let callouts = match result.wfp {
        "registered" => "检测到两组接管组件，实际接管仍须独立验证",
        "driver_unavailable" => "未检测到可用的双栈接管组件",
        "access_denied" => "当前账号无权读取接管组件状态",
        _ => "无法访问 Windows 过滤平台",
    };
    writeln!(out, "[3] {callouts}")?;
    let schema = admission::negative_control()?;
    writeln!(
        out,
        "[4] IPv4 和 IPv6 普通本机连接均被拒绝，核验未消耗消息字节。"
    )?;
    writeln!(
        out,
        "[5] {}",
        if schema == "compatible" {
            "系统过滤层字段与本版本匹配。"
        } else {
            "读取系统过滤层字段的权限不足，该项未验证。"
        }
    )?;
    Ok(())
}
