//! Select only the running, signed WorkBuddy distribution. Never read command
//! lines, process memory, user settings, account data or socket payloads.
use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::os::windows::{
    ffi::{OsStrExt, OsStringExt},
    fs::{MetadataExt, OpenOptionsExt},
    io::{AsRawHandle, FromRawHandle, OwnedHandle},
};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use windows_sys::Win32::{
    Foundation::{ERROR_NO_MORE_FILES, GetLastError, INVALID_HANDLE_VALUE},
    NetworkManagement::WindowsFilteringPlatform::{FWP_BYTE_BLOB, FwpmGetAppIdFromFileName0},
    Security::{
        Cryptography::{CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW},
        WinTrust::*,
    },
    Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
    },
    System::{
        Diagnostics::ToolHelp::*,
        Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW},
    },
};

const IMAGE: &str = "WorkBuddy-app.exe";
const PUBLISHER: &str = "Tencent Technology (Shenzhen) Company Limited";

pub(super) struct Target {
    // Keep a non-delete, non-write sharing handle for the whole inspection.
    _image: File,
    pub app_id: Vec<u8>,
}

fn desktop_processes() -> Result<Vec<(u32, u32)>, &'static str> {
    named_processes(IMAGE)
}

fn named_processes(wanted:&str) -> Result<Vec<(u32, u32)>, &'static str> {
    // SAFETY: snapshot and process handles are owned locally. No address-space
    // access is requested. The Win32 buffers live through their calls.
    unsafe {
        let raw = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if raw == INVALID_HANDLE_VALUE {
            return Err("unverified");
        }
        let snap = OwnedHandle::from_raw_handle(raw);
        let mut pe = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut processes = Vec::new();
        let mut next = Process32FirstW(snap.as_raw_handle(), &mut pe);
        while next != 0 {
            let name = pe.szExeFile.split(|u| *u == 0).next().unwrap_or_default();
            if String::from_utf16_lossy(name).eq_ignore_ascii_case(wanted) {
                processes.push((pe.th32ProcessID, pe.th32ParentProcessID));
            }
            next = Process32NextW(snap.as_raw_handle(), &mut pe);
        }
        if GetLastError() != ERROR_NO_MORE_FILES {
            return Err("unverified");
        }
        Ok(processes)
    }
}

fn running_images() -> Result<BTreeSet<PathBuf>, &'static str> {
    desktop_processes()?
        .into_iter()
        .map(|(pid, _)| image_path(pid).ok_or("unverified"))
        .collect()
}

#[cfg(feature = "workbuddy-agent")]
fn only_running(mut paths: BTreeSet<PathBuf>) -> Result<PathBuf, &'static str> {
    if paths.len() > 1 {
        return Err("expected_one_distribution");
    }
    paths.pop_first().ok_or("not_running")
}

#[cfg(feature="workbuddy-agent")]
fn runtime_path(base:&Path,path:&Path)->bool {
    local_path(path) && path.ancestors().nth(2)==Some(base)
        && path.file_name().is_some_and(|n| n.eq_ignore_ascii_case("node.exe"))
        && path.parent().and_then(Path::file_name).and_then(|n| n.to_str()).is_some_and(|v|
        !v.is_empty() && v.len()<=48 && v.as_bytes()[0].is_ascii_digit()
         && v.bytes().all(|b| b.is_ascii_digit() || matches!(b,b'.'|b'-')))
}

/// Bind only to a running child of this desktop instance. Do not select a
/// Node version by looking through installation folders or the user's PATH.
#[cfg(feature="workbuddy-agent")]
pub(super) fn running_runtime(target:&Target)->Result<(u32,PathBuf),&'static str>{
    let desktop=desktop_processes()?;
    let mut roots=desktop.iter().filter_map(|&(pid,parent)|{
        (!desktop.iter().any(|&(p,_)|p==parent) && super::source::same_session(pid)
             && target.matches_sender(pid)).then_some(pid)
    });
    let root=roots.next().ok_or("no_desktop_root")?;
    if roots.next().is_some(){return Err("ambiguous_desktop")}
    let home=std::env::var_os("USERPROFILE").ok_or("no_runtime_root")?;
    let base=PathBuf::from(home).join(r".workbuddy\binaries\node\versions");
    let mut paths=BTreeSet::new();
    for (pid,parent) in named_processes("node.exe")? {
        if !desktop.iter().any(|&(p,_)|p==parent) || !super::source::same_session(pid) {continue}
        let path=image_path(pid).ok_or("unverified_runtime")?;
        if runtime_path(&base,&path) && belongs_to_desktop(target,root,pid,&path){
            paths.insert(path);
        }
    }
    let path=only_running(paths).map_err(|_|"no_unique_active_runtime")?;
    Ok((root,path))
}

pub(super) fn image_path(pid: u32) -> Option<PathBuf> {
    // SAFETY: only image-name metadata is queried. Size is in UTF-16 code units.
    unsafe {
        let raw = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if raw.is_null() {
            return None;
        }
        let handle = OwnedHandle::from_raw_handle(raw);
        let mut buf = vec![0u16; 32768];
        let mut len = buf.len() as u32;
        if QueryFullProcessImageNameW(handle.as_raw_handle(), 0, buf.as_mut_ptr(), &mut len) == 0 {
            return None;
        }
        Some(std::ffi::OsString::from_wide(buf.get(..len as usize)?).into())
    }
}

#[cfg(feature = "workbuddy-agent")]
pub(super) fn desktop_idle() -> bool {
    running_images().is_ok_and(|paths| paths.is_empty())
}
/// An application name is not an identity. Match only a verified, live
/// desktop process and a short chain of that same signed image back to it.
#[cfg(feature = "workbuddy-agent")]
pub(super) fn belongs_to_desktop(target: &Target, desktop: u32, sender: u32, node: &Path) -> bool {
    if sender == 0
        || desktop == 0
        || !super::source::same_session(sender)
        || !super::source::same_session(desktop)
        || !target.matches_sender(desktop)
    {
        return false;
    }
    if sender == desktop {
        return true;
    }
    if image_path(sender).as_deref() != Some(node) && !target.matches_sender(sender) {
        return false;
    }
    // SAFETY: the operating system initializes a fixed-size process table
    // entry. Only the process and parent ids are consulted.
    let tree = unsafe {
        let raw = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if raw == INVALID_HANDLE_VALUE {
            return false;
        }
        let handle = OwnedHandle::from_raw_handle(raw);
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut next = Process32FirstW(handle.as_raw_handle(), &mut entry);
        let mut parents = std::collections::BTreeMap::new();
        while next != 0 {
            parents.insert(entry.th32ProcessID, entry.th32ParentProcessID);
            next = Process32NextW(handle.as_raw_handle(), &mut entry);
        }
        if GetLastError() != ERROR_NO_MORE_FILES {
            return false;
        }
        parents
    };
    let mut pid = sender;
    for _ in 0..6 {
        let Some(&parent) = tree.get(&pid) else {
            return false;
        };
        if parent == desktop {
            return true;
        }
        if parent == pid
            || parent == 0
            || !target.matches_sender(parent)
            || !super::source::same_session(parent)
        {
            return false;
        }
        pid = parent;
    }
    false
}

pub(super) fn approved_path(path: &Path) -> bool {
    let Some(folder) = path.parent() else {
        return false;
    };
    let Some(ver) = folder.file_name().and_then(|v| v.to_str()) else {
        return false;
    };
    path.is_absolute()
        && path
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case(IMAGE))
        && ver
            .split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        && folder
            .parent()
            .is_some_and(|p| p.ends_with(r"WorkBuddy\versions"))
}

fn trusted_signer(image: &File, wide: &[u16]) -> bool {
    let mut input = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: wide.as_ptr(),
        hFile: image.as_raw_handle(),
        ..Default::default()
    };
    let mut trust = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut input },
        dwStateAction: WTD_STATEACTION_VERIFY,
        // No online lookups during a local preflight.
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_DISABLE_MD2_MD4,
        ..Default::default()
    };
    let mut policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: keep the file, WINTRUST_FILE_INFO and provider state live until
    // WTD_STATEACTION_CLOSE. Borrow only the verified leaf, never a timestamp.
    unsafe {
        let ok = WinVerifyTrust(INVALID_HANDLE_VALUE, &mut policy, (&raw mut trust).cast()) == 0;
        let approved = ok
            && !trust.hWVTStateData.is_null()
            && (|| {
                let data = WTHelperProvDataFromStateData(trust.hWVTStateData);
                if data.is_null() {
                    return None;
                }
                let signer = WTHelperGetProvSignerFromChain(data, 0, 0, 0).as_ref()?;
                if signer.csCertChain == 0 || signer.dwError != 0 {
                    return None;
                }
                let leaf = signer.pasCertChain.as_ref()?;
                if leaf.pCert.is_null() || leaf.fTestCert != 0 || leaf.dwError != 0 {
                    return None;
                }
                let mut buffer = [0u16; 256];
                let n = CertGetNameStringW(
                    leaf.pCert,
                    CERT_NAME_SIMPLE_DISPLAY_TYPE,
                    0,
                    null(),
                    buffer.as_mut_ptr(),
                    buffer.len() as u32,
                );
                let s = buffer.get(..(n as usize).checked_sub(1)?)?;
                Some(s.iter().copied().eq(PUBLISHER.encode_utf16()))
            })() == Some(true);
        trust.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(INVALID_HANDLE_VALUE, &mut policy, (&raw mut trust).cast());
        approved
    }
}

fn local_path(path: &Path) -> bool {
    use std::path::{Component, Prefix};
    path.is_absolute()
        && matches!(path.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)))
        && !path.components().any(|c| matches!(c, Component::ParentDir))
}

fn signed_image(path: &Path) -> Option<(File, Vec<u16>)> {
    if !local_path(path) {
        return None;
    }
    // Inspect from the drive root down, before traversing any component.
    for part in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        let meta = std::fs::symlink_metadata(part).ok()?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return None;
        }
    }
    let image = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .ok()?;
    let info = image.metadata().ok()?;
    if !info.is_file() || info.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return None;
    }
    let wide = path
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    trusted_signer(&image, &wide).then_some((image, wide))
}

#[cfg(feature = "workbuddy-agent")]
fn launcher_path(local: &Path) -> Result<PathBuf, &'static str> {
    if !local_path(local) {
        return Err("no_install_root");
    }
    Ok(local.join(r"Programs\WorkBuddy\WorkBuddy.exe"))
}

#[cfg(feature = "workbuddy-agent")]
fn child_in(root: &Path, image: &Path) -> bool {
    approved_path(image) && image.ancestors().nth(3) == Some(root)
}

#[cfg(feature = "workbuddy-agent")]
fn direct_child(
    launcher_pid: u32,
    entries: impl IntoIterator<Item = (u32, u32)>,
    mut verify: impl FnMut(u32) -> Result<bool, &'static str>,
) -> Result<Option<u32>, &'static str> {
    if launcher_pid == 0 {
        return Err("unverified");
    }
    let mut found = None;
    for (pid, parent) in entries {
        if parent != launcher_pid {
            continue;
        }
        if pid == 0 || pid == launcher_pid {
            return Err("unverified");
        }
        if verify(pid)? && found.replace(pid).is_some() {
            return Err("ambiguous");
        }
    }
    Ok(found)
}

#[cfg(feature = "workbuddy-agent")]
pub(super) struct Launcher {
    path: PathBuf,
    _image: File,
}

#[cfg(feature = "workbuddy-agent")]
impl Launcher {
    pub(super) fn installed() -> Result<Self, &'static str> {
        let local = std::env::var_os("LOCALAPPDATA").ok_or("no_install_root")?;
        let path = launcher_path(Path::new(&local))?;
        let (image, _) = signed_image(&path).ok_or("unverified_launcher")?;
        Ok(Self {
            path,
            _image: image,
        })
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    /// The caller retains the launcher process handle even if it has already
    /// exited. Its PID is a parent key, never a request to attach by name.
    pub(super) fn child(&self, launcher_pid: u32) -> Result<Option<u32>, &'static str> {
        let root = self.path.parent().ok_or("no_install_root")?;
        direct_child(launcher_pid, desktop_processes()?, |pid| {
            verified_child(root, launcher_pid, pid)
        })
    }
}

#[cfg(feature = "workbuddy-agent")]
fn verified_child(root: &Path, launcher_pid: u32, pid: u32) -> Result<bool, &'static str> {
    use windows_sys::Win32::{
        Foundation::{ERROR_INVALID_PARAMETER, WAIT_OBJECT_0, WAIT_TIMEOUT},
        System::Threading::{PROCESS_SYNCHRONIZE, WaitForSingleObject},
    };
    // SAFETY: query and liveness rights only. Pin the process object during
    // verification, then recheck the snapshot relationship with that PID held.
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    if raw.is_null() {
        // SAFETY: capture the OpenProcess error before any other Win32 call.
        return if unsafe { GetLastError() } == ERROR_INVALID_PARAMETER {
            Ok(false)
        } else {
            Err("unverified")
        };
    }
    // SAFETY: OpenProcess returned a non-null handle owned by this call.
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    let alive = || {
        // SAFETY: zero-time wait on a valid, locally owned process handle.
        match unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } {
            WAIT_TIMEOUT => Ok(true),
            WAIT_OBJECT_0 => Ok(false),
            _ => Err("unverified"),
        }
    };
    if !alive()? || !super::source::same_session(pid) {
        return Ok(false);
    }
    let verify = || {
        let path = image_path(pid).ok_or("unverified")?;
        if !child_in(root, &path) {
            return Ok(false);
        }
        let target = Target::verify(&path).ok_or("unverified")?;
        if !target.matches_sender(pid) {
            return Err("unverified");
        }
        Ok(desktop_processes()?.contains(&(pid, launcher_pid)))
    };
    let verified = verify();
    if alive()? { verified } else { Ok(false) }
}

fn application_id(wide: &[u16]) -> Option<Vec<u8>> {
    // SAFETY: WFP owns the temporary blob. Copy at most one Windows path then
    // release the entire allocation, never return its inner pointer.
    unsafe {
        let mut ptr: *mut FWP_BYTE_BLOB = null_mut();
        if FwpmGetAppIdFromFileName0(wide.as_ptr(), &mut ptr) != 0 || ptr.is_null() {
            return None;
        }
        let blob = &*ptr;
        let bytes =
            if !blob.data.is_null() && (4..=65536).contains(&blob.size) && blob.size % 2 == 0 {
                let raw = std::slice::from_raw_parts(blob.data, blob.size as usize);
                raw.ends_with(&[0, 0]).then(|| raw.to_vec())
            } else {
                None
            };
        super::free_wfp(ptr);
        bytes
    }
}

impl Target {
    #[cfg(feature = "workbuddy-agent")]
    pub(super) fn distribution() -> Result<(Self, PathBuf), &'static str> {
        let exe = only_running(running_images()?)?;
        let entry=Launcher::installed()?;
        if !child_in(entry.path().parent().ok_or("no_install_root")?,&exe){return Err("foreign_installation")}
        let hold = Self::verify(&exe).ok_or("unverified")?;
        Ok((hold, exe.parent().ok_or("unverified")?.to_owned()))
    }
    pub fn discover() -> Result<Self, &'static str> {
        let paths = running_images()?;
        if paths.is_empty() {
            return Err("not_running");
        }
        if paths.len() != 1 {
            return Err("ambiguous");
        }
        let path = paths.first().ok_or("unverified")?;
        Self::verify(path).ok_or("unverified")
    }
    fn verify(path: &Path) -> Option<Self> {
        if !approved_path(path) {
            return None;
        }
        let (image, wide) = signed_image(path)?;
        let app_id = application_id(&wide)?;
        Some(Self {
            _image: image,
            app_id,
        })
    }

    #[cfg(any(feature = "workbuddy-trial", feature = "workbuddy-local", feature = "workbuddy-routed"))]
    pub fn matches_sender(&self, pid: u32) -> bool {
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
        };
        fn file_id(f: &File) -> Option<(u32, u32, u32)> {
            let mut info = BY_HANDLE_FILE_INFORMATION::default();
            // SAFETY: the open handle stays live while Win32 initializes info.
            if unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut info) } == 0 {
                return None;
            }
            Some((
                info.dwVolumeSerialNumber,
                info.nFileIndexHigh,
                info.nFileIndexLow,
            ))
        }
        let Some(path) = image_path(pid) else {
            return false;
        };
        if !approved_path(&path) {
            return false;
        }
        let wide = path
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect::<Vec<_>>();
        let Ok(file) = OpenOptions::new().read(true).share_mode(1).open(&path) else {
            return false;
        };
        let Some(current) = file_id(&file) else {
            return false;
        };
        file_id(&self._image) == Some(current)
            && application_id(&wide).as_ref() == Some(&self.app_id)
    }
}

#[cfg(all(test, feature = "workbuddy-agent"))]
mod selection_tests {
    use super::*;
    #[test]
    fn only_an_observed_runtime_can_be_used_and_never_the_latest_folder() {
        let base=Path::new(r"D:\Profiles\Example\.workbuddy\binaries\node\versions");
        let node=base.join(r"22.5.1-2\node.exe");
        let other=base.join(r"25.0.0-4\node.exe");
        assert!(runtime_path(base,&node));
        assert!(runtime_path(base,&other));
        for bad in [r"..\node.exe",r"22\x\node.exe",r"22\other.exe",r"22\..\node.exe",r"C:\alt\versions\22\node.exe",r"current\node.exe"]{
            assert!(!runtime_path(base,&base.join(bad)));
        }
        assert!(only_running(BTreeSet::new()).is_err());
        assert!(only_running(BTreeSet::from([node,other])).is_err());
    }

    #[test]
    fn a_running_image_is_required_and_versions_are_never_ranked() {
        let one = PathBuf::from(r"C:\Fixture\Programs\WorkBuddy\versions\1.8.0\WorkBuddy-app.exe");
        let other =
            PathBuf::from(r"C:\Fixture\Programs\WorkBuddy\versions\2.0.1\WorkBuddy-app.exe");
        assert_eq!(only_running(BTreeSet::new()), Err("not_running"));
        assert_eq!(
            only_running(BTreeSet::from([one.clone(), one.clone()])),
            Ok(one.clone())
        );
        assert!(only_running(BTreeSet::from([one, other])).is_err());
    }

    #[test]
    fn only_the_official_entry_and_its_own_installation_are_candidates() {
        let entry = launcher_path(Path::new(r"C:\Fixture")).unwrap();
        assert_eq!(
            entry,
            Path::new(r"C:\Fixture\Programs\WorkBuddy\WorkBuddy.exe")
        );
        for bad in [
            r"relative",
            r"C:relative",
            r"C:\Fixture\..\Other",
            r"\\remote\share",
        ] {
            assert!(launcher_path(Path::new(bad)).is_err());
        }
        let root = entry.parent().unwrap();
        assert!(child_in(
            root,
            &root.join(r"versions\3.0.4\WorkBuddy-app.exe")
        ));
        for other in [
            r"C:\Other\Programs\WorkBuddy\versions\3.0.4\WorkBuddy-app.exe",
            r"C:\Fixture\Programs\WorkBuddy\copy\WorkBuddy\versions\3.0.4\WorkBuddy-app.exe",
            r"C:\Fixture\Programs\WorkBuddy\versions\3.0.4\WorkBuddy.exe",
            r"C:\Fixture\Programs\WorkBuddy\versions\3.0.4\bin\WorkBuddy-app.exe",
        ] {
            assert!(!child_in(root, Path::new(other)));
        }
    }

    #[test]
    fn direct_child_only_and_no_fallback_to_an_unrelated_process() {
        // The launcher itself need not appear in the process snapshot.
        let entries = [(11, 10), (12, 11), (13, 10), (14, 99)];
        let mut checked = Vec::new();
        let found = direct_child(10, entries, |pid| {
            checked.push(pid);
            Ok(pid == 13)
        });
        assert_eq!(found, Ok(Some(13)));
        assert_eq!(checked, [11, 13]);
        assert_eq!(direct_child(10, entries, |_| Ok(false)), Ok(None));
        assert_eq!(direct_child(10, [], |_| Ok(true)), Ok(None));
    }

    #[test]
    fn ambiguous_unverifiable_and_invalid_child_ids_fail_closed() {
        let entries = [(11, 10), (13, 10)];
        assert_eq!(direct_child(10, entries, |_| Ok(true)), Err("ambiguous"));
        assert_eq!(
            direct_child(10, entries, |pid| if pid == 11 {
                Ok(true)
            } else {
                Err("unverified")
            }),
            Err("unverified")
        );
        assert!(direct_child(0, [(11, 0)], |_| Ok(true)).is_err());
        assert!(direct_child(10, [(10, 10)], |_| Ok(true)).is_err());
        assert!(direct_child(10, [(0, 10)], |_| Ok(true)).is_err());
    }
}
