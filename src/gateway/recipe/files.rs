//! An adapter must establish exclusive management of a private, same-volume
//! state directory and compatible permissions for publishing into the app.
//! Locking serializes our writers. It is not a portable compare-and-swap
//! against a third party racing a directory or file rename.
use super::{
    Binding, LOCK, RecipeError,
    RecipeError::{Conflict, Unavailable},
};
use std::{
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub(super) const MAX: usize = 1024 * 1024;
const STAGE: &str = "codex-write.tmp";

pub(super) struct Transaction {
    _lock: File,
    stage: PathBuf,
}

struct Staged<'a>(Option<&'a Path>);

impl Drop for Staged<'_> {
    fn drop(&mut self) {
        if let Some(path) = self.0 {
            let _ = fs::remove_file(path);
        }
    }
}

fn linked(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0 // FILE_ATTRIBUTE_REPARSE_POINT
    }
    #[cfg(not(windows))]
    {
        meta.is_symlink()
    }
}

fn exists(path: &Path) -> Result<bool, RecipeError> {
    match path.symlink_metadata() {
        Ok(meta) if meta.is_file() && !linked(&meta) => Ok(true),
        Ok(_) => Err(Conflict),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(Unavailable),
    }
}

fn writable() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

impl Binding<'_> {
    pub(super) fn validate_directories(&self) -> Result<(), RecipeError> {
        if self.journal_key.is_none()
            || self.state.starts_with(&self.home)
            || self.home.starts_with(&self.state)
        {
            return Err(Conflict);
        }
        for dir in [&self.home, &self.state] {
            let meta = dir.symlink_metadata().map_err(|_| Unavailable)?;
            if !meta.is_dir()
                || linked(&meta)
                || dir.canonicalize().map_err(|_| Unavailable)? != *dir
            {
                return Err(Conflict);
            }
        }
        Ok(())
    }

    pub(super) fn lock(&self) -> Result<Transaction, RecipeError> {
        self.validate_directories()?;
        let path = self.state.join(LOCK);
        let file = writable()
            .create_new(!exists(&path)?)
            .open(path)
            .map_err(|_| Unavailable)?;
        file.try_lock().map_err(|_| Unavailable)?;
        let stage = self.state.join(STAGE);
        // Only the adapter's one reserved stage can be cleaned up after a
        // crash. Never enumerate or remove files in the application directory.
        if exists(&stage)? {
            fs::remove_file(&stage).map_err(|_| Unavailable)?;
        }
        Ok(Transaction { _lock: file, stage })
    }
}

fn open(path: &Path) -> Result<Option<File>, RecipeError> {
    if !exists(path)? {
        return Ok(None);
    }
    let mut source = OpenOptions::new();
    source.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Permit atomic moves, but reject competing data writers.
        source.share_mode(0x1 | 0x4).custom_flags(0x0020_0000);
    }
    let file = source.open(path).map_err(|_| Unavailable)?;
    let meta = file.metadata().map_err(|_| Unavailable)?;
    if !meta.is_file() || linked(&meta) || meta.permissions().readonly() {
        return Err(Conflict);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 {
            return Err(Conflict);
        }
        file.try_lock_shared().map_err(|_| Unavailable)?;
    }
    Ok(Some(file))
}

fn contents(file: &File) -> Result<String, RecipeError> {
    let mut s = String::new();
    file.take((MAX + 1) as u64)
        .read_to_string(&mut s)
        .map_err(|_| Conflict)?;
    if s.len() > MAX {
        return Err(Conflict);
    }
    Ok(s)
}

pub(super) fn read(path: &Path) -> Result<Option<String>, RecipeError> {
    open(path)?.as_ref().map(contents).transpose()
}

pub(super) fn unchanged(path: &Path, before: Option<&str>) -> Result<Option<File>, RecipeError> {
    let guard = open(path)?;
    let observed = Zeroizing::new(guard.as_ref().map(contents).transpose()?);
    if observed.as_deref() != before {
        return Err(Conflict);
    }
    Ok(guard)
}

impl Transaction {
    pub(super) fn replace(
        &self,
        path: &Path,
        before: Option<&str>,
        after: &str,
        authorize: impl Fn() -> Result<(), RecipeError>,
        check: impl FnOnce() -> Result<Option<File>, RecipeError>,
    ) -> Result<(), RecipeError> {
        if after.len() > MAX {
            return Err(Conflict);
        }
        authorize()?;
        let mut out = writable()
            .create_new(true)
            .open(&self.stage)
            .map_err(|_| Unavailable)?;
        let mut cleanup = Staged(Some(&self.stage));
        out.write_all(after.as_bytes())
            .and_then(|_| out.sync_all())
            .map_err(|_| Unavailable)?;
        drop(out);
        let _other = check()?;
        let _staged = unchanged(&self.stage, Some(after))?;
        let _target = unchanged(path, before)?;
        // Validation and the two bounded rereads can outlive the policy.
        authorize()?;
        if before.is_none() {
            // A create must not overwrite a newly arrived application file.
            fs::hard_link(&self.stage, path).map_err(|e| match e.kind() {
                io::ErrorKind::AlreadyExists => Conflict,
                _ => Unavailable,
            })?;
            fs::remove_file(&self.stage).map_err(|_| Unavailable)?;
        } else {
            fs::rename(&self.stage, path).map_err(|_| Unavailable)?;
        }
        cleanup.0 = None;
        Ok(())
    }
}

pub(super) fn remove(path: &Path, before: &str) -> Result<(), RecipeError> {
    let _target = unchanged(path, Some(before))?;
    fs::remove_file(path).map_err(|_| Unavailable)
}
