//! Public configuration and the app-owned filesystem boundary.
use crate::platform::atomic::{atomic_write_file_pinned, PublishMode};
use crate::types::*;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};

const CONFIG_LIMIT: usize = 256 * 1024;
const CONFIG_BUFFER: usize = CONFIG_LIMIT + 1;

pub fn resolve(
    workspace: &Path,
    portable: bool,
    ephemeral: bool,
) -> Result<(RuntimeContext, Config)> {
    resolve_at(
        &std::env::current_exe()?,
        workspace,
        portable,
        ephemeral,
        home,
    )
}

pub(crate) fn home() -> Result<PathBuf> {
    #[cfg(windows)]
    let name = "USERPROFILE";
    #[cfg(unix)]
    let name = "HOME";
    let path = std::env::var_os(name)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or(PocketError::Config("missing home directory"))?;
    Ok(path)
}

pub(crate) fn host_dirs() -> impl Iterator<Item = PathBuf> {
    [
        "APPDATA",
        "LOCALAPPDATA",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "HOME",
    ]
    .into_iter()
    .filter_map(std::env::var_os)
    .map(PathBuf::from)
    .filter(|p| p.is_absolute())
    .map(|p| {
        p.canonicalize()
            .or_else(|_| std::path::absolute(&p))
            .unwrap_or(p)
    })
}

fn overlaps_host(data: &Path) -> bool {
    host_dirs().any(|host| {
        use crate::tools::under;
        under(data, &host)
            || under(&host, data)
            || directory_handle(&host).is_ok_and(|(_, id)| {
                data.ancestors()
                    .any(|a| directory_handle(a).is_ok_and(|(_, other)| other == id))
            })
    })
}

fn resolve_at(
    exe: &Path,
    workspace: &Path,
    portable: bool,
    ephemeral: bool,
    home: impl FnOnce() -> Result<PathBuf>,
) -> Result<(RuntimeContext, Config)> {
    check_path(exe)?;
    if !fs::symlink_metadata(exe)?.is_file() {
        return Err(PocketError::Config("invalid executable"));
    }
    let exe_dir = exe
        .canonicalize()?
        .parent()
        .ok_or(PocketError::Config("missing executable directory"))?
        .to_owned();
    let marker = metadata(&exe_dir.join(".pocket-portable"))?;
    if marker.as_ref().is_some_and(|m| !m.is_file()) {
        return Err(PocketError::Config("invalid portable marker"));
    }
    let portable = portable || marker.is_some();
    let base = if portable { exe_dir.clone() } else { home()? };
    check_path(&base)?;
    let base = base.canonicalize()?;
    let data_dir = base.join(".pocket");
    let workspace = if workspace.as_os_str().is_empty() {
        std::env::current_dir()?
    } else {
        workspace.to_owned()
    };
    check_path(&std::path::absolute(&workspace)?)?;
    let workspace = workspace.canonicalize()?;
    if !workspace.is_dir() {
        return Err(PocketError::Config("invalid workspace"));
    }
    let parent = directory_handle(&base)?;
    let data = metadata(&data_dir)?
        .map(|_| directory_handle(&data_dir))
        .transpose()?;
    if data.as_ref().is_some_and(|d| d.1.volume != parent.1.volume) {
        return Err(PocketError::Denied);
    }
    let mut cfg = Config::default();
    let input = if data.is_some() {
        open_regular(&data_dir.join("config.json"))?
    } else {
        None
    };
    if let Some((file, _)) = input {
        if file.metadata()?.len() > CONFIG_LIMIT as u64 {
            return Err(PocketError::Limit("config size"));
        }
        let mut bytes = Vec::with_capacity(CONFIG_BUFFER);
        file.take(CONFIG_BUFFER as u64).read_to_end(&mut bytes)?;
        if bytes.len() > CONFIG_LIMIT {
            return Err(PocketError::Limit("config size"));
        }
        // Before unique_json allocates any nodes, bound both the raw input
        // and the transient map/array structure used for validation.
        check_structure(&bytes)?;
        // Reject duplicate profile/alias names before deserializing into maps.
        cfg = serde_json::from_value(
            unique_json(&bytes).map_err(|_| PocketError::Config("invalid config JSON"))?,
        )
        .map_err(|_| PocketError::Config("invalid config fields"))?;
    }
    validate(&cfg)?;
    let storage = if ephemeral {
        StorageMode::Ephemeral
    } else {
        cfg.storage.unwrap_or(if portable {
            StorageMode::UsbSafe
        } else {
            StorageMode::PerTurn
        })
    };
    let access_path = if data.is_some() { &data_dir } else { &base };
    let writable = os::writable(
        access_path,
        &data.as_ref().unwrap_or(&parent).0,
        data.is_none(),
    );
    let rt = RuntimeContext::new(RuntimePaths {
        exe_dir,
        data_dir,
        workspace,
        portable,
        storage,
    });
    remember(&rt, 0, Some(parent.1))?;
    remember(&rt, 1, data.map(|p| p.1))?;
    if !writable || (portable && overlaps_host(&rt.paths.data_dir)) {
        rt.persistence.suspend(PersistenceState::ReadOnly);
    }
    Ok((rt, cfg))
}

fn validate(cfg: &Config) -> Result<()> {
    cfg.validate()?;
    for provider in cfg.providers.values() {
        if let Some(url) = &provider.base_url {
            validate_url(url, false)?;
        }
    }
    if let Some(proxy) = &cfg.proxy {
        validate_url(proxy, true)?;
    }
    for server in cfg.mcp_servers.values() {
        if !server.command.is_absolute()
            || server
                .command
                .components()
                .any(|c| c == Component::ParentDir)
            || server.command.as_os_str().as_encoded_bytes().contains(&0)
            || server.args.iter().any(|arg| arg.contains('\0'))
        {
            return Err(PocketError::Config("invalid MCP command"));
        }
    }
    Ok(())
}

/// Accept only unambiguous authorities and path segments. S2 freezes the
/// effective route, including the exact prefix and proxy, before approval.
pub(crate) fn validate_url(url: &str, proxy: bool) -> Result<()> {
    if proxy {
        let raw = url
            .strip_prefix("http://")
            .ok_or(PocketError::Config("invalid proxy"))?;
        if url.len() > 2048 {
            return Err(PocketError::Config("invalid proxy"));
        }
        Authority::parse(raw.strip_suffix('/').unwrap_or(raw), 80)?;
    } else if !canonicalize_origin(url)?.secure {
        return Err(PocketError::Config("HTTPS required"));
    }
    Ok(())
}

fn check_structure(bytes: &Vec<u8>) -> Result<()> {
    if decode_size(bytes).saturating_add(bytes.capacity()) > MAX_LIVE_BYTES {
        return Err(PocketError::Limit("config structure"));
    }
    Ok(())
}

pub fn save(rt: &RuntimeContext, cfg: &Config) -> Result<PublicationOutcome> {
    validate(cfg)?;
    let _permit = rt.memory.reserve(CONFIG_BUFFER)?;
    let mut bytes = vec![0; CONFIG_BUFFER];
    let mut out = &mut bytes[..CONFIG_LIMIT];
    serde_json::to_writer(&mut out, cfg).map_err(|_| PocketError::Limit("config size"))?;
    let written = CONFIG_LIMIT - out.len();
    bytes.truncate(written);
    check_structure(&bytes)?;
    write_in(rt, false, |dir| {
        let path = dir.path().join("config.json");
        let old = fingerprint(&path, CONFIG_LIMIT)?;
        atomic_write_file_pinned(
            &rt.persistence,
            &path,
            Some(dir.id()),
            if old.is_some() {
                PublishMode::Replace
            } else {
                PublishMode::CreateNew
            },
            || {
                dir.verify()?;
                if fingerprint(&path, CONFIG_LIMIT)? != old {
                    return Err(PocketError::Conflict);
                }
                Ok(())
            },
            |out| Ok(out.write_all(&bytes)?),
        )
    })
}

pub(crate) fn metadata(path: &Path) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if os::redirected(&meta) => Err(PocketError::ReparsePoint),
        Ok(meta) => Ok(Some(meta)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Walk *before* canonicalization so it cannot erase a link or junction.
pub(crate) fn check_path(path: &Path) -> Result<()> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(PocketError::Denied);
    }
    #[cfg(windows)]
    if !matches!(path.components().next(), Some(Component::Prefix(p)) if matches!(
        p.kind(), std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)))
    {
        return Err(PocketError::Denied);
    }
    let mut current = PathBuf::new();
    for part in path.components() {
        current.push(part);
        if let Component::Normal(_) = part {
            metadata(&current)?
                .ok_or(io::ErrorKind::NotFound)
                .map_err(io::Error::from)?;
        }
    }
    Ok(())
}

pub(crate) fn identity(file: &File) -> Result<FileIdentity> {
    let m = file.metadata()?;
    if os::redirected(&m) {
        return Err(PocketError::ReparsePoint);
    }
    let (id, links) = os::identity(file)?;
    if !(m.is_dir() || m.is_file() && links == 1) {
        return Err(PocketError::Denied);
    }
    Ok(id)
}

pub(crate) fn open_regular(path: &Path) -> Result<Option<(File, FileIdentity)>> {
    let Some(m) = metadata(path)? else {
        return Ok(None);
    };
    if !m.is_file() {
        return Err(PocketError::Denied);
    }
    let file = os::open(path, false)?;
    if !file.metadata()?.is_file() {
        return Err(PocketError::Denied);
    }
    let id = identity(&file)?;
    Ok(Some((file, id)))
}

pub(crate) fn directory_handle(path: &Path) -> Result<(File, FileIdentity)> {
    let file = os::open(path, true)?;
    if !file.metadata()?.is_dir() {
        return Err(PocketError::Denied);
    }
    let id = identity(&file)?;
    Ok((file, id))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Fingerprint {
    pub id: FileIdentity,
    pub digest: [u8; 32],
    pub len: u64,
}

pub(crate) fn fingerprint(path: &Path, limit: usize) -> Result<Option<Fingerprint>> {
    let Some((file, id)) = open_regular(path)? else {
        return Ok(None);
    };
    let mut hash = Sha256::new();
    let mut input = file.take(limit as u64 + 1);
    let mut chunk = [0u8; 8192];
    let mut len = 0;
    loop {
        let n = input.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        hash.update(&chunk[..n]);
        len += n as u64;
    }
    if len > limit as u64 {
        return Err(PocketError::Limit("file size"));
    }
    Ok(Some(Fingerprint {
        id,
        digest: hash.finalize().into(),
        len,
    }))
}

// RuntimeContext's public layout is frozen. Associate the observed identities
// with its shared interlock, never with a path that may be reused on reinsertion.
struct Root {
    policy: Weak<PersistencePolicy>,
    ids: [Option<FileIdentity>; 3],
}
static ROOTS: Mutex<Vec<Root>> = Mutex::new(Vec::new());

fn remember(rt: &RuntimeContext, index: usize, id: Option<FileIdentity>) -> Result<()> {
    let mut roots = ROOTS.lock().map_err(|_| PocketError::ReadOnly)?;
    roots.retain(|root| root.policy.strong_count() != 0);
    let policy = Arc::downgrade(&rt.persistence);
    let index_of_root = roots
        .iter()
        .position(|root| root.policy.ptr_eq(&policy))
        .unwrap_or_else(|| {
            roots.push(Root {
                policy,
                ids: [None; 3],
            });
            roots.len() - 1
        });
    let ids = &mut roots[index_of_root].ids;
    if ids[index].is_some() && ids[index] != id
        || ids[0]
            .zip(id)
            .is_some_and(|(base, current)| base.volume != current.volume)
    {
        rt.persistence.suspend(PersistenceState::Removed);
        return Err(PocketError::Conflict);
    }
    ids[index] = id;
    Ok(())
}

pub(crate) struct Directory<'a> {
    rt: &'a RuntimeContext,
    pins: Vec<(PathBuf, File, FileIdentity)>,
}

impl<'a> Directory<'a> {
    pub fn inspect(rt: &'a RuntimeContext, sessions: bool) -> Result<Option<Self>> {
        let base = rt.paths.data_dir.parent().ok_or(PocketError::Denied)?;
        let result = (|| {
            check_path(base)?;
            let mut pins = Vec::new();
            for (index, path) in [
                base.to_owned(),
                rt.paths.data_dir.clone(),
                rt.paths.data_dir.join("sessions"),
            ]
            .into_iter()
            .take(if sessions { 3 } else { 2 })
            .enumerate()
            {
                if metadata(&path)?.is_none() {
                    remember(rt, index, None)?;
                    if index == 0 {
                        return Err(PocketError::Conflict);
                    }
                    return Ok(None);
                }
                let (file, id) = directory_handle(&path)?;
                remember(rt, index, Some(id))?;
                pins.push((path, file, id));
            }
            Ok(Some(Self { rt, pins }))
        })();
        if let Err(e) = &result {
            suspend(rt, e);
        }
        result
    }

    pub fn id(&self) -> FileIdentity {
        self.pins.last().unwrap().2
    }

    pub fn path(&self) -> &Path {
        &self.pins.last().unwrap().0
    }

    pub fn verify(&self) -> Result<()> {
        let valid = check_path(&self.pins[0].0).is_ok()
            && self
                .pins
                .iter()
                .all(|(path, _, id)| directory_handle(path).is_ok_and(|(_, actual)| actual == *id));
        if !valid {
            self.rt.persistence.suspend(PersistenceState::Removed);
            return Err(PocketError::Conflict);
        }
        Ok(())
    }

    #[cfg(unix)]
    pub fn handle(&self) -> &File {
        &self.pins.last().unwrap().1
    }

    #[cfg(unix)]
    pub fn sync(&self) -> Result<()> {
        self.rt.persistence.with_write(|| self.handle().sync_all())
    }
}

pub(crate) fn suspend(rt: &RuntimeContext, error: &PocketError) {
    let state = match error {
        PocketError::Io(err) if err.kind() == io::ErrorKind::NotFound => PersistenceState::Removed,
        PocketError::ReparsePoint | PocketError::ParentChanged => PersistenceState::Removed,
        PocketError::Io(_) | PocketError::Denied | PocketError::ReadOnly => {
            PersistenceState::ReadOnly
        }
        _ => return,
    };
    rt.persistence.suspend(state);
}

/// Serialize cooperating writers without leaving a lock file on removable media.
/// Directory creation, file writes and durability each take the policy separately.
pub(crate) fn write_in(
    rt: &RuntimeContext,
    sessions: bool,
    publish: impl FnOnce(&Directory<'_>) -> Result<PublicationOutcome>,
) -> Result<PublicationOutcome> {
    if !matches!(rt.persistence.state(), PersistenceState::Writable(_))
        || rt.paths.storage == StorageMode::Ephemeral
    {
        return Err(PocketError::ReadOnly);
    }
    let result = (|| {
        let base = rt.paths.data_dir.parent().ok_or(PocketError::Denied)?;
        check_path(base)?;
        let (base_handle, id) = directory_handle(base)?;
        remember(rt, 0, Some(id))?;
        let _guard = os::lock(&base_handle, id)?;
        for session_dir in [false, true].into_iter().take(if sessions { 2 } else { 1 }) {
            if Directory::inspect(rt, session_dir)?.is_none() {
                let path = if session_dir {
                    rt.paths.data_dir.join("sessions")
                } else {
                    rt.paths.data_dir.clone()
                };
                let parent = path.parent().ok_or(PocketError::Denied)?;
                let (handle, parent_id) = directory_handle(parent)?;
                remember(rt, usize::from(session_dir), Some(parent_id))?;
                rt.persistence
                    .with_write(|| os::create_directory(&handle, &path))?;
                #[cfg(unix)]
                rt.persistence.with_write(|| handle.sync_all())?;
            }
        }
        let dir = Directory::inspect(rt, sessions)?.ok_or(PocketError::Conflict)?;
        let outcome = publish(&dir)?;
        if outcome == PublicationOutcome::Unchanged && dir.verify().is_ok() {
            rt.persistence.suspend(PersistenceState::ReadOnly);
        }
        Ok(outcome)
    })();
    if let Err(e) = &result {
        suspend(rt, e);
    }
    result
}

#[cfg(unix)]
mod os {
    use super::*;
    use std::os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    };

    pub fn redirected(meta: &fs::Metadata) -> bool {
        meta.is_symlink()
    }

    pub fn open(path: &Path, dir: bool) -> io::Result<File> {
        File::options()
            .read(true)
            .custom_flags(
                libc::O_NOFOLLOW
                    | libc::O_CLOEXEC
                    | if dir {
                        libc::O_DIRECTORY
                    } else {
                        libc::O_NONBLOCK
                    },
            )
            .open(path)
    }

    pub fn create_directory(parent: &File, path: &Path) -> io::Result<()> {
        let leaf = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
        let leaf = std::ffi::CString::new(leaf.as_bytes())?;
        // SAFETY: a single leaf relative to a pinned directory descriptor.
        if unsafe { libc::mkdirat(parent.as_raw_fd(), leaf.as_ptr(), 0o700) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn identity(file: &File) -> io::Result<(FileIdentity, u64)> {
        let m = file.metadata()?;
        Ok((
            FileIdentity {
                volume: m.dev(),
                file: m.ino().into(),
            },
            m.nlink(),
        ))
    }

    pub fn writable(path: &Path, file: &File, _: bool) -> bool {
        let Ok(name) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        let mut info = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: the descriptor and NUL-terminated path are live. Only read
        // the stat buffer after a successful fstatvfs.
        unsafe {
            file.metadata().is_ok_and(|m| m.mode() & 0o222 != 0)
                && libc::fstatvfs(file.as_raw_fd(), info.as_mut_ptr()) == 0
                && info.assume_init().f_flag & libc::ST_RDONLY == 0
                && libc::access(name.as_ptr(), libc::W_OK | libc::X_OK) == 0
        }
    }

    pub fn lock(file: &File, _: FileIdentity) -> Result<&File> {
        file.try_lock().map_err(|e| match e {
            fs::TryLockError::WouldBlock => PocketError::Conflict,
            fs::TryLockError::Error(e) => e.into(),
        })?;
        Ok(file)
    }
}

#[cfg(windows)]
mod os {
    use super::*;
    use std::os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, RawHandle},
    };
    use std::ptr::{null, null_mut};

    use crate::platform::FileInfo;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileInformationByHandle(h: RawHandle, info: *mut FileInfo) -> i32;
        fn GetVolumeInformationByHandleW(
            h: RawHandle,
            name: *mut u16,
            len: u32,
            serial: *mut u32,
            max: *mut u32,
            flags: *mut u32,
            fs: *mut u16,
            fs_len: u32,
        ) -> i32;
        fn CreateMutexW(
            attributes: *const std::ffi::c_void,
            owned: i32,
            name: *const u16,
        ) -> RawHandle;
        fn ReleaseMutex(h: RawHandle) -> i32;
        fn CloseHandle(h: RawHandle) -> i32;
    }

    const OPEN_REPARSE: u32 = 0x0020_0000;
    const DIRECTORY: u32 = 0x0200_0000;
    pub fn redirected(meta: &fs::Metadata) -> bool {
        meta.file_attributes() & 0x400 != 0
    }

    pub fn create_directory(_parent: &File, path: &Path) -> io::Result<()> {
        fs::create_dir(path)
    }

    pub fn open(path: &Path, dir: bool) -> io::Result<File> {
        let mut options = File::options();
        if dir {
            options.access_mode(0x81).share_mode(3); // LIST_DIRECTORY | READ_ATTRIBUTES, deny delete
        } else {
            options.read(true);
        }
        options
            .custom_flags(OPEN_REPARSE | if dir { DIRECTORY } else { 0 })
            .open(path)
    }

    pub fn identity(file: &File) -> io::Result<(FileIdentity, u64)> {
        let mut info = FileInfo::default();
        // SAFETY: FileInfo has the BY_HANDLE_FILE_INFORMATION layout.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((
            FileIdentity {
                volume: info.volume.into(),
                file: (u128::from(info.high) << 32) | u128::from(info.low),
            },
            info.links.into(),
        ))
    }

    pub fn writable(path: &Path, file: &File, missing: bool) -> bool {
        let mut flags = 0;
        // SAFETY: valid directory handle and flags pointer. Other outputs are optional.
        let ok = unsafe {
            GetVolumeInformationByHandleW(
                file.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                null_mut(),
                &mut flags,
                null_mut(),
                0,
            )
        };
        // FILE_READ_ONLY_VOLUME. Ask for directory access without creating a file.
        ok != 0
            && flags & 0x80000 == 0
            && File::options()
                .access_mode(if missing { 4 } else { 6 })
                .custom_flags(DIRECTORY | OPEN_REPARSE)
                .open(path)
                .is_ok()
    }

    pub struct Guard(RawHandle);
    impl Drop for Guard {
        fn drop(&mut self) {
            // SAFETY: this thread acquired the mutex and owns the handle.
            unsafe {
                ReleaseMutex(self.0);
                CloseHandle(self.0);
            }
        }
    }

    pub fn lock(_: &File, id: FileIdentity) -> Result<Guard> {
        let name: Vec<_> = format!("Global\\PocketAgent-{:x}-{:x}\0", id.volume, id.file)
            .encode_utf16()
            .collect();
        // SAFETY: optional attributes and a live, terminated name.
        let h = unsafe { CreateMutexW(null(), 1, name.as_ptr()) };
        let err = io::Error::last_os_error();
        if h.is_null() {
            if err.raw_os_error() == Some(5) {
                // Another user can own the global mutex without granting us access.
                return Err(PocketError::Conflict);
            }
            return Err(err.into());
        }
        if err.raw_os_error() == Some(183) {
            // SAFETY: an existing mutex was opened but not acquired.
            unsafe {
                CloseHandle(h);
            }
            return Err(PocketError::Conflict);
        }
        Ok(Guard(h))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub struct Fixture(pub PathBuf);
    impl Fixture {
        pub fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("pocket-s1-{:016x}", getrandom::u64().unwrap()));
            fs::create_dir(&path).unwrap();
            Self(path.canonicalize().unwrap())
        }
        pub fn runtime(&self, storage: StorageMode) -> RuntimeContext {
            RuntimeContext::new(RuntimePaths {
                exe_dir: self.0.clone(),
                data_dir: self.0.join(".pocket"),
                workspace: self.0.clone(),
                portable: true,
                storage,
            })
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            // Exclusively created fixture. No real app data is used by tests.
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn marker_flags_and_home_are_independent_of_workspace() {
        let bin = Fixture::new();
        let host = Fixture::new();
        let workspace = Fixture::new();
        fs::write(workspace.0.join("config.json"), b"invalid").unwrap();
        let exe = bin.0.join("pocket");
        fs::write(&exe, b"exe").unwrap();
        let (rt, cfg) =
            resolve_at(&exe, &workspace.0, false, false, || Ok(host.0.clone())).unwrap();
        assert_eq!(cfg, Config::default());
        assert_eq!(rt.paths.data_dir, host.0.join(".pocket"));
        assert_eq!(rt.paths.storage, StorageMode::PerTurn);
        assert!(!rt.paths.data_dir.exists());
        let resolve = |flag, ephemeral| {
            resolve_at(&exe, &workspace.0, flag, ephemeral, || {
                panic!("host fallback")
            })
        };
        let (portable, _) = resolve(true, false).unwrap();
        assert_eq!(portable.paths.storage, StorageMode::UsbSafe);
        assert_eq!(portable.paths.data_dir, bin.0.join(".pocket"));
        let marker = bin.0.join(".pocket-portable");
        fs::write(&marker, []).unwrap();
        assert!(resolve(false, false).unwrap().0.paths.portable);
        let cfg = Config {
            storage: Some(StorageMode::PerTurn),
            ..Config::default()
        };
        if overlaps_host(&portable.paths.data_dir) {
            assert_eq!(portable.persistence.state(), PersistenceState::ReadOnly);
            assert!(matches!(save(&portable, &cfg), Err(PocketError::ReadOnly)));
            assert!(!portable.paths.data_dir.exists());
            // Simulate an existing config on this read-only portable medium.
            fs::create_dir(&portable.paths.data_dir).unwrap();
            fs::write(
                portable.paths.data_dir.join("config.json"),
                serde_json::to_vec(&cfg).unwrap(),
            )
            .unwrap();
        } else {
            assert_eq!(
                save(&portable, &cfg).unwrap(),
                PublicationOutcome::Committed
            );
        }
        assert_eq!(
            resolve(false, false).unwrap().0.paths.storage,
            StorageMode::PerTurn
        );
        let (temp, _) = resolve(false, true).unwrap();
        assert_eq!(temp.persistence.state(), PersistenceState::Ephemeral);
        assert!(matches!(save(&temp, &cfg), Err(PocketError::ReadOnly)));
        fs::remove_file(&marker).unwrap();
        fs::create_dir(&marker).unwrap();
        assert!(resolve(true, true).is_err());
    }

    #[test]
    fn per_turn_contention_catches_up_from_the_verified_durable_offset() {
        use crate::session;
        let f = Fixture::new();
        let rt = f.runtime(StorageMode::PerTurn);
        let header = session::new_header().unwrap();
        let id = header.session_id.clone();
        let mut store = session::Store::open(&rt, header).unwrap();
        let turn = |s: &str| SessionRecord::Turn {
            at_ms: 1,
            messages: vec![Message::text(Role::User, s)],
            entries: vec![],
        };
        store.append(turn("one")).unwrap();
        {
            let (file, identity) = directory_handle(&f.0).unwrap();
            let _lock = os::lock(&file, identity).unwrap();
            assert!(matches!(
                store.append(turn("two")),
                Err(PocketError::Conflict)
            ));
        }
        assert_eq!(store.snapshot().messages.len(), 2);
        store.append(turn("three")).unwrap();
        let loaded = session::load(&rt, &id).unwrap();
        assert_eq!(&*loaded, store.snapshot());
        assert_eq!(loaded.messages.len(), 3);
    }

    #[test]
    fn approval_defaults_and_rule_limits_are_strict() {
        let mut cfg: Config = serde_json::from_str("{}").unwrap();
        assert_eq!(cfg.approval_mode, ApprovalMode::Auto);
        assert!(cfg.danger_patterns.is_empty());
        assert_eq!(cfg.limits.approval_timeout_ms, 120_000);
        assert_eq!(cfg.limits.tool_timeout_ms, 30_000);
        for value in ["auto", "ask"] {
            cfg = serde_json::from_value(serde_json::json!({
                "approval_mode": value,
                "limits": {"approval_timeout_ms": 1},
                "danger_patterns": ["  git  publish  "]
            }))
            .unwrap();
            validate(&cfg).unwrap();
            assert_eq!(serde_json::to_value(&cfg).unwrap()["approval_mode"], value);
        }
        assert_eq!(cfg.approval_mode, ApprovalMode::Ask);
        for s in [
            r#"{"approval_mode":"always"}"#,
            r#"{"approval_mode":"Ask"}"#,
            r#"{"danger_patterns":"bad"}"#,
            r#"{"limits":{"approval_timeout":1}}"#,
            r#"{"unknown":true}"#,
        ] {
            assert!(serde_json::from_str::<Config>(s).is_err());
        }
        for ms in [0, 3_600_001] {
            cfg.limits.approval_timeout_ms = ms;
            assert!(validate(&cfg).is_err());
        }
        cfg.limits.approval_timeout_ms = 3_600_000;
        cfg.danger_patterns = vec!["x".repeat(256); 64];
        validate(&cfg).unwrap();
        cfg.danger_patterns.push("one more".into());
        assert!(validate(&cfg).is_err());
        for invalid in ["", "  ", "x\ny", "x\u{7f}", "x\u{85}", &"界".repeat(86)] {
            cfg.danger_patterns = vec![invalid.into()];
            assert!(validate(&cfg).is_err());
        }
    }

    #[test]
    fn rejects_ambiguous_paths_fields_and_origins() {
        let bin = Fixture::new();
        let exe = bin.0.join("pocket");
        let load = || resolve_at(&exe, &bin.0, true, false, home);
        assert!(load().is_err());
        fs::write(&exe, []).unwrap();
        let data = bin.0.join(".pocket");
        fs::create_dir(&data).unwrap();
        for bytes in [
            br#"{"key":"x"}"#.as_slice(),
            br#"{"limits":{"max_rounds":0}}"#,
            br#"{"storage":null,"storage":null}"#,
            &vec![b' '; CONFIG_LIMIT + 1],
        ] {
            fs::write(data.join("config.json"), bytes).unwrap();
            assert!(load().is_err());
        }
        let dense = format!("[{}0]", "0,".repeat(60_000));
        fs::write(data.join("config.json"), dense).unwrap();
        assert!(matches!(
            load(),
            Err(PocketError::Limit("config structure"))
        ));
        for url in [
            "https://host/../api",
            "https://host/%2E%2e",
            "https://host:0",
            "https://user@host",
            "http://x",
            "https://a/#x",
            "https://a?x",
            "https://bad\nhost",
            "https://host//a",
            "https://127.01",
        ] {
            assert!(validate_url(url, false).is_err());
        }
        validate_url("https://[::1]:8080/relay", false).unwrap();
        validate_url("http://proxy.test:8888", true).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn rejects_redirects_and_detects_read_only_without_probes() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let bin = Fixture::new();
        let host = Fixture::new();
        let exe = bin.0.join("pocket");
        fs::write(&exe, []).unwrap();
        let load = || resolve_at(&exe, &bin.0, true, false, home);
        let data = bin.0.join(".pocket");
        symlink(&host.0, &data).unwrap();
        assert!(matches!(load(), Err(PocketError::ReparsePoint)));
        fs::remove_file(&data).unwrap();
        fs::set_permissions(&bin.0, fs::Permissions::from_mode(0o555)).unwrap();
        assert_eq!(
            load().unwrap().0.persistence.state(),
            PersistenceState::ReadOnly
        );
        fs::set_permissions(&bin.0, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!data.exists());
    }
}
