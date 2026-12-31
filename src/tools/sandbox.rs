//! The root handle is the authority. Every walk starts there, including a
//! repeated walk at publication. An absent suffix never hides a lookup error.
use super::checkpoint::Ring;
use crate::types::*;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, Mutex, MutexGuard, TryLockError,
};
use std::time::Duration;

const INVALID: PocketError = PocketError::Sandbox("invalid workspace path");
const PROTECTED: PocketError = PocketError::Sandbox("protected workspace path");

pub(super) fn relative(raw: &str, search: bool) -> Result<PathBuf> {
    if search && raw == "." {
        return Ok(PathBuf::new());
    }
    if raw.len() > 4096
        || raw.contains(char::is_control)
        || raw.contains([':', '<', '>', '"', '|', '?', '*'])
    {
        return Err(INVALID);
    }
    let mut path = PathBuf::new();
    for (depth, part) in raw.split(['/', '\\']).enumerate() {
        if depth >= 128 || part.is_empty() || part.ends_with(['.', ' ']) {
            return Err(INVALID);
        }
        let stem = part
            .split('.')
            .next()
            .unwrap_or_default()
            .trim_end_matches(' ')
            .to_ascii_uppercase();
        let device = stem
            .strip_prefix("COM")
            .or_else(|| stem.strip_prefix("LPT"));
        if matches!(
            &*stem,
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
        ) || matches!(
            device,
            Some("1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³")
        ) {
            return Err(INVALID);
        }
        let lower = part.to_ascii_lowercase();
        if part.eq_ignore_ascii_case(".pocket-portable")
            || part.eq_ignore_ascii_case(".pocket")
            || lower.starts_with(".pocket-") && lower.ends_with(".tmp")
        {
            return Err(PROTECTED);
        }
        path.push(part);
    }
    Ok(path)
}

pub(super) fn key(path: &Path) -> Result<String> {
    Ok(path.to_str().ok_or(INVALID)?.to_uppercase())
}
pub(crate) fn under(path: &Path, base: &Path) -> bool {
    let mut p = path.components();
    base.components().all(|b| {
        p.next().is_some_and(|a| {
            #[cfg(windows)]
            if let (std::path::Component::Prefix(x), std::path::Component::Prefix(y)) = (a, b) {
                use std::path::Prefix::{Disk, VerbatimDisk, VerbatimUNC, UNC};
                match (x.kind(), y.kind()) {
                    (Disk(x) | VerbatimDisk(x), Disk(y) | VerbatimDisk(y)) => {
                        return x.eq_ignore_ascii_case(&y)
                    }
                    (UNC(s, sh) | VerbatimUNC(s, sh), UNC(t, th) | VerbatimUNC(t, th)) => {
                        return s.to_string_lossy().to_uppercase()
                            == t.to_string_lossy().to_uppercase()
                            && sh.to_string_lossy().to_uppercase()
                                == th.to_string_lossy().to_uppercase()
                    }
                    _ => {}
                }
            }
            a == b
                || a.as_os_str().to_string_lossy().to_uppercase()
                    == b.as_os_str().to_string_lossy().to_uppercase()
        })
    })
}

struct Protected {
    path: PathBuf,
    identity: Option<FileIdentity>,
    write_only: bool,
}

impl Protected {
    fn new(path: &Path, write_only: bool) -> Result<Self> {
        let mut path = std::path::absolute(path)?;
        let mut suffix = Vec::new();
        loop {
            match fs::symlink_metadata(&path) {
                Ok(meta) => {
                    os::reject_link(&meta)?;
                    let file = os::trusted(&path, meta.is_dir())?;
                    let id = os::info(&file)?.0;
                    let mut abs = os::final_path(&file, &path)?;
                    for name in suffix.iter().rev() {
                        abs.push(name)
                    }
                    return Ok(Self {
                        path: abs,
                        identity: suffix.is_empty().then_some(id),
                        write_only,
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    suffix.push(path.file_name().ok_or(INVALID)?.to_owned());
                    if !path.pop() {
                        return Err(INVALID);
                    }
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
}

pub struct Workspace {
    pub(crate) root: PathBuf,
    pub(super) id: FileIdentity,
    handle: File,
    protected: Vec<Protected>,
    generation: AtomicU64,
    lost: AtomicBool,
    mutations: Mutex<()>,
    pub(super) policy: PersistencePolicy,
    pub(super) ring: Mutex<Ring>,
    pub(crate) memory: Arc<MemoryBudget>,
}

impl Workspace {
    pub fn open(runtime: &RuntimeContext) -> Result<Arc<Self>> {
        let paths = &runtime.paths;
        let path = &paths.workspace;
        os::reject_link(&fs::symlink_metadata(path)?)?;
        let handle = os::trusted(path, true)?;
        let root = os::final_path(&handle, path)?;
        key(&root)?;
        let id = os::info(&handle)?.0;
        if !handle.metadata()?.is_dir() || !root.is_absolute() {
            return Err(INVALID);
        }
        let exe = std::env::current_exe()?;
        let mut protected = vec![
            Protected::new(&paths.data_dir, false)?,
            Protected::new(&exe, false)?,
            Protected::new(&paths.exe_dir.join(".pocket-portable"), false)?,
        ];
        if let Some(parent) = exe.parent() {
            protected.push(Protected::new(&parent.join(".pocket-portable"), false)?);
        }
        if paths.portable {
            for p in crate::config::host_dirs() {
                // A host directory may be a junction or inaccessible. Keep
                // at least its canonical/absolute spelling as a write deny.
                protected.push(Protected::new(&p, true).unwrap_or(Protected {
                    path: p,
                    identity: None,
                    write_only: true,
                }));
            }
        }
        let ws = Arc::new(Self {
            root,
            id,
            handle,
            protected,
            generation: AtomicU64::new(1),
            lost: AtomicBool::new(false),
            mutations: Mutex::new(()),
            policy: PersistencePolicy::new(PersistenceState::Writable(StorageMode::PerTurn)),
            ring: Mutex::new(Ring::default()),
            memory: runtime.memory.clone(),
        });
        ws.check_root()?;
        Ok(ws)
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }
    pub(super) fn advance(&self) -> Result<u64> {
        self.generation
            .try_update(Ordering::AcqRel, Ordering::Acquire, |v| v.checked_add(1))
            .map(|v| v + 1)
            .map_err(|_| PocketError::Limit("workspace generation"))
    }
    pub(crate) fn check_root(&self) -> Result<()> {
        if self.lost.load(Ordering::Acquire) {
            return Err(PocketError::Conflict);
        }
        if let Err(error) = self.validate_root() {
            // Once a pinned root goes missing, even temporary reinsertion
            // cannot revive outstanding approvals. Require a fresh open.
            if !self.lost.swap(true, Ordering::AcqRel) {
                self.policy.suspend(PersistenceState::Removed);
                self.advance()?;
            }
            return Err(error);
        }
        Ok(())
    }
    fn validate_root(&self) -> Result<()> {
        os::reject_link(&fs::symlink_metadata(&self.root)?)?;
        let now = os::trusted(&self.root, true)?;
        if os::info(&now)?.0 != self.id || os::final_path(&now, &self.root)? != self.root {
            return Err(PocketError::Conflict);
        }
        self.allowed(&self.root, Some(self.id), false)
    }
    pub(super) fn verify(&self, expected: u64) -> Result<()> {
        self.check_root()?;
        if self.generation() != expected {
            return Err(PocketError::Conflict);
        }
        Ok(())
    }
    pub(super) fn writer(&self, c: RunControl<'_>) -> Result<MutexGuard<'_, ()>> {
        loop {
            let left = c.remaining()?;
            match self.mutations.try_lock() {
                Ok(guard) => {
                    self.check_root()?;
                    if !self
                        .ring
                        .lock()
                        .map_err(|_| PocketError::ReadOnly)?
                        .degraded
                        .is_empty()
                        || !matches!(self.policy.state(), PersistenceState::Writable(_))
                    {
                        return Err(PocketError::ReadOnly);
                    }
                    return Ok(guard);
                }
                Err(TryLockError::WouldBlock) => {
                    std::thread::sleep(left.min(Duration::from_millis(5)))
                }
                Err(_) => return Err(PocketError::ReadOnly),
            }
        }
    }

    fn allowed(&self, path: &Path, id: Option<FileIdentity>, write: bool) -> Result<()> {
        if id.is_some_and(|i| i.volume != self.id.volume)
            || self.protected.iter().any(|p| {
                (!p.write_only || write)
                    && (under(path, &p.path) || (id.is_some() && p.identity == id))
            })
        {
            return Err(PROTECTED);
        }
        Ok(())
    }

    /// Only internal callers may supply the empty path for the capability itself.
    pub(super) fn walk(&self, rel: &Path, write: bool) -> Result<Node> {
        self.check_root()?;
        self.allowed(&self.root, Some(self.id), write)?;
        let mut path = self.root.clone();
        let mut dirs = vec![(self.handle.try_clone()?, self.id)];
        let mut leaf = None;
        let mut missing = 0;
        if !rel.as_os_str().is_empty() {
            let raw = rel.to_str().ok_or(INVALID)?;
            let normalized = relative(raw, false)?;
            if normalized.as_os_str() != rel.as_os_str() {
                return Err(INVALID);
            }
            let mut parts = rel.iter().peekable();
            while let Some(name) = parts.next() {
                path.push(name);
                self.allowed(&path, None, write)?;
                if missing > 0 {
                    missing += 1;
                    continue;
                }
                let parent = &dirs.last().ok_or(INVALID)?.0;
                let opened = match os::child(parent, &path) {
                    Err(PocketError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                        missing = 1;
                        continue;
                    }
                    r => r?,
                };
                let meta = opened.metadata()?;
                os::reject_link(&meta)?;
                let (id, fp) = os::info(&opened)?;
                let actual = os::final_path(&opened, &path)?;
                self.allowed(&actual, Some(id), write)?;
                // Accept case differences only. This also rejects short-name aliases.
                if !under(&actual, &self.root) || key(&actual)? != key(&path)? {
                    return Err(INVALID);
                }
                path = actual;
                if meta.is_dir() {
                    dirs.push((opened, id))
                } else if meta.is_file() && fp.links == 1 && parts.peek().is_none() {
                    leaf = Some(opened)
                } else {
                    return Err(INVALID);
                }
            }
        }
        Ok(Node {
            path,
            dirs,
            leaf,
            missing,
        })
    }

    pub(super) fn directory(&self, rel: &Path) -> Result<Node> {
        let node = self.walk(rel, false)?;
        if !node.is_dir() {
            return Err(INVALID);
        }
        Ok(node)
    }
}

/// Parent handles survive through the atomic rename. Files are read from the
/// actual checked handle, never by reopening a model supplied name.
pub(super) struct Node {
    pub path: PathBuf,
    dirs: Vec<(File, FileIdentity)>,
    pub leaf: Option<File>,
    pub missing: usize,
}
impl Node {
    pub fn is_dir(&self) -> bool {
        self.missing == 0 && self.leaf.is_none()
    }
    pub fn parent_id(&self) -> FileIdentity {
        self.dirs.last().expect("root pinned").1
    }
    pub fn ancestors(&self) -> Vec<FileIdentity> {
        self.dirs.iter().map(|d| d.1).collect()
    }
    pub fn parent(&self) -> &File {
        &self.dirs.last().expect("root pinned").0
    }
    pub fn entries(&self) -> Result<fs::ReadDir> {
        if !self.is_dir() {
            return Err(INVALID);
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            Ok(fs::read_dir(format!(
                "/proc/self/fd/{}",
                self.parent().as_raw_fd()
            ))?)
        }
        #[cfg(not(target_os = "linux"))]
        Ok(fs::read_dir(&self.path)?)
    }
    pub fn mkdir(&self, policy: &PersistencePolicy) -> Result<PublicationOutcome> {
        if self.missing != 1 {
            return Err(PocketError::Conflict);
        }
        policy.publish(
            || os::mkdir(self.parent(), &self.path),
            || os::sync(self.parent()),
        )
    }
    pub fn remove(mut self, dir: bool, policy: &PersistencePolicy) -> Result<PublicationOutcome> {
        if self.missing != 0 || self.is_dir() != dir || (dir && self.dirs.len() == 1) {
            return Err(INVALID);
        }
        if dir {
            self.dirs.pop();
        }
        self.leaf.take();
        policy.publish(
            || os::unlink(self.parent(), &self.path, dir),
            || os::sync(self.parent()),
        )
    }
}

pub(super) use os::info;

pub(crate) fn executable(path: &Path) -> Result<(PathBuf, FileIdentity, MetadataFingerprint)> {
    if !path.is_absolute() {
        return Err(INVALID);
    }
    let actual = path.canonicalize()?;
    let file = os::trusted(&actual, false)?;
    if !file.metadata()?.is_file() {
        return Err(INVALID);
    }
    let (id, meta) = os::info(&file)?;
    #[cfg(unix)]
    if meta.mode_or_attributes & 0o111 == 0 {
        return Err(INVALID);
    }
    Ok((actual, id, meta))
}

#[cfg(unix)]
mod os {
    use super::*;
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};

    pub fn reject_link(m: &fs::Metadata) -> Result<()> {
        if m.is_symlink() {
            Err(PocketError::ReparsePoint)
        } else {
            Ok(())
        }
    }
    pub fn info(file: &File) -> Result<(FileIdentity, MetadataFingerprint)> {
        let m = file.metadata()?; // fstat, using the open descriptor
        Ok((
            FileIdentity {
                volume: m.dev(),
                file: m.ino().into(),
            },
            MetadataFingerprint {
                modified_ns: m.mtime() as i128 * 1_000_000_000 + m.mtime_nsec() as i128,
                mode_or_attributes: m.mode(),
                links: m.nlink(),
            },
        ))
    }
    pub fn final_path(file: &File, _path: &Path) -> Result<PathBuf> {
        #[cfg(target_os = "linux")]
        return Ok(fs::read_link(format!(
            "/proc/self/fd/{}",
            file.as_raw_fd()
        ))?);
        #[cfg(not(target_os = "linux"))]
        Ok(_path.canonicalize()?)
    }
    fn flags(dir: bool) -> i32 {
        libc::O_RDONLY
            | libc::O_NOFOLLOW
            | libc::O_CLOEXEC
            | libc::O_NONBLOCK
            | if dir { libc::O_DIRECTORY } else { 0 }
    }
    fn owned(fd: i32) -> Result<File> {
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: successful open returned a fresh descriptor.
        Ok(unsafe { File::from_raw_fd(fd) })
    }
    pub fn trusted(path: &Path, dir: bool) -> Result<File> {
        let name = CString::new(path.as_os_str().as_bytes()).map_err(|_| INVALID)?;
        // SAFETY: the NUL-terminated path lives through openat.
        owned(unsafe { libc::openat(libc::AT_FDCWD, name.as_ptr(), flags(dir)) })
    }
    fn leaf(path: &Path) -> io::Result<CString> {
        Ok(CString::new(
            path.file_name()
                .ok_or(io::ErrorKind::InvalidInput)?
                .as_bytes(),
        )?)
    }
    pub fn child(parent: &File, path: &Path) -> Result<File> {
        let name = leaf(path)?;
        let fd = parent.as_raw_fd();
        // SAFETY: stat is an output buffer, parent and name are live.
        let mut stat = unsafe { std::mem::zeroed::<libc::stat>() };
        if unsafe { libc::fstatat(fd, name.as_ptr(), &mut stat, libc::AT_SYMLINK_NOFOLLOW) } < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let dir = match stat.st_mode & libc::S_IFMT {
            libc::S_IFLNK => return Err(PocketError::ReparsePoint),
            libc::S_IFDIR => true,
            libc::S_IFREG if stat.st_nlink == 1 => false,
            _ => return Err(INVALID),
        };
        // RESOLVE_NO_XDEV rejects bind mounts even on the same device.
        #[cfg(target_os = "linux")]
        let raw = unsafe {
            let mut how = std::mem::zeroed::<libc::open_how>();
            how.flags = flags(dir) as u64;
            how.resolve = libc::RESOLVE_NO_XDEV | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_BENEATH;
            libc::syscall(
                libc::SYS_openat2,
                fd,
                name.as_ptr(),
                &how,
                std::mem::size_of_val(&how),
            ) as i32
        };
        #[cfg(target_os = "linux")]
        let raw = if raw < 0
            && matches!(
                io::Error::last_os_error().raw_os_error(),
                Some(libc::ENOSYS | libc::EPERM)
            ) {
            // Single validated component, pinned parent and O_NOFOLLOW.
            // Preserve the fstatat/fstat comparison below on old kernels.
            unsafe { libc::openat(fd, name.as_ptr(), flags(dir)) }
        } else {
            raw
        };
        #[cfg(not(target_os = "linux"))]
        let raw = unsafe { libc::openat(fd, name.as_ptr(), flags(dir)) };
        let file = owned(raw).map_err(|e| match e {
            PocketError::Io(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                PocketError::ReparsePoint
            }
            // A disappearance after a successful stat is drift, not permission to add.
            PocketError::Io(e) if e.kind() == io::ErrorKind::NotFound => PocketError::Conflict,
            e => e,
        })?;
        let m = file.metadata()?;
        if m.dev() != stat.st_dev || m.ino() != stat.st_ino {
            return Err(PocketError::Conflict);
        }
        Ok(file)
    }
    pub fn mkdir(parent: &File, path: &Path) -> io::Result<()> {
        let name = leaf(path)?;
        // SAFETY: one validated leaf under a pinned directory.
        if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    pub fn unlink(parent: &File, path: &Path, dir: bool) -> io::Result<()> {
        let name = leaf(path)?;
        let flags = if dir { libc::AT_REMOVEDIR } else { 0 };
        // SAFETY: the pinned parent and leaf remain live for the syscall.
        if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), flags) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    pub fn sync(parent: &File) -> io::Result<()> {
        parent.sync_all()
    }
}

#[cfg(windows)]
mod os {
    use super::*;
    use std::ffi::{c_void, OsString};
    use std::os::windows::{
        ffi::OsStringExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    };

    use crate::platform::FileInfo;
    #[repr(C)]
    #[derive(Default)]
    struct FileId {
        volume: u64,
        id: [u8; 16],
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileInformationByHandle(file: *mut c_void, info: *mut FileInfo) -> i32;
        fn GetFileInformationByHandleEx(
            file: *mut c_void,
            class: u32,
            info: *mut FileId,
            len: u32,
        ) -> i32;
        fn GetFinalPathNameByHandleW(file: *mut c_void, buf: *mut u16, len: u32, flags: u32)
            -> u32;
    }
    pub fn reject_link(m: &fs::Metadata) -> Result<()> {
        if m.file_attributes() & 0x400 != 0 {
            Err(PocketError::ReparsePoint)
        } else {
            Ok(())
        }
    }
    pub fn info(file: &File) -> Result<(FileIdentity, MetadataFingerprint)> {
        let mut i = FileInfo::default();
        let mut full = FileId::default();
        let h = file.as_raw_handle();
        // SAFETY: both output buffers have the documented C layout.
        if unsafe { GetFileInformationByHandle(h, &mut i) } == 0 {
            return Err(io::Error::last_os_error().into());
        }
        if i.attributes & 0x400 != 0 {
            return Err(PocketError::ReparsePoint);
        }
        let id = if unsafe {
            GetFileInformationByHandleEx(h, 18, &mut full, std::mem::size_of::<FileId>() as u32)
        } != 0
        {
            FileIdentity {
                volume: full.volume,
                file: u128::from_le_bytes(full.id),
            }
        } else {
            // FAT/exFAT volumes may only implement the legacy index.
            FileIdentity {
                volume: i.volume.into(),
                file: ((i.high as u128) << 32) | i.low as u128,
            }
        };
        Ok((
            id,
            MetadataFingerprint {
                modified_ns: (((i.times[5] as i128) << 32) | i.times[4] as i128) * 100,
                mode_or_attributes: i.attributes,
                links: i.links.into(),
            },
        ))
    }
    pub fn final_path(file: &File, _: &Path) -> Result<PathBuf> {
        let mut buf = vec![0u16; 512];
        loop {
            // SAFETY: writable buffer of the supplied length and a borrowed handle.
            let n = unsafe {
                GetFinalPathNameByHandleW(
                    file.as_raw_handle(),
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    0,
                )
            } as usize;
            if n == 0 {
                return Err(io::Error::last_os_error().into());
            }
            if n < buf.len() {
                return Ok(OsString::from_wide(&buf[..n]).into());
            }
            if n > 32768 {
                return Err(INVALID);
            }
            buf.resize(n + 1, 0);
        }
    }
    pub fn trusted(path: &Path, dir: bool) -> Result<File> {
        // OpenOptions uses CreateFileW. Include FILE_LIST_DIRECTORY so
        // share checks apply. Denying FILE_SHARE_DELETE pins each ancestor.
        let file = File::options()
            .access_mode(if dir { 0x81 } else { 0x80000000 })
            .share_mode(if dir { 3 } else { 7 })
            .custom_flags(0x02000000 | 0x00200000)
            .open(path)?;
        reject_link(&file.metadata()?)?;
        Ok(file)
    }
    pub fn child(_: &File, path: &Path) -> Result<File> {
        let m = fs::symlink_metadata(path)?;
        reject_link(&m)?;
        if !m.is_dir() && !m.is_file() {
            return Err(INVALID);
        }
        trusted(path, m.is_dir()).map_err(|e| match e {
            PocketError::Io(e) if e.kind() == io::ErrorKind::NotFound => PocketError::Conflict,
            e => e,
        })
    }
    pub fn mkdir(_: &File, path: &Path) -> io::Result<()> {
        fs::create_dir(path)
    }
    pub fn unlink(_: &File, path: &Path, dir: bool) -> io::Result<()> {
        if dir {
            fs::remove_dir(path)
        } else {
            fs::remove_file(path)
        }
    }
    pub fn sync(_: &File) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::tests::Fixture;
    #[test]
    fn portable_names_reject_devices_and_ambiguous_paths() {
        for bad in [
            "",
            ".",
            "..",
            "x/./y",
            "x/../y",
            "/x",
            r"\x",
            r"\\?\C:\x", // project-os: allow-drive-path
            r"\\.\x",
            r"\??\x",
            r"\\host\share",
            "C:foo",
            "a:b",
            "a//b",
            "x/",
            "a\nb",
            "x\0",
            "a?b",
            "a*",
            "abc. ",
            "abc.",
            "abc ",
            "CON",
            "cOn .log",
            "nul.txt",
            "Prn",
            "COM¹",
            "COM².txt",
            "com³",
            "COM1",
            "com9 .txt",
            "LPT³",
            "LPT1",
            "CLOCK$",
            "CONIN$",
            "conout$.txt",
            "AUX",
            ".POCKET-portable",
            ".pocket/secrets.enc",
        ] {
            assert!(relative(bad, false).is_err(), "{bad:?}")
        }
        assert!(relative(".", true).unwrap().as_os_str().is_empty());
        assert!(relative("a/.", true).is_err());
        assert_eq!(
            relative(r"中文\COM10.txt", false).unwrap(),
            Path::new("中文").join("COM10.txt")
        );
    }

    #[test]
    fn hardlinks_data_identity_and_marker_are_denied() {
        let f = Fixture::new();
        for name in ["private", "PRIVATE/new", "private/x", ".pocket-portable"] {
            assert!(f.ws.walk(Path::new(name), true).is_err())
        }
        fs::write(f.path("a"), "a").unwrap();
        fs::hard_link(f.path("a"), f.path("b")).unwrap();
        assert!(f.ws.walk(Path::new("a"), false).is_err());
        assert!(f.ws.walk(Path::new("b"), true).is_err());
        assert!(f.ws.walk(Path::new("private2"), true).is_ok());
        fs::rename(f.path("private"), f.path("renamed")).unwrap();
        assert!(f.ws.walk(Path::new("renamed"), false).is_err());
    }

    #[test]
    fn link_escape_denied_including_missing_suffix() {
        let f = Fixture::new();
        let link = f.path("outside");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&f.dir.0, &link).unwrap();
        #[cfg(windows)]
        if let Err(e) = std::os::windows::fs::symlink_dir(&f.dir.0, &link) {
            // Creating a symlink requires Developer Mode or a privilege. A
            // junction has the same reparse boundary and needs neither.
            assert_eq!(e.raw_os_error(), Some(1314));
            junction(&link, &f.dir.0);
        }
        let err =
            f.ws.walk(Path::new("outside").join("file").as_path(), true)
                .err()
                .unwrap();
        assert_eq!(err.code(), "reparse_point");
        assert!(err.to_string().contains("OneDrive"));
        assert!(f
            .patch("*** Begin Patch\n*** Add File: outside/a\n+no\n*** End Patch")
            .is_err());
        assert!(!f.dir.0.join("a").exists());
        fs::remove_dir(&link)
            .or_else(|_| fs::remove_file(&link))
            .unwrap();
    }

    #[cfg(windows)]
    fn junction(link: &Path, target: &Path) {
        use std::ffi::c_void;
        use std::os::windows::{
            ffi::OsStrExt,
            fs::OpenOptionsExt,
            io::{AsRawHandle, RawHandle},
        };
        #[link(name = "kernel32")]
        extern "system" {
            fn DeviceIoControl(
                h: RawHandle,
                code: u32,
                input: *const u16,
                size: u32,
                out: *mut c_void,
                out_size: u32,
                returned: *mut u32,
                overlapped: *mut c_void,
            ) -> i32;
        }
        fs::create_dir(link).unwrap();
        let dir = File::options()
            .write(true)
            .custom_flags(0x02200000)
            .open(link)
            .unwrap();
        let print: Vec<u16> = target.as_os_str().encode_wide().collect();
        let name: Vec<_> = r"\??\"
            .encode_utf16()
            .chain(print.iter().copied())
            .collect();
        let mut buffer = vec![
            3,
            0xa000,
            0,
            0,
            0,
            (name.len() * 2) as u16,
            (name.len() * 2 + 2) as u16,
            (print.len() * 2) as u16,
        ];
        buffer.extend(name);
        buffer.push(0);
        buffer.extend(print);
        buffer.push(0);
        buffer[2] = (buffer.len() * 2 - 8) as u16;
        let mut returned = 0;
        // SAFETY: a valid IO_REPARSE_TAG_MOUNT_POINT for this empty fixture.
        let result = unsafe {
            DeviceIoControl(
                dir.as_raw_handle(),
                0x900a4,
                buffer.as_ptr(),
                (buffer.len() * 2) as u32,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(result, 0, "{}", io::Error::last_os_error());
    }

    #[cfg(unix)]
    #[test]
    fn special_files_fail_without_blocking() {
        use std::os::unix::ffi::OsStrExt;
        let f = Fixture::new();
        let name = std::ffi::CString::new(f.path("fifo").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let _socket = std::os::unix::net::UnixListener::bind(f.path("sock")).unwrap();
        for path in ["fifo", "sock"] {
            assert!(f.ws.walk(Path::new(path), false).is_err())
        }
    }
}

#[cfg(all(test, windows))]
#[test]
fn under_normalizes_disk_and_unc_verbatim_prefixes() {
    for (plain, verbatim) in [
        (r"C:\Users\Example", r"\\?\c:\users\example"), // project-os: allow-drive-path
        (r"\\server\share\p", r"\\?\UNC\SERVER\Share\p"),
    ] {
        let (a, b) = (Path::new(plain), Path::new(verbatim));
        assert!(under(&a.join("file"), b));
        assert!(under(&b.join("file"), a));
        assert!(!under(&b.with_file_name("peer"), a));
    }
    assert!(!under(Path::new(r"\\?\D:\data"), Path::new(r"C:\data"))); // project-os: allow-drive-path
}
