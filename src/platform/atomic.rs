//! Streaming, single-file publication. The caller owns path policy and pins
//! ancestors. All names below are single leaves in that validated parent.

use crate::types::{FileIdentity, PersistencePolicy, PocketError, PublicationOutcome, Result};
use std::ffi::{OsStr, OsString};
use std::fs::{File, Permissions};
use std::io::{self, Write};
use std::path::Path;

#[derive(Debug, Clone, Copy)]
pub enum PublishMode<'a> {
    CreateNew,
    Replace,
    /// Supply the authenticated *previous sealed frame*. Never copy an
    /// unverified destination into the recovery slot.
    WithBackup(&'a [u8]),
}

/// A write-only view. Do not expose an ungated handle to a streaming encoder.
pub struct StagedFile<'a> {
    file: File,
    policy: &'a PersistencePolicy,
}

impl StagedFile<'_> {
    pub fn set_permissions(&self, permissions: Permissions) -> Result<()> {
        if self.file.metadata()?.permissions() == permissions {
            return Ok(());
        }
        self.policy
            .with_write(|| self.file.set_permissions(permissions))
    }

    fn guarded<T>(&mut self, op: impl FnOnce(&mut File) -> io::Result<T>) -> io::Result<T> {
        self.policy
            .with_write(|| op(&mut self.file))
            .map_err(|e| match e {
                PocketError::Io(err) => err,
                _ => io::ErrorKind::PermissionDenied.into(),
            })
    }
}

impl Write for StagedFile<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.guarded(|f| f.write(buf))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.guarded(Write::flush)
    }
}

struct Temp<'a> {
    dir: &'a os::Parent,
    policy: &'a PersistencePolicy,
    name: OsString,
    pending: bool,
}

impl Drop for Temp<'_> {
    fn drop(&mut self) {
        if self.pending {
            // Cleanup cannot override a media-removal or policy interlock.
            let _ = self.policy.with_write(|| self.dir.remove(&self.name));
        }
    }
}

impl<'a> Temp<'a> {
    fn stage(
        dir: &'a os::Parent,
        policy: &'a PersistencePolicy,
        write: impl FnOnce(&mut StagedFile<'_>) -> Result<()>,
    ) -> Result<Self> {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|_| PocketError::Io(io::Error::other("RNG")))?;
        let name = OsString::from(format!(".pocket-{:032x}.tmp", u128::from_le_bytes(random)));
        let file = policy.with_write(|| dir.create(&name))?;
        // Only arm cleanup after exclusive creation. Close the file before cleanup.
        let temp = Self {
            dir,
            policy,
            name,
            pending: true,
        };
        let mut out = StagedFile { file, policy };
        write(&mut out)?;
        out.flush()?;
        policy.with_write(|| out.file.sync_all())?;
        drop(out);
        Ok(temp)
    }

    fn publish(
        mut self,
        leaf: &OsStr,
        replace: bool,
        revalidate: &impl Fn() -> Result<()>,
    ) -> Result<PublicationOutcome> {
        let attempt = || {
            self.policy.publish(
                || self.dir.rename(&self.name, leaf, replace),
                || self.dir.sync(),
            )
        };
        #[cfg(windows)]
        let result = retry_windows(revalidate, attempt, std::thread::sleep);
        #[cfg(unix)]
        let result = revalidate().and_then(|()| attempt());
        if result.is_ok() {
            // Includes an uncertain directory sync. The temp no longer exists.
            self.pending = false;
        }
        result
    }
}

#[cfg(any(windows, test))]
fn retry_windows(
    revalidate: impl Fn() -> Result<()>,
    mut attempt: impl FnMut() -> Result<PublicationOutcome>,
    mut sleep: impl FnMut(std::time::Duration),
) -> Result<PublicationOutcome> {
    let mut delays = [25, 50, 100].into_iter();
    loop {
        revalidate()?;
        match attempt() {
            Err(PocketError::Io(e)) if matches!(e.raw_os_error(), Some(32 | 5)) => {
                let Some(ms) = delays.next() else {
                    return Err(e.into());
                };
                sleep(std::time::Duration::from_millis(ms));
            }
            other => return other,
        }
    }
}

/// Revalidate the pinned parent and expected generation before staging and
/// immediately before every rename. Finish any encoder in `write`. WithBackup
/// publishes `<filename>.bak` first. Only `Committed` permits retiring input.
/// Disk I/O failure before replacing the primary returns `Unchanged`. Policy,
/// validation and caller errors propagate. An uncertain sync latches the policy.
pub fn atomic_write_file(
    policy: &PersistencePolicy,
    destination: &Path,
    mode: PublishMode<'_>,
    revalidate: impl Fn() -> Result<()>,
    write: impl FnOnce(&mut StagedFile<'_>) -> Result<()>,
) -> Result<PublicationOutcome> {
    // Standalone callers pin the directory at entry. Workspace and data
    // writes pass the original approved identity through the same primitive.
    #[cfg(unix)]
    let expected = {
        let parent = destination
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        match os::Parent::open(parent).and_then(|p| p.identity()) {
            Ok(id) => Some(id),
            Err(_) => return Ok(PublicationOutcome::Unchanged),
        }
    };
    #[cfg(windows)]
    let expected = None;
    atomic_write_file_pinned(policy, destination, expected, mode, revalidate, write)
}

pub(crate) fn atomic_write_file_pinned(
    policy: &PersistencePolicy,
    destination: &Path,
    _expected: Option<FileIdentity>,
    mode: PublishMode<'_>,
    revalidate: impl Fn() -> Result<()>,
    write: impl FnOnce(&mut StagedFile<'_>) -> Result<()>,
) -> Result<PublicationOutcome> {
    let leaf = destination
        .file_name()
        .ok_or(PocketError::Sandbox("missing file name"))?;
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let publish = || {
        revalidate()?;
        let dir = os::Parent::open(parent)?;
        // fstat the descriptor used for every openat and renameat. Path
        // revalidation alone cannot detect a swap during Parent::open.
        #[cfg(unix)]
        if Some(dir.identity()?) != _expected {
            return Err(PocketError::ParentChanged);
        }
        let temp = Temp::stage(&dir, policy, write)?;
        if let PublishMode::WithBackup(previous) = mode {
            revalidate()?;
            let mut backup = leaf.to_owned();
            backup.push(".bak");
            let staged = Temp::stage(&dir, policy, |out| Ok(out.write_all(previous)?))?;
            if staged.publish(&backup, true, &revalidate)? != PublicationOutcome::Committed {
                return Ok(PublicationOutcome::Unchanged);
            }
        }
        temp.publish(leaf, !matches!(mode, PublishMode::CreateNew), &revalidate)
    };
    match publish() {
        Err(PocketError::Io(_)) => Ok(PublicationOutcome::Unchanged),
        result => result,
    }
}

#[cfg(windows)]
mod os {
    use super::*;
    use std::os::windows::ffi::OsStrExt;
    use std::path::PathBuf;

    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32) -> i32;
    }

    pub(super) struct Parent(PathBuf);

    impl Parent {
        pub fn open(path: &Path) -> io::Result<Self> {
            Ok(Self(path.canonicalize()?))
        }

        pub fn create(&self, name: &OsStr) -> io::Result<File> {
            File::options()
                .write(true)
                .create_new(true)
                .open(self.0.join(name))
        }

        pub fn remove(&self, name: &OsStr) -> io::Result<()> {
            std::fs::remove_file(self.0.join(name))
        }

        pub fn rename(&self, from: &OsStr, to: &OsStr, replace: bool) -> io::Result<()> {
            const MOVEFILE_REPLACE_EXISTING: u32 = 1;
            const MOVEFILE_WRITE_THROUGH: u32 = 8;
            let wide = |name: &OsStr| -> io::Result<Vec<u16>> {
                let mut path: Vec<_> = self.0.join(name).as_os_str().encode_wide().collect();
                if path.contains(&0) {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                path.push(0);
                Ok(path)
            };
            let (from, to) = (wide(from)?, wide(to)?);
            let mut flags = MOVEFILE_WRITE_THROUGH;
            if replace {
                flags |= MOVEFILE_REPLACE_EXISTING;
            }
            // SAFETY: both NUL-terminated buffers remain alive for the synchronous call.
            if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), flags) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        pub fn sync(&self) -> io::Result<()> {
            // MOVEFILE_WRITE_THROUGH above. Never FlushFileBuffers on a directory.
            Ok(())
        }
    }
}

#[cfg(unix)]
mod os {
    use super::*;
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::{ffi::OsStrExt, fs::OpenOptionsExt};

    pub(super) struct Parent(File);

    impl Parent {
        pub fn identity(&self) -> io::Result<FileIdentity> {
            use std::os::unix::fs::MetadataExt;
            let m = self.0.metadata()?;
            Ok(FileIdentity {
                volume: m.dev(),
                file: m.ino().into(),
            })
        }
        pub fn open(path: &Path) -> io::Result<Self> {
            File::options()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)
                .map(Self)
        }

        pub fn create(&self, name: &OsStr) -> io::Result<File> {
            let name = CString::new(name.as_bytes())?;
            let flags =
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
            // SAFETY: pinned directory, live C string and required mode argument.
            let fd = unsafe {
                libc::openat(
                    self.0.as_raw_fd(),
                    name.as_ptr(),
                    flags,
                    0o600 as libc::c_uint,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: openat returned a new, uniquely owned descriptor.
            Ok(unsafe { File::from_raw_fd(fd) })
        }

        pub fn remove(&self, name: &OsStr) -> io::Result<()> {
            let name = CString::new(name.as_bytes())?;
            // SAFETY: the name and directory descriptor live through unlinkat.
            if unsafe { libc::unlinkat(self.0.as_raw_fd(), name.as_ptr(), 0) } < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        pub fn rename(&self, from: &OsStr, to: &OsStr, replace: bool) -> io::Result<()> {
            let dir = self.0.as_raw_fd();
            let (from, to) = (CString::new(from.as_bytes())?, CString::new(to.as_bytes())?);
            // SAFETY: both leaf names are live C strings relative to this pinned directory.
            let rc = unsafe {
                if replace {
                    libc::renameat(dir, from.as_ptr(), dir, to.as_ptr())
                } else {
                    #[cfg(target_os = "linux")]
                    {
                        // The toolchain's static musl lacks the renameat2 wrapper.
                        // ENOSYS or unsupported flags must fail without clobbering.
                        libc::syscall(
                            libc::SYS_renameat2,
                            dir,
                            from.as_ptr(),
                            dir,
                            to.as_ptr(),
                            libc::RENAME_NOREPLACE,
                        ) as libc::c_int
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        return Err(io::ErrorKind::Unsupported.into());
                    }
                }
            };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        pub fn sync(&self) -> io::Result<()> {
            self.0.sync_all()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{PersistenceState, StorageMode};
    use std::fs;
    use std::path::PathBuf;

    struct Fixture {
        path: PathBuf,
        policy: PersistencePolicy,
    }

    impl Fixture {
        fn new() -> Self {
            let n = getrandom::u64().unwrap();
            let dir = std::env::temp_dir().join(format!("pocket-atomic-{n:016x}"));
            fs::create_dir(&dir).unwrap();
            let path = dir.join("密钥.enc");
            fs::write(&path, b"original").unwrap();
            Self {
                path,
                policy: PersistencePolicy::new(PersistenceState::Writable(StorageMode::UsbSafe)),
            }
        }

        fn write(&self, mode: PublishMode<'_>) -> Result<PublicationOutcome> {
            atomic_write_file(
                &self.policy,
                &self.path,
                mode,
                || Ok(()),
                |out| {
                    out.write_all(b"ne")?;
                    out.write_all(b"w")?;
                    Ok(())
                },
            )
        }

        fn file_count(&self) -> usize {
            fs::read_dir(self.path.parent().unwrap()).unwrap().count()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            // Only files created inside the exclusively owned test directory.
            let dir = self.path.parent().unwrap();
            for file in fs::read_dir(dir).unwrap().flatten() {
                let _ = fs::remove_file(file.path());
            }
            let _ = fs::remove_dir(dir);
        }
    }

    #[test]
    fn publishes_synced_sibling_and_retains_previous_generation() {
        let f = Fixture::new();
        let backup = f.path.with_extension("enc.bak");
        fs::write(&backup, b"older").unwrap();
        assert_eq!(
            f.write(PublishMode::WithBackup(b"original")).unwrap(),
            PublicationOutcome::Committed
        );
        assert_eq!(fs::read(&f.path).unwrap(), b"new");
        assert_eq!(fs::read(backup).unwrap(), b"original");
        assert_eq!(f.file_count(), 2);
    }

    #[test]
    fn create_new_does_not_clobber_an_existing_destination() {
        let f = Fixture::new();
        assert_eq!(
            f.write(PublishMode::CreateNew).unwrap(),
            PublicationOutcome::Unchanged
        );
        assert_eq!(fs::read(&f.path).unwrap(), b"original");
        assert_eq!(f.file_count(), 1);
        fs::remove_file(&f.path).unwrap();
        assert_eq!(
            f.write(PublishMode::CreateNew).unwrap(),
            PublicationOutcome::Committed
        );
        assert_eq!(fs::read(&f.path).unwrap(), b"new");
    }

    #[test]
    fn partial_write_failure_keeps_both_generations_and_removes_own_temp() {
        let f = Fixture::new();
        let stale = f.path.with_extension("tmp");
        fs::write(&stale, b"other writer").unwrap();
        let result = atomic_write_file(
            &f.policy,
            &f.path,
            PublishMode::WithBackup(b"original"),
            || Ok(()),
            |out| {
                out.write_all(b"partial")?;
                Err(io::Error::other("injected").into())
            },
        );
        assert_eq!(result.unwrap(), PublicationOutcome::Unchanged);
        assert_eq!(fs::read(&f.path).unwrap(), b"original");
        assert_eq!(fs::read(stale).unwrap(), b"other writer");
        assert_eq!(f.file_count(), 2);
    }

    #[test]
    fn failed_backup_stops_primary_publication() {
        let f = Fixture::new();
        let blocked = f.path.with_extension("enc.bak");
        fs::create_dir(&blocked).unwrap();
        let result = f.write(PublishMode::WithBackup(b"original"));
        fs::remove_dir(blocked).unwrap();
        assert_eq!(result.unwrap(), PublicationOutcome::Unchanged);
        assert_eq!(fs::read(&f.path).unwrap(), b"original");
        assert_eq!(f.file_count(), 1);
    }

    #[test]
    fn revalidation_rejects_stale_plan_after_staging() {
        let f = Fixture::new();
        let staged = std::cell::Cell::new(false);
        let result = atomic_write_file(
            &f.policy,
            &f.path,
            PublishMode::Replace,
            || {
                if staged.get() {
                    Err(PocketError::Conflict)
                } else {
                    Ok(())
                }
            },
            |out| {
                staged.set(true);
                Ok(out.write_all(b"stale")?)
            },
        );
        assert!(matches!(result, Err(PocketError::Conflict)));
        assert_eq!(fs::read(&f.path).unwrap(), b"original");
        assert_eq!(f.file_count(), 1);
    }

    #[test]
    fn downgrade_gates_creation_and_each_stream_write() {
        let f = Fixture::new();
        let result = atomic_write_file(
            &f.policy,
            &f.path,
            PublishMode::Replace,
            || Ok(()),
            |out| {
                out.write_all(b"a")?;
                f.policy.suspend(PersistenceState::Removed);
                assert!(out.write_all(b"b").is_err());
                Ok(())
            },
        );
        assert_eq!(result.unwrap(), PublicationOutcome::Unchanged);
        let count = f.file_count();
        assert!(matches!(
            f.write(PublishMode::Replace),
            Err(PocketError::ReadOnly)
        ));
        assert_eq!(f.file_count(), count);
        assert_eq!(fs::read(&f.path).unwrap(), b"original");
    }

    #[test]
    fn successful_replace_then_failed_sync_latches_uncertainty() {
        let f = Fixture::new();
        let staged = f.path.with_extension("tmp");
        fs::write(&staged, b"replaced").unwrap();
        let result = f.policy.publish(
            || fs::rename(&staged, &f.path),
            || Err(io::Error::other("injected parent sync failure")),
        );
        assert_eq!(result.unwrap(), PublicationOutcome::Uncertain);
        assert_eq!(fs::read(&f.path).unwrap(), b"replaced");
        assert_eq!(f.policy.state(), PersistenceState::CommitUncertain);
        assert!(matches!(
            f.write(PublishMode::Replace),
            Err(PocketError::ReadOnly)
        ));
    }

    #[test]
    fn windows_retry_is_bounded_and_limited_to_two_errors() {
        for code in [5, 32, 3, 80, 112] {
            let mut waits = Vec::new();
            let mut attempts = 0;
            let result = retry_windows(
                || Ok(()),
                || {
                    attempts += 1;
                    Err(io::Error::from_raw_os_error(code).into())
                },
                |d| waits.push(d.as_millis()),
            );
            assert!(result.is_err());
            if matches!(code, 5 | 32) {
                assert_eq!(attempts, 4);
                assert_eq!(waits, [25, 50, 100]);
            } else {
                assert_eq!(attempts, 1);
                assert!(waits.is_empty());
            }
        }
        let mut attempts = 0;
        let result = retry_windows(
            || Ok(()),
            || {
                attempts += 1;
                if attempts == 1 {
                    Err(io::Error::from_raw_os_error(32).into())
                } else {
                    Ok(PublicationOutcome::Committed)
                }
            },
            |_| {},
        );
        assert_eq!(result.unwrap(), PublicationOutcome::Committed);
        assert_eq!(attempts, 2);
    }

    #[cfg(windows)]
    #[test]
    fn windows_sharing_lock_keeps_original_until_released() {
        use std::os::windows::fs::OpenOptionsExt;
        let f = Fixture::new();
        let lock = File::options()
            .read(true)
            .share_mode(1)
            .open(&f.path)
            .unwrap();
        assert_eq!(
            f.write(PublishMode::Replace).unwrap(),
            PublicationOutcome::Unchanged
        );
        drop(lock);
        assert_eq!(fs::read(&f.path).unwrap(), b"original");
        assert_eq!(
            f.write(PublishMode::Replace).unwrap(),
            PublicationOutcome::Committed
        );
        assert_eq!(fs::read(&f.path).unwrap(), b"new");
    }

    #[cfg(unix)]
    #[test]
    fn mismatched_parent_identity_stops_before_staging() {
        let fixture = Fixture::new();
        let parent = std::env::temp_dir();
        let wrong = os::Parent::open(&parent).unwrap().identity().unwrap();
        let result = atomic_write_file_pinned(
            &fixture.policy,
            &fixture.path,
            Some(wrong),
            PublishMode::CreateNew,
            || Ok(()),
            |_| panic!("unexpected staging"),
        );
        assert!(matches!(result, Err(PocketError::ParentChanged)));
    }

    #[cfg(unix)]
    #[test]
    fn unix_publication_is_private_and_descriptors_are_cloexec() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::PermissionsExt;
        let f = Fixture::new();
        let dir = os::Parent::open(f.path.parent().unwrap()).unwrap();
        let check = |file: &File| {
            // SAFETY: F_GETFD only queries this live descriptor.
            let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
            assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
        };
        let temp = Temp::stage(&dir, &f.policy, |out| {
            check(&out.file);
            Ok(out.write_all(b"private")?)
        })
        .unwrap();
        assert_eq!(
            temp.publish(f.path.file_name().unwrap(), true, &|| Ok(()))
                .unwrap(),
            PublicationOutcome::Committed
        );
        assert_eq!(
            fs::metadata(&f.path).unwrap().permissions().mode() & 0o077,
            0
        );
    }
}
