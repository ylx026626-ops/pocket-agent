//! Read existing samples by default. Scratch files are never persistent history.
use super::{doctor, require_write, term, Terminal};
use crate::types::*;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::{Duration, Instant};

const BLOCK: usize = 4096;
const SIZE: usize = 2 * 1024 * 1024;
const SAMPLES: usize = 31;

fn writable(rt: &RuntimeContext) -> Result<()> {
    require_write(rt)?;
    if rt.paths.portable || rt.paths.storage == StorageMode::Ephemeral {
        return Err(PocketError::ReadOnly);
    }
    Ok(())
}

fn scratch(rt: &RuntimeContext, dir: &Path) -> Result<File> {
    writable(rt)?;
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let mut random = [0; 16];
        getrandom::fill(&mut random).map_err(|_| PocketError::Tool("scratch name unavailable"))?;
        let path = dir.join(format!(
            ".pocket-bench-{:032x}.tmp",
            u128::from_be_bytes(random)
        ));
        // Exclusive handle, FILE_FLAG_DELETE_ON_CLOSE. Never delete a path by
        // name after closing the handle or leave a file behind on cancellation.
        options
            .create_new(true)
            .share_mode(0)
            .custom_flags(0x04000000);
        rt.persistence.with_write(|| options.open(path))
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Anonymous inode. Unsupported filesystems fail without a named fallback.
        options
            .mode(0o600)
            .custom_flags(libc::O_TMPFILE | libc::O_EXCL | libc::O_NOFOLLOW);
        rt.persistence.with_write(|| options.open(dir))
    }
}

fn sample(dir: &Path) -> Result<Option<File>> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let mut candidate = None;
    let mut largest = 0;
    for entry in entries.take(128) {
        let entry = entry?;
        let path = entry.path();
        if !entry.file_type()?.is_file()
            || !(entry.file_name() == "config.json"
                || matches!(
                    path.extension().and_then(|e| e.to_str()),
                    Some("md" | "rs" | "txt" | "bin" | "exe" | "toml")
                ))
        {
            continue;
        }
        let meta = entry.metadata()?;
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if meta.file_attributes() & 0x400 != 0 {
                continue;
            }
        }
        if meta.len() > largest {
            largest = meta.len();
            candidate = Some(path);
        }
    }
    let Some(path) = candidate else {
        return Ok(None);
    };
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x00200000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(PocketError::ReparsePoint);
    }
    Ok(Some(file))
}

fn throughput(bytes: usize, elapsed: Duration) -> f64 {
    bytes as f64 / elapsed.as_secs_f64().max(1e-9) / 1e6
}

fn measure(
    rt: &RuntimeContext,
    file: &mut File,
    write: bool,
    ui: &mut Terminal,
) -> Result<Option<Duration>> {
    let size = if write {
        SIZE
    } else {
        file.metadata()?.len().min(SIZE as u64) as usize
    };
    let op = if write { "write+sync" } else { "read" };
    let mut buf = [0x5au8; BLOCK];
    file.rewind()?;
    let start = Instant::now();
    for offset in (0..size).step_by(BLOCK) {
        term::check_cancel()?;
        let part = &mut buf[..(size - offset).min(BLOCK)];
        if write {
            rt.persistence.with_write(|| file.write_all(part))?;
        } else {
            file.read_exact(part)?;
        }
    }
    if write {
        rt.persistence.with_write(|| file.sync_all())?;
    }
    let elapsed = start.elapsed();
    ui.line(format_args!(
        "  sequential {op} {size} bytes {:.2} MB/s {:.3} ms",
        throughput(size, elapsed),
        elapsed.as_secs_f64() * 1000.0
    ))?;
    if size < BLOCK {
        ui.line(format_args!("  4 KiB {op} unavailable, sample too small"))?;
        return Ok(None);
    }
    let mut samples = [Duration::ZERO; SAMPLES];
    let mut seed = 0x9e3779b9u32;
    for time in &mut samples {
        term::check_cancel()?;
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        let offset = seed as usize % (size / BLOCK) * BLOCK;
        let start = Instant::now();
        file.seek(SeekFrom::Start(offset as u64))?;
        if write {
            buf[..4].copy_from_slice(&seed.to_ne_bytes());
            rt.persistence.with_write(|| file.write_all(&buf))?;
            rt.persistence.with_write(|| file.sync_data())?;
        } else {
            file.read_exact(&mut buf)?;
        }
        *time = start.elapsed();
    }
    samples.sort_unstable();
    let median = samples[SAMPLES / 2];
    ui.line(format_args!(
        "  random 4 KiB {op} median {:.2} MB/s {:.3} ms ({SAMPLES} samples)",
        throughput(BLOCK, median),
        median.as_secs_f64() * 1000.0
    ))?;
    Ok(Some(median))
}

pub(super) fn run(
    rt: &RuntimeContext,
    cfg: &Config,
    proxy: Option<&str>,
    write: bool,
    ui: &mut Terminal,
) -> Result<()> {
    if write {
        writable(rt)?;
    }
    doctor::environment(rt, cfg, proxy, ui)?;
    ui.line(format_args!(
        "Cached I/O samples, up to 2 MiB per location. OS caching affects results."
    ))?;
    let mut data = None;
    for (label, path) in [
        ("data_dir", &rt.paths.data_dir),
        ("workspace", &rt.paths.workspace),
    ] {
        ui.line(format_args!("{label}"))?;
        if label == "data_dir" && !path.try_exists()? {
            ui.line(format_args!("  uninitialized, skipping data directory"))?;
            continue;
        }
        let latency = if write {
            let mut file = scratch(rt, path)?;
            let written = measure(rt, &mut file, true, ui)?;
            measure(rt, &mut file, false, ui)?;
            written
        } else if let Some(mut file) = sample(path)? {
            measure(rt, &mut file, false, ui)?
        } else {
            ui.line(format_args!("  no suitable existing regular file"))?;
            None
        };
        if label == "data_dir" {
            data = latency;
        }
    }
    let mode = if rt.paths.portable || data.is_none_or(|time| time > Duration::from_millis(5)) {
        "usb_safe"
    } else {
        "per_turn"
    };
    ui.line(format_args!(
        "Recommended {mode} (conservative when data samples are missing). Configuration unchanged."
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn never_admit_scratch_on_portable_or_suspended_media() {
        for portable in [true, false] {
            let rt = RuntimeContext::new(RuntimePaths {
                exe_dir: ".".into(),
                data_dir: ".".into(),
                workspace: ".".into(),
                portable,
                storage: StorageMode::PerTurn,
            });
            assert_eq!(writable(&rt).is_ok(), !portable);
            for state in [
                PersistenceState::ReadOnly,
                PersistenceState::Removed,
                PersistenceState::CommitUncertain,
                PersistenceState::Ephemeral,
            ] {
                let mut rt = rt.clone();
                rt.persistence = std::sync::Arc::new(PersistencePolicy::new(state));
                assert!(writable(&rt).is_err());
            }
        }
    }
}
