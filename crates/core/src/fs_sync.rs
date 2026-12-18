use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024; // 5 MiB
pub const MAX_LOG_GENERATIONS: usize = 3; // 5MB x 3 files

struct RotatingInner {
    base_path: PathBuf,
    file: File,
    bytes_written: u64,
    max_bytes: u64,
    max_generations: usize,
}

impl RotatingInner {
    fn open(base_path: &Path, max_bytes: u64, max_generations: usize) -> io::Result<Self> {
        if let Some(parent) = base_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
                fs::set_permissions(parent, Permissions::from_mode(0o700))?;
            }
        }
        let file = open_0600_append(base_path)?;
        let bytes_written = file.metadata()?.len();
        Ok(Self {
            base_path: base_path.to_path_buf(),
            file,
            bytes_written,
            max_bytes,
            max_generations,
        })
    }

    fn rotate(&mut self) -> io::Result<()> {
        let _ = self.file.flush();
        for idx in (1..=self.max_generations).rev() {
            let dst = rotated_path(&self.base_path, idx);
            if idx == self.max_generations && dst.exists() {
                let _ = fs::remove_file(&dst);
            }
            if idx > 1 {
                let src = rotated_path(&self.base_path, idx - 1);
                if src.exists() {
                    let _ = fs::rename(&src, &dst);
                }
            } else if self.base_path.exists() {
                let _ = fs::rename(&self.base_path, &dst);
            }
        }
        self.file = open_0600_append(&self.base_path)?;
        self.bytes_written = 0;
        Ok(())
    }
}

#[derive(Clone)]
pub struct RotatingLogWriter {
    inner: Arc<Mutex<RotatingInner>>,
}

impl RotatingLogWriter {
    pub fn new(base_path: PathBuf) -> io::Result<Self> {
        Self::with_limits(base_path, MAX_LOG_BYTES, MAX_LOG_GENERATIONS)
    }

    pub fn with_limits(
        base_path: PathBuf,
        max_bytes: u64,
        max_generations: usize,
    ) -> io::Result<Self> {
        let inner = RotatingInner::open(&base_path, max_bytes, max_generations.max(1))?;
        Ok(Self {
            inner: Arc::new(Mutex::new(inner)),
        })
    }

    pub fn write_all_and_flush(&self, buf: &[u8]) -> io::Result<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("log mutex poisoned"))?;
        if guard.bytes_written.saturating_add(buf.len() as u64) > guard.max_bytes {
            guard.rotate()?;
        }
        guard.file.write_all(buf)?;
        guard.bytes_written = guard.bytes_written.saturating_add(buf.len() as u64);
        guard.file.flush()
    }
}

impl Write for RotatingLogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("log mutex poisoned"))?;
        if guard.bytes_written.saturating_add(buf.len() as u64) > guard.max_bytes {
            guard.rotate()?;
        }
        let n = guard.file.write(buf)?;
        guard.bytes_written = guard.bytes_written.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("log mutex poisoned"))?;
        guard.file.flush()
    }
}

fn open_0600_append(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)?;
    let rc = unsafe { libc::fchmod(file.as_raw_fd(), 0o600) };
    if rc == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

fn rotated_path(base: &Path, idx: usize) -> PathBuf {
    PathBuf::from(format!("{}.{idx}", base.display()))
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub fn full_fsync_file(file: &File) -> io::Result<()> {
    let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_FULLFSYNC) };
    if rc == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn full_fsync_dir(dir: &Path) -> io::Result<()> {
    let f = File::open(dir)?;
    full_fsync_file(&f)
}

#[derive(Debug)]
pub(crate) enum AtomicWrite0600Error {
    /// `rename(2)` did not occur — target path was not replaced.
    PreRename(io::Error),
    /// `rename(2)` succeeded (new contents are visible at target path), but
    /// parent directory `F_FULLFSYNC` failed.
    PostRenameDirSync(io::Error),
}

impl AtomicWrite0600Error {
    pub(crate) fn into_io_error(self) -> io::Error {
        match self {
            AtomicWrite0600Error::PreRename(e) | AtomicWrite0600Error::PostRenameDirSync(e) => e,
        }
    }
}

pub(crate) fn atomic_write_0600_staged(
    path: &Path,
    data: &[u8],
) -> std::result::Result<(), AtomicWrite0600Error> {
    let parent = parent_dir(path);
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("file");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{name}.tmp.{}.{seq}", std::process::id()));

    let pre_rename = (|| -> io::Result<()> {
        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)?;

        let chmod_rc = unsafe { libc::fchmod(tmp_file.as_raw_fd(), 0o600) };
        if chmod_rc == -1 {
            return Err(io::Error::last_os_error());
        }

        tmp_file.write_all(data)?;
        full_fsync_file(&tmp_file)?;
        drop(tmp_file);

        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if let Err(err) = pre_rename {
        let _ = fs::remove_file(&tmp_path);
        return Err(AtomicWrite0600Error::PreRename(err));
    }

    if let Err(err) = full_fsync_dir(parent) {
        return Err(AtomicWrite0600Error::PostRenameDirSync(err));
    }
    Ok(())
}

pub fn atomic_write_0600(path: &Path, data: &[u8]) -> io::Result<()> {
    atomic_write_0600_staged(path, data).map_err(AtomicWrite0600Error::into_io_error)
}

pub fn zero_and_unlink(path: &Path) -> io::Result<()> {
    let parent = parent_dir(path);
    let mut file = OpenOptions::new().write(true).open(path)?;
    let len = file.metadata()?.len();
    if len > 0 {
        const CHUNK: [u8; 8192] = [0u8; 8192];
        let mut remaining = len;
        while remaining > 0 {
            let n = remaining.min(CHUNK.len() as u64) as usize;
            file.write_all(&CHUNK[..n])?;
            remaining -= n as u64;
        }
    }
    full_fsync_file(&file)?;
    drop(file);

    fs::remove_file(path)?;
    full_fsync_dir(parent)?;
    Ok(())
}

fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}
