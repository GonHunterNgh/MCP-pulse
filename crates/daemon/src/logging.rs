use std::io;
use std::path::Path;

pub use mcp_pulse_core::fs_sync::{RotatingLogWriter, MAX_LOG_BYTES, MAX_LOG_GENERATIONS};
use tracing_subscriber::fmt::writer::MakeWriter;

#[derive(Clone)]
struct TracingWriter(RotatingLogWriter);

impl<'a> MakeWriter<'a> for TracingWriter {
    type Writer = RotatingLogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        self.0.clone()
    }
}

pub fn init_daemon_logging(logs_dir: &Path) -> io::Result<()> {
    let writer = RotatingLogWriter::new(logs_dir.join("daemon.log"))?;
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false)
        .with_writer(TracingWriter(writer))
        .try_init();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    #[test]
    fn test_rotating_log_writer_rotates_and_enforces_0600() {
        let dir = TempDir::new().unwrap();
        let log_path = dir.path().join("daemon.log");
        let writer =
            TracingWriter(RotatingLogWriter::with_limits(log_path.clone(), 32, 3).unwrap());

        for i in 0..8 {
            let mut guard = writer.make_writer();
            writeln!(guard, "operational-log-line-{i:02}").unwrap();
            guard.flush().unwrap();
        }

        assert!(log_path.exists());
        assert!(dir.path().join("daemon.log.1").exists());
        assert!(dir.path().join("daemon.log.2").exists());
        assert!(dir.path().join("daemon.log.3").exists());
        assert!(!dir.path().join("daemon.log.4").exists());
        let mode = fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
