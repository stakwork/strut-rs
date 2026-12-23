//! The run log on the box: one JSON object a line. The engine has already
//! made sure that no event holds a secret.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::json;
use sr_core::{Event, RunLog};
use sr_trust::time;

const MAX_BYTES: u64 = 16 * 1024 * 1024;

/// `runs.log`, and the one before it as `runs.log.1`.
pub struct Log {
    path: PathBuf,
    file: Mutex<Option<File>>,
}

pub struct RunEvents {
    pub log: Arc<Log>,
    pub run_id: String,
}

impl Log {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            file: Mutex::new(None),
        }
    }

    fn line(&self, line: &str) -> std::io::Result<()> {
        let mut open = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(f) = &*open
            && f.metadata()?.len() > MAX_BYTES
        {
            fs::rename(&self.path, self.path.with_extension("log.1"))?;
            *open = None;
        }
        if open.is_none() {
            let mut o = OpenOptions::new();
            *open = Some(o.create(true).append(true).mode(0o600).open(&self.path)?);
        }
        match &mut *open {
            Some(f) => writeln!(f, "{line}"),
            None => Ok(()),
        }
    }
}

impl RunLog for RunEvents {
    fn event(&self, event: &Event) {
        let at = time::format(time::now());
        let line = json!({ "at": at, "run": self.run_id, "event": event });
        // A full disk must not stop a run half way through.
        if let Err(e) = self.log.line(&line.to_string()) {
            eprintln!("the run log can't be written: {e}");
        }
    }
}
