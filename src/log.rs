//! JSONL audit log. A record holds names, addresses, verdicts and counts only:
//! never a key, a header value, a query string or a body.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Mutex;

use serde::Serialize;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

#[derive(Debug, Default, Serialize)]
pub struct Record {
    pub ts: String,
    /// `allow_file` per allow list file and `allow_merged` once, at start;
    /// `decision` per flow; `request` (at the response head) and
    /// `request_end` (with byte counts) per HTTP request on a redirected
    /// flow; `redirect_error` when a redirected flow fails before a request.
    pub event: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// The address the guard resolved and dialed for a spliced flow.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_source: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Path without the query string.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub req_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resp_bytes: Option<u64>,
    /// An allow list file, or the configured allow path for the merged total.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Entries in that file, or unique entries after the merge.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entries: Option<u64>,
}

pub struct Logger {
    file: Mutex<File>,
}

impl Logger {
    pub fn open(path: &Path) -> std::io::Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)?;
        Ok(Self {
            file: Mutex::new(file),
        })
    }

    pub fn write(&self, mut record: Record) {
        record.ts = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_default();
        let Ok(mut line) = serde_json::to_vec(&record) else {
            return;
        };
        line.push(b'\n');
        if let Ok(mut file) = self.file.lock() {
            if let Err(error) = file.write_all(&line) {
                eprintln!("smolvm-guard: cannot write the log: {error}");
            }
        }
    }
}
