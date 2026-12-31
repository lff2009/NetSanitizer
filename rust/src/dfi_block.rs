//! DFI 高置信度拦截表：Go 的 netsanitizer-dfi 写 /tmp/netsanitizer-dfi/block.json，
//! Rust 主边缘按 host 后缀查询。这里只读快照，不参与 DFI 训练。

use serde::Deserialize;
use std::fs;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone, Deserialize)]
struct RawEntry {
    #[serde(default)]
    host: String,
    #[serde(default)]
    class: String,
}

#[derive(Debug, Clone)]
pub struct DfiEntry {
    pub host: String,
    pub class: String,
}

#[derive(Debug, Clone, Default)]
struct Snapshot {
    entries: Vec<DfiEntry>,
    ready: bool,
    mode: String,
}

pub struct DfiBlockList {
    path: String,
    inner: Arc<Mutex<Snapshot>>,
}

impl DfiBlockList {
    pub fn new(path: String) -> Self {
        let me = Self {
            path,
            inner: Arc::new(Mutex::new(Snapshot::default())),
        };
        me.refresh();
        me
    }

    fn refresh(&self) {
        let Ok(raw) = fs::read_to_string(&self.path) else {
            return;
        };
        #[derive(Deserialize)]
        struct File {
            #[serde(default)]
            mode: String,
            #[serde(default)]
            ready: bool,
            #[serde(default)]
            entries: Vec<RawEntry>,
        }
        let Ok(f) = serde_json::from_str::<File>(&raw) else {
            return;
        };
        let entries = f
            .entries
            .into_iter()
            .filter(|e| !e.host.trim().is_empty())
            .map(|e| DfiEntry {
                host: e.host.trim().trim_end_matches('.').to_ascii_lowercase(),
                class: e.class,
            })
            .collect();
        if let Ok(mut s) = self.inner.lock() {
            s.entries = entries;
            s.ready = f.ready;
            s.mode = f.mode;
        }
    }

    pub fn spawn_refresh(self: Arc<Self>) {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    self.refresh();
                }
            });
        }
    }

    pub fn lookup(&self, host: &str) -> Option<DfiEntry> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            return None;
        }
        let s = self.inner.lock().ok()?;
        for e in &s.entries {
            if host == e.host || host.ends_with(&format!(".{}", e.host)) {
                return Some(e.clone());
            }
        }
        None
    }

    pub fn stats(&self) -> (usize, bool, String) {
        match self.inner.lock() {
            Ok(s) => (s.entries.len(), s.ready, if s.mode.is_empty() { "off".into() } else { s.mode.clone() }),
            Err(_) => (0, false, "off".into()),
        }
    }
}
