//! 可选的 Hyperscan/Vectorscan 多模式预筛后端。
//!
//! 默认构建不启用（`--features hyperscan`）。启用后仍需设置
//! `NETSANITIZER_HS=1` 才在热路径里替代逐 token 的 HashMap 查找，方便回退对比。
//! 模式全部是转义后的字面量，不会引入额外语义；扫描只产出候选规则组，
//! 最终仍由原有 `matches_rule` 逐条校验。

use std::cell::RefCell;
use std::sync::Arc;

use hyperscan::prelude::*;

struct HsDb(BlockDatabase);

// Hyperscan 数据库本身是只读的，扫描时只使用每线程独立的 scratch。
unsafe impl Send for HsDb {}
unsafe impl Sync for HsDb {}

pub struct HsIndex {
    db: HsDb,
    groups: Vec<Vec<usize>>,
}

thread_local! {
    static SCRATCH: RefCell<Option<(*const u8, Scratch)>> = const { RefCell::new(None) };
}

fn escape_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 5);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.' || b == b'/' {
            out.push(b as char);
        } else {
            out.push_str(&format!("\\x{{{:02x}}}", b));
        }
    }
    out
}

impl HsIndex {
    pub fn build(entries: &[(String, Vec<usize>)]) -> Option<Arc<Self>> {
        if entries.is_empty() {
            return None;
        }
        let mut patterns = Vec::with_capacity(entries.len());
        let mut groups = Vec::with_capacity(entries.len());
        for (i, (token, ids)) in entries.iter().enumerate() {
            let expr = escape_literal(token);
            match Pattern::new(expr) {
                Ok(mut p) => {
                    p.id = Some(i);
                    patterns.push(p);
                    groups.push(ids.clone());
                }
                Err(_) => return None,
            }
        }
        let db: BlockDatabase = Patterns(patterns).build().ok()?;
        Some(Arc::new(Self { db: HsDb(db), groups }))
    }

    pub fn scan(&self, text: &str, mut emit: impl FnMut(usize)) {
        let key = &self.db as *const HsDb as *const u8;
        SCRATCH.with(|cell| {
            let mut slot = cell.borrow_mut();
            let need_new = match &*slot {
                Some((k, _)) => *k != key,
                None => true,
            };
            if need_new {
                match self.db.0.alloc_scratch() {
                    Ok(s) => *slot = Some((key, s)),
                    Err(_) => return,
                }
            }
            if let Some((_, scratch)) = &*slot {
                let _ = self.db.0.scan(text.as_bytes(), scratch, |id, _, _, _| {
                    if let Some(g) = self.groups.get(id as usize) {
                        for &rule in g {
                            emit(rule);
                        }
                    }
                    Matching::Continue
                });
            }
        });
    }
}
