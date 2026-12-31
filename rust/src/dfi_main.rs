// netsanitizer-dfi (Rust) — P1 独立 DFI 引擎，兼容 Go 版 CLI 与输出文件。
//
// 只读 P0 的 latest.json / closed.jsonl，不抓包、不修改 nft/iptables。
// 输出 /tmp/netsanitizer-dfi/{status,model,block}.json，供 netsanitizerd 与 LuCI 读取。

mod dfi_core;

use dfi_core::*;
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: i32) {
    STOP.store(true, Ordering::SeqCst);
}

#[derive(Clone, Debug)]
struct Options {
    flow_dir: String,
    out_dir: String,
    status_path: String,
    closed_path: String,
    model_path: String,
    block_path: String,
    shadow_log: String,
    block_events: String,
    dns_map: String,
    quic_sni: String,
    mode: String,
    interval_ms: i64,
    closed_interval_ms: i64,
    top: usize,
    min_score: i32,
    min_samples: u64,
    min_positives: u64,
    threshold: f64,
    learn_max: usize,
    assoc_window_ms: i64,
    assoc_max: usize,
    assoc_block: bool,
    assoc_cross_ip: bool,
    assoc_min_score: i32,
    verbose: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            flow_dir: "/tmp/netsanitizer-flow".into(),
            out_dir: "/tmp/netsanitizer-dfi".into(),
            status_path: String::new(),
            closed_path: String::new(),
            model_path: String::new(),
            block_path: String::new(),
            shadow_log: String::new(),
            block_events: "/tmp/netsanitizer-block-events.jsonl".into(),
            dns_map: "/tmp/netsanitizer-dns-map.json".into(),
            quic_sni: "/tmp/netsanitizer-flow/quic-sni.json".into(),
            mode: "learn".into(),
            interval_ms: 1000,
            closed_interval_ms: 30_000,
            top: 200,
            min_score: 50,
            min_samples: 300,
            min_positives: 30,
            threshold: 0.88,
            learn_max: 120,
            assoc_window_ms: 60_000,
            assoc_max: 2000,
            assoc_block: false,
            assoc_cross_ip: false,
            assoc_min_score: 80,
            verbose: false,
        }
    }
}

struct Runner {
    o: Options,
    model: LinearModel,
    assoc: Associator,
    hosts: HostContext,
    holdout: Holdout,
    st: Status,
    labels: LabelSet,
    train: HashMap<String, Ts>,
    shadow_seen: HashMap<String, Ts>,
    saved: Ts,
    metrics_at: Ts,
    metrics_dirty: bool,
    started: Ts,
    closed_offset: i64,
}

pub fn main() {
    let o = match parse_args() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("[netsanitizer-dfi] {}", e);
            std::process::exit(2);
        }
    };
    if let Err(e) = run(o) {
        eprintln!("[netsanitizer-dfi] run: {}", e);
        std::process::exit(1);
    }
    eprintln!("netsanitizer-dfi stopped");
}

fn parse_args() -> Result<Options, String> {
    let mut o = Options::default();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        let mut key = args[i].clone();
        let mut inline: Option<String> = None;
        if let Some(eq) = key.find('=') {
            inline = Some(key[eq + 1..].to_string());
            key = key[..eq].to_string();
        }
        let key = key.trim_start_matches('-').to_string();
        let next = |i: &mut usize, inline: &Option<String>| -> Result<String, String> {
            if let Some(v) = inline { return Ok(v.clone()); }
            *i += 1;
            args.get(*i).cloned().ok_or_else(|| format!("missing value for -{}", key))
        };
        match key.as_str() {
            "flow-dir" => o.flow_dir = next(&mut i, &inline)?,
            "out-dir" => o.out_dir = next(&mut i, &inline)?,
            "status" => o.status_path = next(&mut i, &inline)?,
            "closed" => o.closed_path = next(&mut i, &inline)?,
            "model" => o.model_path = next(&mut i, &inline)?,
            "block" => o.block_path = next(&mut i, &inline)?,
            "shadow-log" => o.shadow_log = next(&mut i, &inline)?,
            "block-events" => o.block_events = next(&mut i, &inline)?,
            "dns-map" => o.dns_map = next(&mut i, &inline)?,
            "quic-sni" => o.quic_sni = next(&mut i, &inline)?,
            "mode" => o.mode = next(&mut i, &inline)?.to_lowercase(),
            "interval" => o.interval_ms = parse_duration(&next(&mut i, &inline)?)?,
            "closed-interval" => o.closed_interval_ms = parse_duration(&next(&mut i, &inline)?)?,
            "top" => o.top = next(&mut i, &inline)?.parse().map_err(|_| "bad -top")?,
            "min-score" => o.min_score = next(&mut i, &inline)?.parse().map_err(|_| "bad -min-score")?,
            "min-samples" => o.min_samples = next(&mut i, &inline)?.parse().map_err(|_| "bad -min-samples")?,
            "min-positives" => o.min_positives = next(&mut i, &inline)?.parse().map_err(|_| "bad -min-positives")?,
            "block-threshold" => o.threshold = next(&mut i, &inline)?.parse().map_err(|_| "bad -block-threshold")?,
            "learn-max" => o.learn_max = next(&mut i, &inline)?.parse().map_err(|_| "bad -learn-max")?,
            "assoc-window" => o.assoc_window_ms = parse_duration(&next(&mut i, &inline)?)?,
            "assoc-max" => o.assoc_max = next(&mut i, &inline)?.parse().map_err(|_| "bad -assoc-max")?,
            "assoc-block" => o.assoc_block = bool_flag(&inline),
            "assoc-cross-ip" => o.assoc_cross_ip = bool_flag(&inline),
            "assoc-min-score" => o.assoc_min_score = next(&mut i, &inline)?.parse().map_err(|_| "bad -assoc-min-score")?,
            "verbose" => o.verbose = bool_flag(&inline),
            "help" | "h" => {
                print_help();
                std::process::exit(0);
            }
            "" => {}
            other => return Err(format!("unknown flag -{}", other)),
        }
        i += 1;
    }
    if o.closed_path.is_empty() { o.closed_path = format!("{}/closed.jsonl", o.flow_dir); }
    if o.status_path.is_empty() { o.status_path = format!("{}/status.json", o.out_dir); }
    if o.model_path.is_empty() { o.model_path = format!("{}/model.json", o.out_dir); }
    if o.block_path.is_empty() { o.block_path = format!("{}/block.json", o.out_dir); }
    if o.shadow_log.is_empty() { o.shadow_log = format!("{}/shadow.jsonl", o.out_dir); }
    if !matches!(o.mode.as_str(), "block" | "shadow" | "learn") { o.mode = "learn".into(); }
    if !(0.5..=0.99).contains(&o.threshold) { o.threshold = 0.88; }
    if o.interval_ms <= 0 { o.interval_ms = 1000; }
    if o.closed_interval_ms <= 0 { o.closed_interval_ms = 30_000; }
    if o.assoc_window_ms <= 0 { o.assoc_window_ms = 60_000; }
    Ok(o)
}

fn bool_flag(inline: &Option<String>) -> bool {
    match inline.as_deref() {
        None | Some("true") | Some("1") => true,
        Some("false") | Some("0") => false,
        _ => true,
    }
}

fn parse_duration(s: &str) -> Result<i64, String> {
    let s = s.trim();
    if s.is_empty() { return Err("empty duration".into()); }
    let (num, unit) = if let Some(x) = s.strip_suffix("ms") { (x, "ms") }
        else if let Some(x) = s.strip_suffix("s") { (x, "s") }
        else if let Some(x) = s.strip_suffix("m") { (x, "m") }
        else { (s, "s") };
    let v: f64 = num.parse().map_err(|_| format!("bad duration {}", s))?;
    let ms = match unit { "ms" => v, "s" => v * 1000.0, "m" => v * 60_000.0, _ => v * 1000.0 };
    Ok(ms.round() as i64)
}

fn print_help() {
    println!("netsanitizer-dfi (Rust) 0.5.0-rs");
    println!("  -flow-dir /tmp/netsanitizer-flow  P0 output directory");
    println!("  -out-dir /tmp/netsanitizer-dfi    DFI output directory");
    println!("  -mode learn|shadow|block    default learn");
    println!("  -interval 1s                snapshot score interval");
    println!("  -closed-interval 30s        closed.jsonl rescan interval");
    println!("  -top 200 -min-score 50 -min-samples 300 -min-positives 30");
    println!("  -block-threshold 0.88 -learn-max 120");
    println!("  -assoc-window 60s -assoc-max 2000 -assoc-block -assoc-cross-ip -assoc-min-score 80");
    println!("  -block-events /tmp/netsanitizer-block-events.jsonl");
    println!("  -dns-map /tmp/netsanitizer-dns-map.json");
    println!("  -quic-sni /tmp/netsanitizer-flow/quic-sni.json");
}

fn run(o: Options) -> Result<(), String> {
    ensure_dir(&o.out_dir)?;
    let started = Ts::now();
    let (model, warning) = LinearModel::load(&o.model_path);
    if let Some(w) = warning { eprintln!("[netsanitizer-dfi] model: {} (using prior)", w); }

    let mut r = Runner {
        model,
        assoc: Associator::new(o.assoc_window_ms / 1000, o.assoc_max),
        hosts: HostContext::new(o.assoc_window_ms / 1000, 2048),
        holdout: Holdout::new(20, 1024),
        labels: LabelSet::default(),
        train: HashMap::new(),
        shadow_seen: HashMap::new(),
        saved: Ts::default(),
        metrics_at: Ts::default(),
        metrics_dirty: false,
        started,
        closed_offset: 0,
        st: Status {
            started_at: Some(started.rfc3339()),
            updated_at: Some(started.rfc3339()),
            uptime_sec: 0,
            engine: "dfi-p1-model".into(),
            version: "0.5.0-rs".into(),
            mode: o.mode.clone(),
            flow_dir: o.flow_dir.clone(),
            out_dir: o.out_dir.clone(),
            model_path: o.model_path.clone(),
            block_path: o.block_path.clone(),
            block_threshold: o.threshold,
            holdout_threshold: o.threshold,
            min_samples: o.min_samples,
            min_positives: o.min_positives,
            assoc_window_sec: o.assoc_window_ms / 1000,
            running: true,
            ..Default::default()
        },
        o,
    };
    r.st.model_samples = r.model.samples;
    r.st.model_positives = r.model.positives;
    r.st.model_negatives = r.model.negatives;
    r.st.model_accuracy = round(r.model.accuracy());
    r.st.model_ready = r.model.ready(r.o.min_samples, r.o.min_positives);
    r.write_status();

    unsafe {
        libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
    }

    let mut next_snapshot = Ts::now().add_ms(r.o.interval_ms);
    let mut next_closed = Ts::now().add_ms(r.o.closed_interval_ms);
    let mut last_closed = 0i64;

    loop {
        if STOP.load(Ordering::SeqCst) {
            r.st.running = false;
            r.st.updated_at = Some(Ts::now().rfc3339());
            r.st.uptime_sec = Ts::now().sub(&r.started) / 1000;
            r.save_model(true);
            r.write_status();
            return Ok(());
        }
        let now = Ts::now();
        if now.ms >= next_snapshot.ms {
            match r.score_latest(format!("{}/latest.json", r.o.flow_dir).as_str()) {
                Ok(()) => r.st.last_error.clear(),
                Err(e) => {
                    r.st.last_error = e.clone();
                    eprintln!("[netsanitizer-dfi] score latest: {}", e);
                }
            }
            r.st.updated_at = Some(Ts::now().rfc3339());
            r.st.uptime_sec = Ts::now().sub(&r.started) / 1000;
            r.st.model_samples = r.model.samples;
            r.st.model_positives = r.model.positives;
            r.st.model_negatives = r.model.negatives;
            r.st.model_accuracy = round(r.model.accuracy());
            r.st.model_ready = r.model.ready(r.o.min_samples, r.o.min_positives);
            r.save_model(false);
            r.write_status();
            if r.o.verbose {
                eprintln!("[netsanitizer-dfi] mode={} scored={} suspicious={} max={} top={} samples={} pos={} blocks={}",
                    r.o.mode, r.st.flows_scored, r.st.suspicious, r.st.max_score, r.st.top_class,
                    r.model.samples, r.model.positives, r.st.blocks_emitted);
            }
            next_snapshot = next_snapshot.add_ms(r.o.interval_ms);
            if next_snapshot.ms < now.ms { next_snapshot = now.add_ms(r.o.interval_ms); }
        }
        if now.ms >= next_closed.ms {
            if now.sub(&Ts { ms: last_closed }) >= r.o.closed_interval_ms {
                last_closed = now.ms;
                match r.score_closed() {
                    Ok(n) => if r.o.verbose && n > 0 { eprintln!("[netsanitizer-dfi] closed +{}", n); },
                    Err(e) => eprintln!("[netsanitizer-dfi] score closed: {}", e),
                }
            }
            next_closed = next_closed.add_ms(r.o.closed_interval_ms);
            if next_closed.ms < now.ms { next_closed = now.add_ms(r.o.closed_interval_ms); }
        }
        thread::sleep(Duration::from_millis(100));
    }
}

impl Runner {
    fn save_model(&mut self, force: bool) {
        if !force && !self.saved.zero() && Ts::now().sub(&self.saved) < 20_000 { return; }
        if let Err(e) = self.model.save(&self.o.model_path) {
            eprintln!("[netsanitizer-dfi] save model: {}", e);
            return;
        }
        self.saved = Ts::now();
    }

    fn write_status(&self) {
        if let Err(e) = write_json(&self.o.status_path, &self.st) {
            eprintln!("[netsanitizer-dfi] write status: {}", e);
        }
    }

    fn score_latest(&mut self, path: &str) -> Result<(), String> {
        let snap = read_snapshot(path)?;
        let now = Ts::now();
        let source = parse_rfc3339(&snap.generated_at).unwrap_or_default();
        let source_age = if source.zero() { 0 } else { now.sub(&source).max(0) / 1000 };

        self.labels = load_labels(&self.o.block_events, &self.o.dns_map, &self.o.quic_sni);
        self.st.labeled_hosts = self.labels.blocked.len();
        self.st.dns_map_hosts = self.labels.host_count;
        self.st.dns_map_age_sec = self.labels.updated.map(|t| now.sub(&t).max(0) / 1000).unwrap_or(0);

        let mut snap_flows = snap.flows.clone();
        // Go 版按启发式分数排序后处理，优先消费高信息量流。
        snap_flows.sort_by(|a, b| analyze(b).0.score.cmp(&analyze(a).0.score));

        let mut scored: Vec<Scored> = Vec::with_capacity(snap_flows.len());
        let mut suspicious = 0usize;
        let mut max_score = 0i32;
        let mut top_class = String::new();
        let mut blocked = 0usize;
        let mut skipped_known = 0u64;
        let mut skipped_video = 0u64;
        let mut learned_pos = 0usize;
        let mut learned_neg = 0usize;
        let mut block_entries: Vec<BlockEntry> = Vec::with_capacity(200);
        let ready = self.model.ready(self.o.min_samples, self.o.min_positives);

        for rec in &snap_flows {
            let mut s = score_record(rec);
            let hosts = self.labels.hosts_for(&rec.server).to_vec();
            let mut host = if !rec.sni.is_empty() { rec.sni.clone() } else { hosts.first().cloned().unwrap_or_default() };
            if !host.is_empty() { s.host = host.clone(); }
            let mut is_blocked = self.labels.is_blocked(&host);
            self.assoc.observe(rec, &host, is_blocked, now);

            let (y, label, label_host) = classify_label(&self.labels, rec, &hosts, s.score);
            if !label_host.is_empty() {
                s.host = label_host.clone();
                host = label_host;
                is_blocked = self.labels.is_blocked(&host);
            }
            if !label.is_empty() { s.label = label.clone(); }

            let mut x = model_features(&s.features, rec);
            if !host.is_empty() {
                let hs = self.hosts.observe(&host, &rec.client, &rec.server, &rec.id, now);
                add_host_features(&mut x, hs);
            }
            let prob = self.model.probability(&x);
            s.model_prob = round(prob * 100.0);
            s.verdict = "pass".into();

            self.st.gate_flows += 1;
            if s.score >= 55 { self.st.gate_score += 1; }
            if prob >= self.o.threshold { self.st.gate_model += 1; }
            if !host.is_empty() { self.st.gate_host += 1; }
            let all_pass = !host.is_empty() && prob >= self.o.threshold && s.score >= 55;
            let mut would_block = false;
            if all_pass {
                self.st.gate_all += 1;
                if is_blocked {
                    self.st.gate_known += 1;
                    skipped_known += 1;
                } else if s.class == "video-stream" || s.class == "quic-video" {
                    self.st.gate_video += 1;
                    skipped_video += 1;
                } else {
                    would_block = true;
                    self.st.would_block += 1;
                }
            }

            if !label.is_empty() {
                let split_key = if host.is_empty() { rec.id.clone() } else { host.clone() };
                let sample_key = if rec.id.is_empty() { format!("{}|{}|{}|{}", rec.client, rec.server, rec.server_port, rec.proto) } else { rec.id.clone() };
                if self.holdout.observe(&split_key, &sample_key, &host, &x, y, &label, now) {
                    s.verdict = "holdout".into();
                    self.metrics_dirty = true;
                } else {
                    let mut limit = self.o.learn_max;
                    let mut learned = learned_pos;
                    if y == 0 {
                        limit = self.o.learn_max / 4;
                        learned = learned_neg;
                        if self.model.negatives > 8 * self.model.positives + 80 { limit = 0; }
                    }
                    if limit > 0 && learned < limit && self.should_train(&rec.id, now) {
                        self.model.train_weighted(&x, y, &label, 0.08, label_weight(&label));
                        self.st.learned += 1;
                        if y > 0 { learned_pos += 1; self.st.learned_positive += 1; }
                        else { learned_neg += 1; self.st.learned_negative += 1; }
                    }
                }
            }
            if y > 0 && self.o.mode == "learn" && s.verdict != "holdout" {
                s.verdict = "learn-positive".into();
            }
            if self.o.mode == "block" && ready && would_block {
                s.verdict = "block".into();
                blocked += 1;
                block_entries.push(BlockEntry {
                    host: host.clone(), ip: rec.server.clone(), port: rec.server_port, proto: rec.proto.clone(),
                    class: s.class.clone(), score: s.score, probability: round(prob * 100.0),
                    reason: s.reasons.join("; "), expires_at: now.add_secs(120).rfc3339(),
                });
            }
            if self.o.mode == "shadow" && would_block {
                s.verdict = "shadow-block".into();
                self.log_shadow(rec, &s, &host, prob, ready, now);
            }
            if s.score >= self.o.min_score || s.model_prob >= self.o.threshold * 100.0 {
                if s.score > max_score { max_score = s.score; top_class = s.class.clone(); }
                suspicious += 1;
                scored.push(s);
            }
        }
        rank(&mut scored);
        self.st.skipped_known = skipped_known;
        self.st.skipped_video = skipped_video;
        if scored.len() > self.o.top { scored.truncate(self.o.top); }
        if block_entries.len() > 200 { block_entries.truncate(200); }
        self.st.blocks_emitted = block_entries.len() as u64;

        let assocs_full = self.assoc.snapshot(now);
        let assoc_total = assocs_full.len();
        let assocs: Vec<Association> = assocs_full.into_iter().take(100).collect();
        let mut assoc_blocked = 0usize;
        let mut assoc_same = 0usize;
        let mut assoc_cross = 0usize;
        for a in &assocs { if a.scope == "cross-ip" { assoc_cross += 1; } else { assoc_same += 1; } }

        if self.o.mode == "block" && ready && self.o.assoc_block {
            for a in &assocs {
                if a.score < self.o.assoc_min_score { continue; }
                if a.scope == "cross-ip" && !self.o.assoc_cross_ip { continue; }
                if a.candidate_host.is_empty() || a.content_host.is_empty() || unsafe_assoc_host(&a.candidate_host, &a.content_host) { continue; }
                if self.labels.is_blocked(&a.candidate_host) { continue; }
                if block_entries.iter().any(|be| be.host.eq_ignore_ascii_case(&a.candidate_host)) { continue; }
                block_entries.push(BlockEntry {
                    host: a.candidate_host.clone(), ip: a.server.clone(), port: a.server_port, proto: a.proto.clone(),
                    class: "video-ad-assoc".into(), score: a.score, probability: 0.0,
                    reason: format!("视频广告关联: {}", a.reasons.join("; ")),
                    expires_at: now.add_secs(120).rfc3339(),
                });
                assoc_blocked += 1;
            }
        }
        if block_entries.len() > 200 { block_entries.truncate(200); }
        self.st.assoc_flows = self.assoc.len();
        self.st.assoc_candidates = assoc_total;
        self.st.assoc_same_ip = assoc_same;
        self.st.assoc_cross_ip = assoc_cross;
        self.st.assoc_blocks += assoc_blocked as u64;
        self.st.blocks_emitted = block_entries.len() as u64;
        self.refresh_holdout(false);

        let out = SnapshotOut {
            generated_at: now.rfc3339(),
            source_updated_at: snap.generated_at.clone(),
            mode: self.o.mode.clone(),
            total_flows: snap.flows.len(),
            suspicious,
            blocked: blocked + assoc_blocked,
            min_score: self.o.min_score,
            model_samples: self.model.samples,
            flows: scored,
            association_candidates: assoc_total,
            associations: assocs,
            assoc_blocked,
        };
        write_json(&format!("{}/latest.json", self.o.out_dir), &out)?;
        write_json(&self.o.block_path, &BlockFile {
            generated_at: now.rfc3339(), mode: self.o.mode.clone(), ready,
            threshold: self.o.threshold, entries: block_entries,
        })?;

        self.st.source_updated_at = if snap.generated_at.is_empty() { None } else { Some(snap.generated_at) };
        self.st.source_age_sec = source_age;
        self.st.snapshots += 1;
        self.st.flows_scored += snap.flows.len() as u64;
        self.st.suspicious = suspicious as u64;
        self.st.max_score = max_score;
        self.st.top_class = top_class;
        self.st.mode = self.o.mode.clone();
        Ok(())
    }

    fn refresh_holdout(&mut self, force: bool) {
        if !force && !self.metrics_dirty && !self.metrics_at.zero() { return; }
        if !force && !self.metrics_at.zero() && Ts::now().sub(&self.metrics_at) < 10_000 { return; }
        let m = self.holdout.evaluate(&self.model, self.o.threshold);
        self.st.holdout_samples = m.samples;
        self.st.holdout_positives = m.positives;
        self.st.holdout_negatives = m.negatives;
        self.st.holdout_precision = round(m.precision * 100.0);
        self.st.holdout_recall = round(m.recall * 100.0);
        self.st.holdout_f1 = round(m.f1 * 100.0);
        self.st.holdout_accuracy = round(m.accuracy * 100.0);
        self.st.holdout_pr_auc = round(m.pr_auc * 100.0);
        self.st.holdout_threshold = m.threshold;
        self.st.holdout_updated_at = m.updated_at;
        self.metrics_at = Ts::now();
        self.metrics_dirty = false;
    }

    fn should_train(&mut self, id: &str, now: Ts) -> bool {
        if id.is_empty() { return true; }
        if let Some(last) = self.train.get(id) {
            if now.sub(last) < 30_000 { return false; }
        }
        self.train.insert(id.to_string(), now);
        if self.train.len() > 4096 {
            let cutoff = now.add_secs(-600);
            self.train.retain(|_, t| *t >= cutoff);
        }
        true
    }

    fn log_shadow(&mut self, rec: &FlowRecord, s: &Scored, host: &str, prob: f64, ready: bool, now: Ts) {
        if host.is_empty() { return; }
        if let Some(last) = self.shadow_seen.get(host) {
            if now.sub(last) < 600_000 { return; }
        }
        self.shadow_seen.insert(host.to_string(), now);
        if self.shadow_seen.len() > 2048 {
            let cutoff = now.add_secs(-1800);
            self.shadow_seen.retain(|_, t| *t >= cutoff);
        }
        let ev = ShadowEvent {
            time: now.rfc3339(), host: host.to_string(), ip: rec.server.clone(), port: rec.server_port,
            proto: rec.proto.clone(), class: s.class.clone(), score: s.score,
            probability: round(prob * 100.0), ready, reasons: s.reasons.clone(),
        };
        match write_shadow(&self.o.shadow_log, &ev) {
            Ok(()) => self.st.shadow_emitted += 1,
            Err(e) => eprintln!("[netsanitizer-dfi] shadow write: {}", e),
        }
    }

    fn score_closed(&mut self) -> Result<usize, String> {
        if !Path::new(&self.o.closed_path).exists() { return Ok(0); }
        let lines = tail_lines(&self.o.closed_path, &mut self.closed_offset, 1024 * 1024);
        self.labels = load_labels(&self.o.block_events, &self.o.dns_map, &self.o.quic_sni);
        let now = Ts::now();
        let mut n = 0usize;
        let mut learned_pos = 0usize;
        let mut learned_neg = 0usize;
        for line in lines {
            let rec: FlowRecord = match serde_json::from_str(&line) { Ok(r) => r, Err(_) => continue };
            let res = analyze(&rec).0;
            self.st.closed_scored += 1;
            if res.score >= self.o.min_score { self.st.closed_suspicious += 1; }
            let hosts = self.labels.hosts_for(&rec.server).to_vec();
            let mut host = if !rec.sni.is_empty() { rec.sni.clone() } else { hosts.first().cloned().unwrap_or_default() };
            self.assoc.observe(&rec, &host, self.labels.is_blocked(&host), now);
            n += 1;
            let s = score_record(&rec);
            let (y, label, label_host) = classify_label(&self.labels, &rec, &hosts, s.score);
            if label.is_empty() { continue; }
            if !label_host.is_empty() { host = label_host; }
            let mut x = model_features(&s.features, &rec);
            if !host.is_empty() {
                let hs = self.hosts.observe(&host, &rec.client, &rec.server, &rec.id, now);
                add_host_features(&mut x, hs);
            }
            let split_key = if host.is_empty() { rec.id.clone() } else { host.clone() };
            let sample_key = if rec.id.is_empty() { format!("{}|{}|{}|{}", rec.client, rec.server, rec.server_port, rec.proto) } else { rec.id.clone() };
            if self.holdout.observe(&split_key, &sample_key, &host, &x, y, &label, now) {
                self.metrics_dirty = true;
                continue;
            }
            let mut limit = self.o.learn_max;
            let mut learned = learned_pos;
            if y == 0 {
                limit = self.o.learn_max / 4;
                learned = learned_neg;
                if self.model.negatives > 8 * self.model.positives + 80 { limit = 0; }
            }
            if limit == 0 || learned >= limit || !self.should_train(&rec.id, now) { continue; }
            self.model.train_weighted(&x, y, &label, 0.08, label_weight(&label));
            self.st.learned += 1;
            if y > 0 { learned_pos += 1; self.st.learned_positive += 1; }
            else { learned_neg += 1; self.st.learned_negative += 1; }
        }
        Ok(n)
    }
}
