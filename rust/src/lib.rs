//! NetSanitizer Rust 引擎。
//!
//! 第一引擎：`network::RuleSet`（URL/域名规则 + 元素隐藏）。
//! 第二引擎：`semantic::SemanticEngine`（JSON 内容层过滤）。
//! 两者可独立使用，也可由 CLI/sidecar 组合成一个进程。

pub mod assistant;
/// 查询方 MAC → 局域网标签（dnsmasq `add-mac` 场景的客户端归属）。
pub mod clientid;
pub mod cosmetic;
/// DNS 层专用（spyware/反追踪）拦截表，只在 DNS 前置阻断查它。
pub mod dns_only;
/// DNS 安全观察（DGA/隧道/NXDOMAIN 洪泛/rebinding），默认 shadow。
pub mod dns_security;
pub mod guard;
pub mod hls;
pub mod htmlclean;
#[cfg(feature = "hyperscan")]
pub mod hs;
pub mod json_prune;
pub mod latent;
pub mod network;
pub mod pageguard;
pub mod semantic;
/// 第三引擎：`semhtml::scan`（HTML 块级语义净化，先删后隐，不依赖域名/规则表）。
pub mod semhtml;
pub mod upstream;

pub use network::{MatchResult, RuleSet};
pub use semantic::{RewriteResult, SemanticEngine};
