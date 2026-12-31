use netsanitizer_engine::network::{is_domain, registrable, suffix_hit};
use netsanitizer_engine::{RuleSet, SemanticEngine};
use serde_json::json;

#[test]
fn wildcard_and_regex_are_kept() {
    let mut rs = RuleSet::new();
    rs.add_line("||ads.example.org/banner/*/ad.js");
    rs.add_line(r"/adframe\d+/");
    rs.add_line("||*.wild.example.com^");
    rs.finalize();

    let hit = rs.match_request("ads.example.org", "https://ads.example.org/banner/1/ad.js", "script", "https://news.com/", "GET");
    assert!(hit.block);
    assert_eq!(hit.rule, "||ads.example.org/banner/*/ad.js");

    let hit = rs.match_request("example.com", "https://example.com/adframe42.js", "script", "https://news.com/", "GET");
    assert!(hit.block);

    let hit = rs.match_request("a.wild.example.com", "https://a.wild.example.com/x", "", "", "GET");
    assert!(hit.block);
}

#[test]
fn exception_and_important_follow_go_order() {
    let mut rs = RuleSet::new();
    rs.add_line("||ads.example.com^");
    rs.add_line("@@||ads.example.com/ok^");
    rs.add_line("||ads.example.com^$important");
    rs.finalize();
    let hit = rs.match_request("ads.example.com", "https://ads.example.com/ok/x", "script", "", "GET");
    assert!(hit.block); // important 优先于普通例外，与 Go 一致
}

#[test]
fn cosmetic_and_css_engine() {
    let mut rs = RuleSet::new();
    rs.add_line("example.com##.ad-banner");
    rs.add_line("bilibili.com##.bili-dyn-ads");
    rs.add_line("@@||example.com^$elemhide");
    rs.finalize();
    let (_css, n) = rs.css_for("example.com", 0);
    assert_eq!(n, 0);
    let (css, n) = rs.css_for("www.bilibili.com", 0);
    assert!(n > 0);
    assert!(css.contains(".bili-dyn-ads"));
}

#[test]
fn semantic_strong_and_custom() {
    let mut e = SemanticEngine::configured(&["bilibili.com".into()], "shadow", 0.85, "", "standard", None);
    e.load_custom_json(br#"[{"site":"bilibili.com","match":{"meta.type":"/sponsor/"},"drop":true}]"#).unwrap();
    let body = json!({"items":[
        {"id":1,"title":"normal","goto":"video"},
        {"id":2,"title":"ad","is_ad":true},
        {"id":3,"title":"custom","meta":{"type":"sponsor"}},
        {"id":4,"title":"keep","is_vip":true}
    ]});
    let out = e.rewrite("api.bilibili.com", body.to_string().as_bytes());
    assert!(out.changed);
    assert_eq!(out.dropped, 2);
    let parsed: serde_json::Value = serde_json::from_slice(&out.body).unwrap();
    assert_eq!(parsed["items"].as_array().unwrap().len(), 2);
}

#[test]
fn domain_helpers() {
    assert!(is_domain("a.example.com"));
    assert!(suffix_hit("a.example.com", "example.com"));
    assert_eq!(registrable("a.example.com"), "example.com");
    assert_eq!(registrable("a.example.com.cn"), "example.com.cn");
}
