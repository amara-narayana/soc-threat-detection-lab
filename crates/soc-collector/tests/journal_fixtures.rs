//! Fixture-driven integration test: sanitized journal JSONL in,
//! expected ECS tuples out. Fixtures are synthetic records shaped like
//! real journal output (host/machine-id replaced); they never enter the
//! production buffer.

use soc_collector::{journal, normalize};

#[test]
fn journal_fixtures_normalize_to_expected() {
    let input = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/journal-auth.jsonl"
    ))
    .unwrap();
    let expected_text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/expected.jsonl"
    ))
    .unwrap();
    let expected: Vec<serde_json::Value> = expected_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    let mut got: Vec<serde_json::Value> = Vec::new();
    let mut malformed = 0usize;
    let mut filtered = 0usize;
    for line in input.lines() {
        let rec: serde_json::Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => {
                malformed += 1;
                continue;
            }
        };
        if !journal::is_auth_record(&rec) {
            filtered += 1;
            continue;
        }
        let ev = normalize::normalize(line, &rec, "linux.auth.journald")
            .expect("auth fixture normalizes");
        got.push(serde_json::json!({
            "action": ev.event.action,
            "outcome": ev.event.outcome,
            "user": ev.user.as_ref().map(|u| u.name.clone()),
            "source_ip": ev.source.as_ref().and_then(|s| s.ip.clone()),
            "sudo_target": ev.sudo.as_ref().and_then(|s| s.target_user.clone()),
        }));
    }
    assert_eq!(malformed, 1, "one malformed fixture line");
    assert_eq!(filtered, 1, "one unrelated fixture line filtered");
    assert_eq!(got, expected);
}
