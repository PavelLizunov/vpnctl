use super::*;
use std::collections::BTreeSet;

const DAY: i64 = 86_400;
const QUARTER: i64 = 900;
const DAY0: i64 = 1_700_006_400;
const NOW: i64 = DAY0 + 10 * QUARTER;
const DIRECT: &str = "direct";

fn synthetic_node(tag: u8) -> String {
    format!("{tag:02x}").repeat(32)
}

fn issued_pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
    items
        .iter()
        .map(|(node, protocol)| ((*node).to_owned(), (*protocol).to_owned()))
        .collect()
}

fn parse_hints(header: &str) -> BTreeSet<String> {
    let mut parts = header.split(';');
    assert_eq!(parts.next(), Some("v1"), "header must start with v1");
    let mut entries = BTreeSet::new();
    for entry in parts {
        assert!(!entry.is_empty(), "empty hint entry");
        let fields: Vec<&str> = entry.split(':').collect();
        assert_eq!(fields.len(), 3, "unexpected hint fields in {entry}");
        assert_eq!(fields[0].len(), 64, "node code must be 64 hex chars");
        assert!(
            fields[0]
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "node code must be lowercase hex"
        );
        assert!(matches!(fields[2], "+" | "-"), "bad hint sign in {entry}");
        assert!(entries.insert(entry.to_owned()), "duplicate hint entry");
    }
    assert!(!entries.is_empty(), "Some header must not be empty");
    entries
}

fn single_hint(header: Option<String>) -> String {
    let header = header.expect("expected a hint header");
    let entries = parse_hints(&header);
    assert_eq!(entries.len(), 1, "expected one hint entry");
    entries.into_iter().next().expect("one entry")
}

fn strong_source(
    hints: &AutoHints,
    source: Source,
    asn: u32,
    node: &str,
    protocol: &str,
    route: &str,
    verified: bool,
) {
    for now in [NOW - QUARTER, NOW - QUARTER, NOW - QUARTER, NOW, NOW] {
        hints.observe(now, source, asn, node, protocol, route, Some(verified));
    }
}

fn observe(
    hints: &AutoHints,
    now: i64,
    source: Source,
    asn: u32,
    node: &str,
    result: Option<bool>,
    count: usize,
) {
    for _ in 0..count {
        hints.observe(now, source, asn, node, "vless", DIRECT, result);
    }
}

fn ratio_hint(
    verified_prev: usize,
    verified_now: usize,
    failed_prev: usize,
    failed_now: usize,
    unverified: usize,
) -> Option<String> {
    let hints = AutoHints::default();
    let node = synthetic_node(0xa2);
    let asn = 65002;
    let issued = issued_pairs(&[(node.as_str(), "vless")]);

    observe(
        &hints,
        NOW - QUARTER,
        Source::Manual,
        asn,
        &node,
        Some(true),
        verified_prev,
    );
    observe(
        &hints,
        NOW - QUARTER,
        Source::Manual,
        asn,
        &node,
        Some(false),
        failed_prev,
    );
    observe(
        &hints,
        NOW,
        Source::Manual,
        asn,
        &node,
        Some(true),
        verified_now,
    );
    observe(
        &hints,
        NOW,
        Source::Manual,
        asn,
        &node,
        Some(false),
        failed_now,
    );
    observe(&hints, NOW, Source::Manual, asn, &node, None, unverified);

    hints.header(NOW, asn, &issued)
}

#[test]
fn minimum_five_decisive_observations_across_two_quarters() {
    let hints = AutoHints::default();
    let node = synthetic_node(0xa1);
    let asn = 65001;
    let issued = issued_pairs(&[(node.as_str(), "vless")]);

    assert!(hints.header(NOW, asn, &issued).is_none());

    observe(
        &hints,
        NOW - 2 * QUARTER,
        Source::Manual,
        asn,
        &node,
        Some(true),
        2,
    );
    observe(
        &hints,
        NOW - QUARTER,
        Source::Manual,
        asn,
        &node,
        Some(true),
        2,
    );
    assert!(
        hints.header(NOW, asn, &issued).is_none(),
        "four observations must be insufficient"
    );

    observe(&hints, NOW, Source::Manual, asn, &node, Some(true), 1);
    assert_eq!(
        single_hint(hints.header(NOW, asn, &issued)),
        format!("{node}:vless:+")
    );

    let single_quarter = AutoHints::default();
    observe(
        &single_quarter,
        NOW,
        Source::Manual,
        asn,
        &node,
        Some(true),
        5,
    );
    assert!(
        single_quarter.header(NOW, asn, &issued).is_none(),
        "five observations in one quarter must be insufficient"
    );
    observe(
        &single_quarter,
        NOW - 3 * QUARTER,
        Source::Manual,
        asn,
        &node,
        Some(true),
        1,
    );
    assert_eq!(
        single_hint(single_quarter.header(NOW, asn, &issued)),
        format!("{node}:vless:+")
    );
}

#[test]
fn ratio_boundaries_and_unverified_outcomes_are_ignored() {
    let node = synthetic_node(0xa2);

    assert!(ratio_hint(2, 2, 0, 0, 10).is_none());
    assert!(ratio_hint(0, 0, 0, 0, 10).is_none());
    assert_eq!(
        single_hint(ratio_hint(2, 3, 0, 0, 0)),
        format!("{node}:vless:+")
    );
    assert_eq!(
        single_hint(ratio_hint(0, 0, 2, 3, 0)),
        format!("{node}:vless:-")
    );
    assert_eq!(
        single_hint(ratio_hint(2, 2, 0, 1, 0)),
        format!("{node}:vless:+"),
        "four of five verified is enough"
    );
    assert_eq!(
        single_hint(ratio_hint(0, 1, 2, 2, 0)),
        format!("{node}:vless:-"),
        "four of five failed is enough"
    );
    assert!(ratio_hint(1, 2, 1, 1, 0).is_none());
    assert_eq!(
        single_hint(ratio_hint(2, 3, 0, 0, 5)),
        format!("{node}:vless:+"),
        "unverified outcomes must not dilute verified ratio"
    );
    assert_eq!(
        single_hint(ratio_hint(0, 0, 2, 3, 5)),
        format!("{node}:vless:-"),
        "unverified outcomes must not dilute failed ratio"
    );
}

#[test]
fn quarter_expiry_and_utc_day_clear() {
    let hints = AutoHints::default();
    let node = synthetic_node(0xb3);
    let asn = 65003;
    let issued = issued_pairs(&[(node.as_str(), "vless")]);

    observe(
        &hints,
        NOW - 3 * QUARTER,
        Source::Manual,
        asn,
        &node,
        Some(true),
        3,
    );
    observe(
        &hints,
        NOW - 2 * QUARTER,
        Source::Manual,
        asn,
        &node,
        Some(true),
        2,
    );
    assert_eq!(
        single_hint(hints.header(NOW, asn, &issued)),
        format!("{node}:vless:+"),
        "current and preceding three quarters are included"
    );
    assert!(
        hints.header(NOW + QUARTER, asn, &issued).is_none(),
        "oldest quarter must drop out of the window"
    );

    let day_boundary = AutoHints::default();
    let last_slot = DAY0 + 95 * QUARTER;
    observe(
        &day_boundary,
        last_slot - QUARTER,
        Source::Manual,
        asn,
        &node,
        Some(true),
        3,
    );
    observe(
        &day_boundary,
        last_slot,
        Source::Manual,
        asn,
        &node,
        Some(true),
        2,
    );
    assert_eq!(
        single_hint(day_boundary.header(last_slot, asn, &issued)),
        format!("{node}:vless:+"),
        "two latest quarters before midnight count"
    );
    assert!(
        day_boundary.header(DAY0 + DAY, asn, &issued).is_none(),
        "UTC day change clears counters"
    );
}

#[test]
fn late_older_observation_cannot_roll_counters_back() {
    let hints = AutoHints::default();
    let node = synthetic_node(0xc4);
    let asn = 65004;
    let issued = issued_pairs(&[(node.as_str(), "vless")]);

    strong_source(&hints, Source::Manual, asn, &node, "vless", DIRECT, true);
    assert_eq!(
        single_hint(hints.header(NOW, asn, &issued)),
        format!("{node}:vless:+")
    );

    observe(
        &hints,
        DAY0 + QUARTER,
        Source::Manual,
        asn,
        &node,
        Some(false),
        5,
    );
    assert_eq!(
        single_hint(hints.header(NOW, asn, &issued)),
        format!("{node}:vless:+"),
        "older same-day submission must not roll back newer counters"
    );

    observe(
        &hints,
        DAY0 - DAY + 5 * QUARTER,
        Source::Manual,
        asn,
        &node,
        Some(false),
        5,
    );
    assert_eq!(
        single_hint(hints.header(NOW, asn, &issued)),
        format!("{node}:vless:+"),
        "older previous-day submission must not clear current counters"
    );
}

#[test]
fn strong_opposing_sources_cancel_but_weak_source_does_not() {
    let hints = AutoHints::default();
    let node = synthetic_node(0xd5);
    let asn = 65005;
    let issued = issued_pairs(&[(node.as_str(), "vless")]);

    strong_source(&hints, Source::Manual, asn, &node, "vless", DIRECT, true);
    observe(
        &hints,
        NOW - QUARTER,
        Source::Probe,
        asn,
        &node,
        Some(false),
        2,
    );
    observe(&hints, NOW, Source::Probe, asn, &node, Some(false), 2);
    assert_eq!(
        single_hint(hints.header(NOW, asn, &issued)),
        format!("{node}:vless:+"),
        "weak opposing source must not cancel"
    );

    observe(&hints, NOW, Source::Probe, asn, &node, Some(false), 1);
    assert!(
        hints.header(NOW, asn, &issued).is_none(),
        "strong opposing sources must cancel"
    );
}

#[test]
fn direct_qualifying_protocols_and_probe_limit() {
    let protocols = ["vless", "grpc", "ws", "xhttp", "hysteria2", "tuic"];
    let hints = AutoHints::default();
    let asn = 65006;
    let mut issued = Vec::new();
    let mut expected = BTreeSet::new();

    for (index, protocol) in protocols.iter().enumerate() {
        let node = synthetic_node(0x30 + index as u8);
        strong_source(&hints, Source::Manual, asn, &node, protocol, DIRECT, true);
        issued.push((node.clone(), (*protocol).to_owned()));
        expected.insert(format!("{node}:{protocol}:+"));
    }
    let header = hints
        .header(NOW, asn, &issued)
        .expect("qualifying manual protocols");
    assert_eq!(parse_hints(&header), expected);

    let probe_node = synthetic_node(0x3a);
    let probe_issued = issued_pairs(&[(probe_node.as_str(), "vless")]);
    let probe = AutoHints::default();
    strong_source(
        &probe,
        Source::Probe,
        asn,
        &probe_node,
        "vless",
        DIRECT,
        true,
    );
    assert_eq!(
        single_hint(probe.header(NOW, asn, &probe_issued)),
        format!("{probe_node}:vless:+")
    );

    for protocol in ["grpc", "ws", "xhttp", "hysteria2", "tuic"] {
        let node = synthetic_node(0x3b);
        let issued = issued_pairs(&[(node.as_str(), protocol)]);
        let probe = AutoHints::default();
        strong_source(&probe, Source::Probe, asn, &node, protocol, DIRECT, true);
        assert!(
            probe.header(NOW, asn, &issued).is_none(),
            "probe {protocol} must be ignored"
        );
    }

    for (protocol, route) in [("socks", DIRECT), ("vmess", DIRECT), ("vless", "relay")] {
        let node = synthetic_node(0x3c);
        let issued = issued_pairs(&[(node.as_str(), protocol)]);
        let hints = AutoHints::default();
        strong_source(&hints, Source::Manual, asn, &node, protocol, route, true);
        assert!(
            hints.header(NOW, asn, &issued).is_none(),
            "unsupported protocol or route must be ignored"
        );
    }
}

#[test]
fn zero_asn_is_ineligible_and_hints_are_asn_scoped() {
    let node = synthetic_node(0xe6);
    let asn = 65007;
    let issued = issued_pairs(&[(node.as_str(), "vless")]);

    let zero = AutoHints::default();
    strong_source(&zero, Source::Manual, 0, &node, "vless", DIRECT, true);
    assert!(zero.header(NOW, 0, &issued).is_none());
    assert!(
        zero.header(NOW, asn, &issued).is_none(),
        "zero ASN observations must be ignored"
    );

    let hints = AutoHints::default();
    strong_source(&hints, Source::Manual, asn, &node, "vless", DIRECT, true);
    assert!(
        hints.header(NOW, asn + 1, &issued).is_none(),
        "observations must not leak to another ASN"
    );
    assert!(
        hints.header(NOW, 0, &issued).is_none(),
        "zero ASN must never receive a hint"
    );
    assert_eq!(
        single_hint(hints.header(NOW, asn, &issued)),
        format!("{node}:vless:+")
    );
}

#[test]
fn issued_filter_dedup_and_newly_issued_node() {
    let a = synthetic_node(0xe1);
    let b = synthetic_node(0xe2);
    let c = synthetic_node(0xe3);
    let asn = 65008;
    let hints = AutoHints::default();

    strong_source(&hints, Source::Manual, asn, &a, "vless", DIRECT, true);
    assert!(
        hints
            .header(NOW, asn, &issued_pairs(&[(c.as_str(), "vless")]))
            .is_none(),
        "unissued node must not be disclosed"
    );
    assert!(
        hints
            .header(NOW, asn, &issued_pairs(&[(a.as_str(), "grpc")]))
            .is_none(),
        "unissued protocol at the same node must not be disclosed"
    );
    assert_eq!(
        single_hint(hints.header(NOW, asn, &issued_pairs(&[(a.as_str(), "vless")]))),
        format!("{a}:vless:+")
    );

    strong_source(&hints, Source::Manual, asn, &b, "vless", DIRECT, false);
    let issued = issued_pairs(&[
        (a.as_str(), "vless"),
        (a.as_str(), "vless"),
        (b.as_str(), "vless"),
        (b.as_str(), "vless"),
        (c.as_str(), "vless"),
        (a.as_str(), "grpc"),
    ]);
    let header = hints.header(NOW, asn, &issued).expect("issued hints");
    let mut expected = BTreeSet::new();
    expected.insert(format!("{a}:vless:+"));
    expected.insert(format!("{b}:vless:-"));
    assert_eq!(
        parse_hints(&header),
        expected,
        "header must deduplicate and respect issued pairs"
    );
}

#[test]
fn header_entries_are_bounded_to_48() {
    let hints = AutoHints::default();
    let asn = 65009;
    let mut issued = Vec::new();
    let mut eligible = BTreeSet::new();

    for index in 0..60u8 {
        let node = synthetic_node(0x40 + index);
        strong_source(&hints, Source::Manual, asn, &node, "vless", DIRECT, true);
        issued.push((node.clone(), "vless".to_owned()));
        eligible.insert(format!("{node}:vless:+"));
    }

    let header = hints.header(NOW, asn, &issued).expect("eligible hints");
    let entries = parse_hints(&header);
    assert!(
        entries.len() <= 48,
        "header must contain at most 48 entries"
    );
    assert!(
        entries.is_subset(&eligible),
        "header must contain only eligible issued entries"
    );
}

#[test]
fn only_direct_rendered_routes_are_eligible() {
    use serde_json::json;
    let host = "8.8.8.8";
    let code = crate::handlers::vpnrouter_reports::sha256_hex(host.as_bytes());
    let key = |protocol: &str| (code.clone(), protocol.to_owned());
    let uri = format!("vless://fixture@{host}:443?encryption=none&type=tcp&security=reality");
    let uris = [
        format!("{uri}#Sample%20name"),
        format!("{uri}&detour=hop"),
        format!("vless://fixture@{host}:443?type=grpc&security=tls"),
        format!("vless://fixture@{host}:443?type=ws&security=tls"),
        format!("vless://fixture@{host}:443?type=xhttp&security=reality"),
        format!("hysteria2://fixture@{host}:443?pinSHA256=fixture"),
        format!("tuic://fixture:synthetic@{host}:443"),
        "vless://fixture@1.1.1.1:443?type=tcp&security=reality&detour=hop".to_owned(),
        uri.replace(host, "example.invalid"),
        uri.replace(host, "127.0.0.1"),
    ];
    assert_eq!(
        issued::from_uris(&uris),
        ["vless", "grpc", "ws", "xhttp", "hysteria2", "tuic"].map(key)
    );
    let vless = json!({"server":host,"server_port":443,"type":"vless","uuid":"synthetic",
        "tls":{"enabled":true,"reality":{"enabled":true}}});
    let mihomo = json!({"server":host,"port":443,"type":"vless","network":"grpc","tls":true,"uuid":"synthetic"});
    let mut via = vless.clone();
    via["detour"] = json!("relay");
    let mut dialer = mihomo.clone();
    dialer["dialer-proxy"] = json!("relay");
    assert!(issued::from_profiles(&[via, dialer]).is_empty());
    assert_eq!(
        issued::from_profiles(&[vless, mihomo]),
        [key("vless"), key("grpc")]
    );
}
