use serde_json::json;

use super::{is_silent, render_alert, render_digest_html, to_telegram_html};
use crate::i18n::Locale;

const SHIPPED_KINDS: &[(&str, &str)] = &[
    ("server.singbox.down", "critical"),
    ("server.singbox.up", "info"),
    ("server.fail2ban.banned_self", "critical"),
    ("server.unreachable", "warning"),
    ("server.fail2ban.down", "warning"),
    ("server.fail2ban.up", "info"),
    ("server.disk.pressure", "warning"),
    ("server.disk.recovered", "info"),
    ("server.mem.pressure", "warning"),
    ("server.mem.recovered", "info"),
    ("server.singbox.log.too_big", "warning"),
    ("server.singbox.log.recovered", "info"),
    ("server.singbox.restarted", "warning"),
    ("server.fingerprint.drift", "warning"),
    ("server.quality.degraded", "warning"),
    ("server.path.unavailable.1", "warning"),
    ("server.path.recovered.1", "info"),
    ("user.traffic_limit", "warning"),
    ("server.traffic_limit", "warning"),
    ("server.traffic_exhausted", "critical"),
    ("server.attribution.stalled", "warning"),
    ("user.sub_no_traffic", "info"),
    ("sub_access.suspicious_local_ip", "warning"),
    ("boosty.sync.failed", "warning"),
];

#[test]
fn every_known_kind_has_a_dedicated_arm() {
    for (kind, sev) in SHIPPED_KINDS {
        for loc in [Locale::En, Locale::Ru] {
            let r = render_alert(kind, sev, "де", &json!({}), loc);
            assert!(
                !r.title.starts_with("Alert ") && !r.title.starts_with("Событие "),
                "kind {kind} fell through to the fallback arm ({loc:?})"
            );
            assert!(
                !r.title.is_empty() && !r.body.is_empty(),
                "empty render for {kind}"
            );
        }
    }
}

#[test]
fn both_locales_differ_for_every_kind() {
    for (kind, sev) in SHIPPED_KINDS {
        let en = render_alert(
            kind,
            sev,
            "Germany",
            &json!({"current_pct":91,"consecutive_failures":3}),
            Locale::En,
        );
        let ru = render_alert(
            kind,
            sev,
            "Германия",
            &json!({"current_pct":91,"consecutive_failures":3}),
            Locale::Ru,
        );
        assert_ne!(en.title, ru.title, "title not localized for {kind}");
        assert_ne!(en.body, ru.body, "body not localized for {kind}");
    }
}

#[test]
fn boosty_sync_failures_give_localized_steps_without_exposing_payload_details() {
    for (loc, impact, connect, confirm, button, prerequisites, retry) in [
        (
            Locale::En,
            "VPN access",
            "Quick Connect",
            "confirm",
            "Connect and sync",
            [
                "blog name is correct",
                "Boosty account is connected",
                "sync is enabled",
            ],
            "Sync now",
        ),
        (
            Locale::Ru,
            "доступа к VPN",
            "Быстрое подключение",
            "подтвердите",
            "Подключить и синхронизировать",
            [
                "название блога указано верно",
                "аккаунт Boosty подключён",
                "синхронизация включена",
            ],
            "Синхронизировать",
        ),
    ] {
        for auth in [true, false] {
            let payload = json!({
                "auth": auth,
                "error": "PROVIDER_SENTINEL",
                "url": "https://fixture.invalid/?code=PRIVATE_SENTINEL",
                "body": {"detail": "INVENTORY_SENTINEL"}
            });
            let alert = render_alert("boosty.sync.failed", "warning", "boosty", &payload, loc);
            assert!(alert.body.contains(impact));
            let action = alert.action.as_deref().unwrap();
            assert!(action.contains("/admin/boosty?view=sync"));
            if auth {
                assert!(action.contains(connect));
                assert!(action.contains(confirm));
                assert!(action.contains(button));
            } else {
                for condition in prerequisites {
                    assert!(action.contains(condition), "{loc:?}: {condition}");
                }
                assert!(action.contains(retry));
                assert!(!action.contains(connect));
            }
            let html = to_telegram_html(&alert, loc, "now", false).to_lowercase();
            for forbidden in [
                "sentinel",
                "fixture.invalid",
                "token",
                "токен",
                "paste",
                "встав",
            ] {
                assert!(
                    !html.contains(forbidden),
                    "{loc:?}, auth={auth}: {forbidden}"
                );
            }
        }
    }
}

#[test]
fn auto_remediation_recovery_says_fixed_automatically() {
    let payload = json!({
        "auto_remediated": true,
        "current_pct": 42,
        "current_bytes": 1024,
    });
    for kind in [
        "server.singbox.up",
        "server.fail2ban.up",
        "server.disk.recovered",
        "server.singbox.log.recovered",
    ] {
        let en = render_alert(kind, "info", "node", &payload, Locale::En);
        let ru = render_alert(kind, "info", "нода", &payload, Locale::Ru);
        assert!(en.title.contains("Fixed automatically"), "{kind}: {en:?}");
        assert!(
            ru.title.contains("Исправлено автоматически"),
            "{kind}: {ru:?}"
        );
    }
}

#[test]
fn unreachable_ru_is_pretty_and_actionable() {
    let r = render_alert(
        "server.unreachable",
        "warning",
        "Нидерланды",
        &json!({"consecutive_failures": 3, "ip": "194.87.222.111"}),
        Locale::Ru,
    );
    assert_eq!(r.icon, "🟠");
    assert!(r.title.contains("Сбой проверки по SSH") && r.title.contains("Нидерланды"));
    assert!(r.body.contains("194.87.222.111") && r.body.contains("подряд — 3"));
    assert!(r.body.contains("VPN может продолжать работать"));
    assert!(r.action.as_ref().unwrap().contains("трафике VPN"));
    assert!(!r.action.as_ref().unwrap().to_lowercase().contains("ssh "));
}

#[test]
fn ssh_alert_identifies_the_management_route_without_exposing_raw_errors() {
    let payload =
        json!({"ip":"192.0.2.8","ssh_jump":"gateway<&>","last_ssh_error":"private detail"});
    for (lang, hop) in [(Locale::Ru, "через"), (Locale::En, "via")] {
        let alert = render_alert("server.unreachable", "warning", "test", &payload, lang);
        assert!(
            alert
                .body
                .contains(&format!("{hop} <code>gateway&lt;&amp;&gt;</code>"))
        );
        let text = to_telegram_html(&alert, lang, "now", false);
        for forbidden in ["private detail", "reboot", "ребут", "null-route"] {
            assert!(!text.contains(forbidden));
        }
    }
}

#[test]
fn recovery_kinds_get_green_icon_and_no_action() {
    for kind in [
        "server.singbox.up",
        "server.fail2ban.up",
        "server.disk.recovered",
        "server.mem.recovered",
        "server.singbox.log.recovered",
    ] {
        let r = render_alert(kind, "info", "де", &json!({"current_pct": 40}), Locale::Ru);
        assert_eq!(r.icon, "🟢", "{kind} should be green");
        assert!(r.action.is_none(), "{kind} should have no action line");
        assert!(is_silent("info"), "recovery should be silent");
    }
}

#[test]
fn severity_icons() {
    assert_eq!(
        render_alert(
            "server.singbox.down",
            "critical",
            "x",
            &json!({}),
            Locale::En
        )
        .icon,
        "🔴"
    );
    assert_eq!(
        render_alert(
            "server.disk.pressure",
            "warning",
            "x",
            &json!({}),
            Locale::En
        )
        .icon,
        "🟠"
    );
    assert_eq!(
        render_alert(
            "server.attribution.stalled",
            "warning",
            "x",
            &json!({}),
            Locale::En
        )
        .icon,
        "🟠"
    );
}

#[test]
fn suspicious_local_ip_text_does_not_assume_proxy_misconfiguration() {
    let payload = json!({"ip": "192.168.1.23"});
    let en = render_alert(
        "sub_access.suspicious_local_ip:alice",
        "warning",
        "alice",
        &payload,
        Locale::En,
    );
    assert!(en.body.contains("local or loopback IP"), "got: {}", en.body);
    assert!(
        !en.body.contains("trusted-proxy list is empty")
            && !en.body.contains("logged client IP will be wrong"),
        "the detector does not establish either claim: {}",
        en.body
    );
    assert!(
        en.action.as_deref().is_some_and(
            |action| action.contains("Only if it should have passed through a reverse proxy")
        ),
        "proxy remediation must remain conditional: {en:?}"
    );

    let ru = render_alert(
        "sub_access.suspicious_local_ip:alice",
        "warning",
        "alice",
        &payload,
        Locale::Ru,
    );
    assert!(
        !ru.body.contains("пустом списке доверенных прокси")
            && !ru.body.contains("IP в логах будет неверным"),
        "the detector does not establish either claim: {}",
        ru.body
    );
}

#[test]
fn kind_with_user_suffix_is_stripped() {
    let r = render_alert(
        "user.traffic_limit:alice",
        "warning",
        "alice",
        &json!({"used_pct": 82}),
        Locale::Ru,
    );
    assert!(
        r.title.contains("лимит"),
        "suffix kind didn't match base arm: {}",
        r.title
    );
    assert!(r.body.contains("82%"));
}

#[test]
fn subscription_observation_describes_recorded_traffic_and_renders_fetch_age() {
    for (payload, en_age, ru_age) in [
        (
            json!({"fetch_age_minutes": 61, "minutes_since_fetch": 55, "minutes": 50}),
            "61 min ago",
            "61 мин назад",
        ),
        (
            json!({"minutes_since_fetch": 55}),
            "55 min ago",
            "55 мин назад",
        ),
        (json!({"minutes": 50}), "50 min ago", "50 мин назад"),
        (json!({}), "recently", "недавно"),
    ] {
        let kind = "user.sub_no_traffic:sample";
        let en = render_alert(kind, "info", "sample", &payload, Locale::En);
        let ru = render_alert(kind, "info", "sample", &payload, Locale::Ru);
        assert!(en.body.contains(en_age), "{}", en.body);
        assert!(ru.body.contains(ru_age), "{}", ru.body);
        assert!(en.body.contains("No VPN traffic was recorded"));
        assert!(ru.body.contains("VPN-трафик пользователя не зафиксирован"));
        assert!(en.action.is_none());
        assert!(ru.action.is_none());
    }
}

#[test]
fn html_escape_prevents_injection_in_subject() {
    let r = render_alert(
        "server.unreachable",
        "warning",
        "<b>evil</b>",
        &json!({}),
        Locale::Ru,
    );
    assert!(
        r.title.contains("&lt;b&gt;evil&lt;/b&gt;"),
        "subject not escaped: {}",
        r.title
    );
    assert!(!r.title.contains("<b>evil"));
}

#[test]
fn action_has_no_shell_instructions() {
    for (kind, sev) in SHIPPED_KINDS {
        for loc in [Locale::En, Locale::Ru] {
            let r = render_alert(kind, sev, "x", &json!({}), loc);
            if let Some(a) = &r.action {
                let low = a.to_lowercase();
                for bad in ["ssh root@", "journalctl", "systemctl", "ssh -i"] {
                    assert!(
                        !low.contains(bad),
                        "{kind} action leaks shell instruction {bad:?}: {a}"
                    );
                }
            }
        }
    }
}

#[test]
fn telegram_html_layout() {
    let r = render_alert(
        "server.disk.pressure",
        "warning",
        "Германия",
        &json!({"current_pct": 91}),
        Locale::Ru,
    );
    let html = to_telegram_html(&r, Locale::Ru, "26 июня, 17:40 MSK", true);
    assert!(html.starts_with("🟠 <b>Мало места на диске — Германия</b>"));
    assert!(html.contains("<code>91%</code>"));
    assert!(html.contains("🕐 26 июня, 17:40 MSK · 🔁 повтор"));
    assert!(html.contains("⚙️ "));
    assert_eq!(html.matches("<b>").count(), 1);
    assert_eq!(html.matches("</b>").count(), 1);
}

#[test]
fn unreachable_info_severity_renders_recovery_not_down() {
    let up = render_alert(
        "server.unreachable",
        "info",
        "Нидерланды",
        &json!({}),
        Locale::Ru,
    );
    assert_eq!(up.icon, "🟢");
    assert!(
        up.title.contains("Проверки по SSH восстановлены"),
        "got: {}",
        up.title
    );
    assert!(up.action.is_none(), "recovery has no what-to-do line");
    assert!(is_silent("info"), "recovery push is silent");
    let down = render_alert(
        "server.unreachable",
        "warning",
        "Нидерланды",
        &json!({"consecutive_failures": 3}),
        Locale::Ru,
    );
    assert_eq!(down.icon, "🟠");
    assert!(
        down.title.contains("Сбой проверки по SSH"),
        "got: {}",
        down.title
    );
    let up_en = render_alert("server.unreachable", "info", "NL", &json!({}), Locale::En);
    assert!(
        up_en.title.contains("SSH monitoring restored"),
        "got: {}",
        up_en.title
    );
}

#[test]
fn unreachable_renders_secondary_vantage_alive_and_confirmed_down() {
    let alive_ru = render_alert(
        "server.unreachable",
        "warning",
        "Clouding · 192.0.2.10",
        &json!({
            "consecutive_failures": 3,
            "ip": "192.0.2.10",
            "secondary_vantage": {
                "reachable": true,
                "via_server_id": "node7k4",
                "via_label": "BitFolk · 192.0.2.15",
                "checked_hops": 1
            }
        }),
        Locale::Ru,
    );
    assert!(
        alive_ru.title.contains("Сбой маршрута SSH"),
        "got: {}",
        alive_ru.title
    );
    assert!(
        alive_ru
            .body
            .contains("сервер жив и доступен через <code>BitFolk · 192.0.2.15</code>")
    );
    assert!(
        alive_ru
            .action
            .as_deref()
            .unwrap_or("")
            .contains("Перезагружать сервер не нужно")
    );

    let alive_en = render_alert(
        "server.unreachable",
        "warning",
        "Clouding · 192.0.2.10",
        &json!({
            "consecutive_failures": 3,
            "ip": "192.0.2.10",
            "secondary_vantage": {
                "reachable": true,
                "via_label": "BitFolk & <hop>",
                "checked_hops": 1
            }
        }),
        Locale::En,
    );
    assert!(
        alive_en.title.contains("SSH route failed"),
        "got: {}",
        alive_en.title
    );
    assert!(
        alive_en
            .body
            .contains("<code>BitFolk &amp; &lt;hop&gt;</code>")
    );
    assert!(
        alive_en
            .action
            .as_deref()
            .unwrap_or("")
            .contains("No restart needed")
    );

    let down_ru = render_alert(
        "server.unreachable",
        "warning",
        "Clouding · 192.0.2.10",
        &json!({
            "consecutive_failures": 3,
            "ip": "192.0.2.10",
            "secondary_vantage": {
                "reachable": false,
                "checked_hops": 2
            }
        }),
        Locale::Ru,
    );
    assert!(down_ru.title.contains("Сбой проверки по SSH"));
    assert!(down_ru.body.contains("резервный узел тоже не достучался"));
    assert_eq!(
        down_ru.action.as_deref(),
        Some("Проверь состояние сервера в панели хостера.")
    );
}

#[test]
fn user_body_keeps_inline_bold_and_escapes_subject() {
    let r = render_alert(
        "user.traffic_limit:weird",
        "warning",
        "a<b>c",
        &json!({"used_pct": 82}),
        Locale::Ru,
    );
    let html = to_telegram_html(&r, Locale::Ru, "26.06 17:40 MSK", false);
    assert!(html.contains("a&lt;b&gt;c"));
    assert!(!html.contains("a<b>c"));
    assert_eq!(html.matches("<b>").count(), 2);
    assert_eq!(html.matches("</b>").count(), 2);
    assert!(html.contains("82%"));
}

#[test]
fn unknown_kind_escapes_the_raw_kind() {
    let r = render_alert("weird.<kind>", "warning", "x", &json!({}), Locale::En);
    assert!(r.body.contains("weird.&lt;kind&gt;"));
    assert!(!r.body.contains("weird.<kind>"));
}

#[test]
fn digest_all_clear_vs_problems() {
    let clear = render_digest_html(Locale::Ru, 4, &[], "27.06 10:00 MSK");
    assert!(clear.starts_with("🟢 <b>Дайджест vpnctl — всё спокойно</b>"));
    assert!(clear.contains("4 сервера под наблюдением"));
    assert!(!clear.contains("• "));
    assert!(clear.contains("🕐 27.06 10:00 MSK"));
    let probs = render_digest_html(
        Locale::Ru,
        4,
        &[
            "🔴 <b>sing-box упал — de</b>".into(),
            "🟠 <b>Мало места на диске — fi</b>".into(),
        ],
        "27.06 10:00 MSK",
    );
    assert!(probs.contains("2 открытые проблемы"));
    assert!(probs.contains("• 🔴 <b>sing-box упал — de</b>"));
    assert_eq!(probs.matches("• ").count(), 2);
    let en = render_digest_html(Locale::En, 3, &[], "27.06 10:00 MSK");
    assert!(en.contains("all clear") && en.contains("3 servers"));
}

#[test]
fn network_summary_is_not_a_red_outage_count() {
    let text = render_digest_html(Locale::Ru, 2, &["ℹ️ Example".into()], "now");
    assert!(text.contains("Сводка vpnctl") && text.contains("ℹ️ Example"));
    assert!(!text.contains("🔴"));
    let alert = render_alert(
        "server.fingerprint.drift:node",
        "warning",
        "Example",
        &json!({"observed_keys":["private-detail"]}),
        Locale::Ru,
    );
    assert!(alert.body.contains("не смогла подтвердить"));
    assert!(!alert.body.contains("private-detail"));
    assert!(alert.action.unwrap().contains("не подтверждай замену"));
}

#[test]
fn digest_ru_declines_problem_and_server_counts() {
    let title = "🟠 <b>test</b>".to_string();
    for (n, expected) in [
        (1, "1 открытая проблема"),
        (2, "2 открытые проблемы"),
        (5, "5 открытых проблем"),
        (11, "11 открытых проблем"),
        (14, "14 открытых проблем"),
        (21, "21 открытая проблема"),
    ] {
        let html = render_digest_html(Locale::Ru, 4, &vec![title.clone(); n], "now");
        assert!(html.contains(expected), "n={n}: {html}");
    }

    for (servers, expected) in [
        (1, "1 сервер под наблюдением"),
        (2, "2 сервера под наблюдением"),
        (4, "4 сервера под наблюдением"),
        (5, "5 серверов под наблюдением"),
        (11, "11 серверов под наблюдением"),
        (21, "21 сервер под наблюдением"),
    ] {
        let html = render_digest_html(Locale::Ru, servers, &[], "now");
        assert!(html.contains(expected), "servers={servers}: {html}");
    }
}

#[test]
fn quality_degraded_warning_and_recovery_render_metrics_properly() {
    let payload_warn = json!({
        "score": 45,
        "availability_pct": 85.0,
        "packet_loss_pct": 15.0,
        "p95_rtt_ms": 230,
        "jitter_ms": 12.5,
        "samples": 24,
        "vantage": "RU-MOW",
        "low_threshold": 60,
        "recover_threshold": 75,
    });

    let warn_en = render_alert(
        "server.quality.degraded",
        "warning",
        "Germany",
        &payload_warn,
        Locale::En,
    );
    assert_eq!(warn_en.icon, "🟠");
    assert!(warn_en.title.contains("Service quality degraded — Germany"));
    assert!(warn_en.body.contains("45/100"));
    assert!(warn_en.body.contains("85.0%"));
    assert!(warn_en.body.contains("15.0%"));
    assert!(warn_en.body.contains("230 ms"));
    assert!(warn_en.body.contains("RU-MOW"));
    assert!(warn_en.body.contains("60/100"));
    assert!(
        warn_en
            .action
            .as_ref()
            .unwrap()
            .contains("Check network connectivity")
    );

    let warn_ru = render_alert(
        "server.quality.degraded",
        "warning",
        "Германия",
        &payload_warn,
        Locale::Ru,
    );
    assert_eq!(warn_ru.icon, "🟠");
    assert!(
        warn_ru
            .title
            .contains("Качество связи деградировало — Германия")
    );
    assert!(warn_ru.body.contains("45/100"));
    assert!(warn_ru.body.contains("85.0%"));
    assert!(warn_ru.body.contains("15.0%"));
    assert!(warn_ru.body.contains("230 мс"));
    assert!(warn_ru.body.contains("RU-MOW"));
    assert!(warn_ru.body.contains("60/100"));
    assert!(
        warn_ru
            .action
            .as_ref()
            .unwrap()
            .contains("Проверь сетевую связность")
    );

    let payload_rec = json!({
        "score": 85,
        "availability_pct": 100.0,
        "packet_loss_pct": 0.0,
        "p95_rtt_ms": 45,
        "jitter_ms": 2.0,
        "samples": 24,
        "vantage": "RU-MOW",
        "low_threshold": 60,
        "recover_threshold": 75,
    });

    let rec_en = render_alert(
        "server.quality.degraded",
        "info",
        "Germany",
        &payload_rec,
        Locale::En,
    );
    assert_eq!(rec_en.icon, "🟢");
    assert!(rec_en.title.contains("Service quality recovered — Germany"));
    assert!(rec_en.body.contains("85/100"));
    assert!(rec_en.body.contains("0.0%"));
    assert!(rec_en.body.contains("45 ms"));
    assert!(rec_en.action.is_none());

    let rec_ru = render_alert(
        "server.quality.degraded",
        "info",
        "Германия",
        &payload_rec,
        Locale::Ru,
    );
    assert_eq!(rec_ru.icon, "🟢");
    assert!(
        rec_ru
            .title
            .contains("Качество связи восстановилось — Германия")
    );
    assert!(rec_ru.body.contains("85/100"));
    assert!(rec_ru.body.contains("0.0%"));
    assert!(rec_ru.body.contains("45 мс"));
    assert!(rec_ru.action.is_none());
}

#[test]
fn protocol_assurance_alerts_name_failure_layer_and_recovery() {
    let payload = json!({
        "protocol": "hysteria2",
        "client_kind": "external-runner",
        "stage": "handshake",
        "state": "blocked",
        "failure_code": "handshake_timeout",
    });
    let failed = render_alert(
        "protocol.assurance.failed.hysteria2",
        "warning",
        "Sweden",
        &payload,
        Locale::En,
    );
    assert!(failed.title.contains("Protocol assurance failed"));
    assert!(failed.body.contains("hysteria2"));
    assert!(failed.body.contains("handshake"));
    assert!(failed.body.contains("handshake_timeout"));
    assert!(!failed.body.contains("client_config"));

    let recovered = render_alert(
        "protocol.assurance.failed.hysteria2",
        "info",
        "Sweden",
        &json!({
            "protocol": "hysteria2",
            "client_kind": "external-runner",
            "stage": "transfer",
            "state": "verified",
        }),
        Locale::En,
    );
    assert!(recovered.title.contains("Protocol recovered"));
    assert!(recovered.body.contains("transfer"));
    assert!(recovered.action.is_none());
}

#[test]
fn digest_messages_preserve_short_digest_bytes() {
    for loc in [Locale::En, Locale::Ru] {
        for titles in [vec![], vec!["🔴 sing-box down — a&lt;b&gt;&amp;c".into()]] {
            let messages = super::digest::render_digest_messages(loc, 3, &titles, "now");
            assert_eq!(messages, vec![render_digest_html(loc, 3, &titles, "now")]);
        }
    }
}

#[test]
fn digest_messages_split_fifty_long_server_titles_without_losing_text() {
    for loc in [Locale::En, Locale::Ru] {
        let titles: Vec<_> = (0..50)
            .map(|n| {
                let alert = render_alert(
                    "server.singbox.down",
                    "critical",
                    &format!("{n:02}{}", "я".repeat(62)),
                    &json!({}),
                    loc,
                );
                format!("{} {}", alert.icon, alert.title)
            })
            .collect();
        let messages = super::digest::render_digest_messages(loc, 50, &titles, "now");
        assert!(messages.len() > 1);
        for message in &messages {
            assert!(super::to_plain(message).encode_utf16().count() <= 4096);
            assert_eq!(
                message.matches("<b>").count(),
                message.matches("</b>").count()
            );
        }
        let plain: String = messages.iter().map(|m| super::to_plain(m)).collect();
        assert_eq!(
            plain,
            super::to_plain(&render_digest_html(loc, 50, &titles, "now"))
        );
    }
}

#[test]
fn digest_messages_balance_nested_tags_and_preserve_entities_at_boundaries() {
    let titles = vec![format!(
        "<b><code>{}</code></b>",
        "😀&amp;&lt;&gt;".repeat(2000)
    )];
    let messages = super::digest::render_digest_messages(Locale::En, 1, &titles, "now");
    assert!(messages.len() > 2);
    for message in &messages {
        assert!(super::to_plain(message).encode_utf16().count() <= 4096);
        let mut tags = Vec::new();
        let mut rest = message.as_str();
        while let Some(start) = rest.find('<') {
            rest = &rest[start + 1..];
            let (tag, tail) = rest.split_once('>').unwrap();
            if let Some(closing) = tag.strip_prefix('/') {
                assert_eq!(tags.pop(), Some(closing));
            } else {
                tags.push(tag);
            }
            rest = tail;
        }
        assert!(tags.is_empty());
        let mut rest = message.as_str();
        while let Some(start) = rest.find('&') {
            rest = &rest[start..];
            let entity = ["&amp;", "&lt;", "&gt;"]
                .into_iter()
                .find(|entity| rest.starts_with(*entity))
                .unwrap();
            rest = &rest[entity.len()..];
        }
    }
    let plain: String = messages.iter().map(|m| super::to_plain(m)).collect();
    assert_eq!(
        plain,
        super::to_plain(&render_digest_html(Locale::En, 1, &titles, "now"))
    );
}

#[test]
fn digest_messages_split_only_after_the_telegram_limit() {
    let overhead = super::to_plain(&render_digest_html(Locale::En, 1, &[String::new()], "now"))
        .encode_utf16()
        .count();
    for (extra, count) in [(0, 1), (1, 2)] {
        let titles = vec!["x".repeat(4096 - overhead + extra)];
        let messages = super::digest::render_digest_messages(Locale::En, 1, &titles, "now");
        assert_eq!(messages.len(), count);
        assert_eq!(super::to_plain(&messages[0]).encode_utf16().count(), 4096);
    }
}

#[test]
fn automatic_start_reports_the_provider_and_actual_background_bytes() {
    let payload = json!({"provider":"Serverspace", "rounds":3, "traffic":"within_limit", "traffic_bytes":6144});
    for loc in [Locale::En, Locale::Ru] {
        let alert = render_alert(
            "server.serverscamp.auto_started",
            "warning",
            "fixture",
            &payload,
            loc,
        );
        assert!(alert.title.contains("Serverspace"));
        assert!(alert.body.contains("6144"));
        assert!(alert.body.contains("256"));
    }
}
