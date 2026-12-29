mod dashboard;
mod deploy_sse;
mod dnstt_check;
mod kernel_update_sse;
mod server_detail;
mod settings;
mod settings_geoip_sse;
mod shell;
mod sse_ticket;
mod user_sections;
mod wizard_ui;

pub(crate) use self::dashboard::*;
pub(crate) use self::deploy_sse::*;
pub(crate) use self::dnstt_check::dnstt_check;
pub(crate) use self::kernel_update_sse::*;
pub(crate) use self::server_detail::*;
pub(crate) use self::settings::*;
pub(crate) use self::settings_geoip_sse::*;
pub(crate) use self::sse_ticket::{refuse_without_ticket, sse_ticket};
pub(crate) use self::user_sections::*;
pub(crate) use self::wizard_ui::*;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod helper_tests {
    use super::dashboard::dashboard_heavy_users;
    use super::server_detail::compute_orphan_uuids;
    use super::user_sections::{VpnSparklineWindow, classify_reserved_ip};
    use crate::handlers::admin::helpers::{
        enrich_destination_label, extract_ip_from_label, format_msk, format_msk_iso, humanize_bytes,
    };
    use chrono::TimeZone;

    #[test]
    fn format_msk_table() {
        let shift = chrono::Utc.with_ymd_and_hms(2026, 5, 21, 12, 0, 0).unwrap();
        let midnight = chrono::Utc
            .with_ymd_and_hms(2026, 5, 21, 22, 30, 0)
            .unwrap();
        let cases = [
            (format_msk(shift), "05-21 15:00 MSK", "shift"),
            (format_msk(midnight), "05-22 01:30 MSK", "midnight"),
            (format_msk_iso(shift), "2026-05-21 15:00 MSK", "iso"),
        ];
        for (got, expected, label) in cases {
            assert_eq!(got, expected, "{label}");
        }
    }

    #[test]
    fn extract_ip_from_label_table() {
        let cases: [(&str, Option<&str>); 12] = [
            ("1.2.3.4:443", Some("1.2.3.4")),
            ("10.0.0.1:80", Some("10.0.0.1")),
            ("www.microsoft.com:443", None),
            ("api-v2.example.io:8443", None),
            ("example.com:443 (1.2.3.4)", None),
            ("2001:db8::1:8080", None),
            ("no-colon-at-all", None),
            (":443", None),
            ("1.2.3.4:", None),
            ("1.2.3.4:notaport", None),
            ("1.2.3.4", Some("1.2.3.4")),
            ("10.0.0.1", Some("10.0.0.1")),
        ];
        for (input, expected) in cases {
            assert_eq!(
                extract_ip_from_label(input),
                expected,
                "extract_ip_from_label({input:?})"
            );
        }
    }

    #[test]
    fn dashboard_heavy_users_renders_three_columns_upload_download_total() {
        let window = VpnSparklineWindow {
            slug: "24h",
            label_en: "24h",
            label_ru: "24ч",
            cells: 24,
            bucket_hours: 1,
            per_bucket_en: "per hour",
            per_bucket_ru: "в час",
        };
        let rows = vec![vpnctl_inventory::HeavyUser {
            user_id: vpnctl_core::UserId("alice".into()),
            upload_bytes: 1_500_000_000,
            download_bytes: 3_000_000_000,
            total_bytes: 4_500_000_000,
        }];
        let html = dashboard_heavy_users(&rows, window, crate::i18n::Locale::En).into_string();
        assert!(html.contains("Upload"), "missing Upload header: {html}");
        assert!(html.contains("Download"), "missing Download header");
        assert!(html.contains("Total"), "missing Total header");
        assert!(
            html.contains(&humanize_bytes(1_500_000_000)),
            "missing upload value"
        );
        assert!(
            html.contains(&humanize_bytes(3_000_000_000)),
            "missing download value"
        );
        assert!(
            html.contains(&humanize_bytes(4_500_000_000)),
            "missing total value"
        );
        assert!(html.contains("/admin/users/alice"), "missing user link");
    }

    #[test]
    fn classify_reserved_ip_labels_private_and_special_ranges() {
        assert_eq!(classify_reserved_ip("192.168.0.207"), Some("private/LAN"));
        assert_eq!(classify_reserved_ip("10.1.2.3"), Some("private/LAN"));
        assert_eq!(classify_reserved_ip("172.16.5.5"), Some("private/LAN"));
        assert_eq!(classify_reserved_ip("127.0.0.1"), Some("loopback"));
        assert_eq!(classify_reserved_ip("::1"), Some("loopback"));
        assert_eq!(classify_reserved_ip("100.64.0.1"), Some("CGNAT"));
        assert_eq!(classify_reserved_ip("100.120.2.214"), Some("CGNAT"));
        assert_eq!(classify_reserved_ip("100.127.255.255"), Some("CGNAT"));
        assert_eq!(classify_reserved_ip("100.128.0.1"), None);
        assert_eq!(classify_reserved_ip("169.254.1.1"), Some("link-local"));
        assert_eq!(classify_reserved_ip("fe80::1"), Some("link-local"));
        assert_eq!(classify_reserved_ip("fc00::1"), Some("private/ULA"));
        assert_eq!(classify_reserved_ip("fd12:3456::1"), Some("private/ULA"));
    }

    #[test]
    fn classify_reserved_ip_returns_none_for_public_and_garbage() {
        assert_eq!(classify_reserved_ip("8.8.8.8"), None);
        assert_eq!(classify_reserved_ip("83.97.108.34"), None);
        assert_eq!(classify_reserved_ip("2606:4700:4700::1111"), None);
        assert_eq!(classify_reserved_ip(""), None);
        assert_eq!(classify_reserved_ip("not-an-ip"), None);
        assert_eq!(classify_reserved_ip("999.999.999.999"), None);
    }

    #[test]
    fn enrich_destination_label_table() {
        let hit = Some(("1.2.3.4", Some("example.com")));
        for (input, entry, expected) in [
            ("1.2.3.4:443", hit, "example.com:443 (1.2.3.4)"),
            ("1.2.3.4", hit, "example.com (1.2.3.4)"),
            ("1.2.3.4:443", None, "1.2.3.4:443"),
            ("1.2.3.4:443", Some(("1.2.3.4", None)), "1.2.3.4:443"),
            (
                "www.microsoft.com:443",
                Some(("www.microsoft.com", Some("ms.example"))),
                "www.microsoft.com:443",
            ),
        ] {
            let cache = entry
                .into_iter()
                .map(|(ip, name)| (ip.to_owned(), name.map(str::to_owned)))
                .collect();
            assert_eq!(
                enrich_destination_label(input, &cache),
                expected,
                "enrich_destination_label({input:?})"
            );
        }
    }

    fn user(id: &str, uuid: &str) -> vpnctl_core::User {
        vpnctl_core::User {
            id: vpnctl_core::UserId(id.into()),
            uuid: uuid.into(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: None,
            vpn_router_device_id: None,
            disabled: false,
        }
    }

    #[tokio::test]
    async fn delivery_links_require_the_granted_peer_after_listing_servers() -> anyhow::Result<()> {
        use std::{collections::HashMap, sync::Arc};

        let dir = tempfile::tempdir()?;
        let inv = vpnctl_inventory::SqliteInventory::open(&dir.path().join("test.db")).await?;
        let (state, writer) = crate::app::make_app_state_for_tests(
            inv.clone(),
            Arc::new(crate::app::build_registry()?),
        );
        let server: vpnctl_core::Server = serde_json::from_value(serde_json::json!({
            "id": "edge", "address": "192.0.2.1", "ssh_user": "root", "ssh_port": 22,
            "kernels": ["sing-box"], "enabled_protocols": ["vless+reality"]
        }))?;
        let account = user("alice", "00000000-0000-4000-8000-000000000001");
        let scoped = "00000000-0000-4000-8000-000000000002";
        inv.add_server(&server).await?;
        inv.add_user(&account).await?;
        inv.grant(&account.id, &server.id).await?;
        let listed = inv.servers_for_user(&account.id).await?;
        let secrets = HashMap::from([(
            server.id.clone(),
            HashMap::from([
                ("vless.public_key".into(), "synthetic".into()),
                ("vless.short_id".into(), "deadbeef".into()),
            ]),
        )]);
        let mut peers = HashMap::from([(server.id.clone(), Vec::new())]);
        let missing =
            super::collect_share_links(&state, &account, &listed, &secrets, &peers).await?;
        assert!(
            missing.protocols.is_empty(),
            "missing peer exposed a global link"
        );

        inv.set_grant_client_uuid(&account.id, &server.id, scoped)
            .await?;
        peers.insert(server.id.clone(), inv.users_for_server(&server.id).await?);
        let links = super::collect_share_links(&state, &account, &listed, &secrets, &peers).await?;
        assert_eq!(links.protocols.len(), 1);
        assert!(links.protocols[0].2.contains(scoped));
        assert!(!links.protocols[0].2.contains(&account.uuid));

        // Keep the stale server and peer snapshots held by an open Delivery request.
        inv.set_grant_protocol_override(
            &account.id,
            &server.id,
            &server.enabled_protocols[0],
            true,
        )
        .await?;
        inv.revoke(&account.id, &server.id).await?;
        let stale = super::collect_share_links(&state, &account, &listed, &secrets, &peers).await?;
        assert!(
            stale.protocols.is_empty(),
            "revoked grant still produced a link"
        );
        writer.abort();
        let _ = writer.await;
        Ok(())
    }

    fn uuid_set(uuids: &[&str]) -> std::collections::BTreeSet<String> {
        uuids.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn compute_orphan_uuids_table() {
        let alice = user("alice", "uuid-alice");
        let bob = user("bob", "uuid-bob");
        let granted = std::slice::from_ref(&alice);
        for (all, node, expected) in [
            (
                vec![alice.clone()],
                uuid_set(&["uuid-alice", "uuid-stray"]),
                vec![("uuid-stray", None)],
            ),
            (
                vec![alice.clone(), bob],
                uuid_set(&["uuid-alice", "uuid-bob"]),
                vec![("uuid-bob", Some("bob"))],
            ),
            (vec![alice.clone()], uuid_set(&["uuid-alice"]), vec![]),
            (vec![alice.clone()], uuid_set(&[]), vec![]),
        ] {
            let orphans = compute_orphan_uuids(&node, granted, &all);
            let got: Vec<_> = orphans
                .iter()
                .map(|o| (o.uuid.as_str(), o.name.as_deref()))
                .collect();
            assert_eq!(got, expected, "node={node:?}");
        }
    }
}
