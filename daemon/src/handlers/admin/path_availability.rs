use crate::handlers::admin::helpers::{
    format_local_with_pattern, format_msk_iso, operator_panel_name, operator_server_reference,
    operator_server_title,
};
use crate::http_util::path_segment_encode;
use crate::i18n::{Locale, tr};
use maud::{Markup, html};
use vpnctl_inventory::{ServicePathIncident, ServicePathState, ServicePathStatus};

use chrono::{DateTime, Utc};
use vpnctl_core::{ProtocolId, Registry, Server, ServerId};
use vpnctl_inventory::{AssuranceStage, AssuranceState, ProtocolAssuranceSample};

const CLIENT_ROUTE_KIND: &str = "client-route";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    ClientFailed,
    ClientVerified,
    ClientUnknown,
    Tcp(ServicePathStatus),
    UdpVerified,
    UdpFailed,
    UdpUnknown,
}

pub(super) struct Availability {
    has_tcp: bool,
    tcp: Option<ServicePathState>,
    client: ClientTransferAvailability,
    udp: Option<UdpAvailability>,
    report: Option<super::vpn_check::Report>,
}

struct ClientTransferAvailability {
    total: usize,
    verified: usize,
    failed: usize,
    verified_protocols: Vec<String>,
    failed_protocols: Vec<String>,
    checked_at: Option<DateTime<Utc>>,
}

impl ClientTransferAvailability {
    fn status(&self) -> Status {
        if self.failed > 0 {
            Status::ClientFailed
        } else if self.verified > 0 {
            Status::ClientVerified
        } else {
            Status::ClientUnknown
        }
    }
}

struct UdpAvailability {
    total: usize,
    verified: usize,
    failed: usize,
    checked_at: Option<DateTime<Utc>>,
}

impl UdpAvailability {
    fn status(&self) -> Status {
        if self.verified > 0 {
            Status::UdpVerified
        } else if self.failed > 0 {
            Status::UdpFailed
        } else {
            Status::UdpUnknown
        }
    }
}

struct Transports<'a> {
    has_tcp: bool,
    udp_only: Vec<&'a ProtocolId>,
}

impl<'a> Transports<'a> {
    fn for_server(server: &'a Server, registry: &Registry) -> Self {
        let mut transports = Self {
            has_tcp: server.enabled_protocols.is_empty(),
            udp_only: Vec::new(),
        };
        for id in &server.enabled_protocols {
            let ports = registry
                .protocol(id)
                .map_or(&[][..], |protocol| protocol.listen_ports());
            let is_udp = |(transport, _): &(&str, u16)| transport.eq_ignore_ascii_case("udp");
            let has_udp = ports.iter().any(is_udp);
            let udp_only = has_udp && ports.iter().all(is_udp);
            transports.has_tcp |= !udp_only;
            // Assurance samples identify the protocol. UDP transport is unambiguous
            // only for protocols whose listeners are all UDP.
            if udp_only {
                transports.udp_only.push(id);
            }
        }
        transports
    }
}

pub(super) fn with_observations(
    server: &Server,
    registry: &Registry,
    tcp: Option<ServicePathState>,
    assurance: &[ProtocolAssuranceSample],
    now: DateTime<Utc>,
) -> Availability {
    observations(
        &Transports::for_server(server, registry),
        server,
        tcp,
        assurance,
        now,
    )
}

fn observations(
    transports: &Transports<'_>,
    server: &Server,
    tcp: Option<ServicePathState>,
    assurance: &[ProtocolAssuranceSample],
    now: DateTime<Utc>,
) -> Availability {
    Availability {
        report: None,
        has_tcp: transports.has_tcp,
        tcp,
        client: client_transfer_availability(server, assurance, now),
        udp: (!transports.udp_only.is_empty())
            .then(|| udp_availability(server, &transports.udp_only, assurance, now)),
    }
}

fn client_transfer_availability(
    server: &Server,
    assurance: &[ProtocolAssuranceSample],
    now: DateTime<Utc>,
) -> ClientTransferAvailability {
    let max_age = crate::protocol_assurance_poller::status_max_age();
    let mut verified_protocols = Vec::new();
    let mut failed_protocols = Vec::new();
    let mut checked_at = None;
    for protocol_id in &server.enabled_protocols {
        let Some(row) = assurance
            .iter()
            .filter(|row| row.server_id == server.id && row.protocol_id == *protocol_id)
            .max_by_key(|row| row.ts)
        else {
            continue;
        };
        if row.client_kind != CLIENT_ROUTE_KIND {
            continue;
        }
        if !now
            .signed_duration_since(row.ts)
            .to_std()
            .is_ok_and(|age| age <= max_age)
        {
            continue;
        }
        checked_at = checked_at.max(Some(row.ts));
        if client_route_neutral_code(row.failure_code.as_deref()) {
            continue;
        }
        match (row.stage, row.state) {
            (AssuranceStage::Transfer, AssuranceState::Verified) if row.failure_code.is_none() => {
                verified_protocols.push(protocol_id.0.clone());
            }
            (
                AssuranceStage::Transfer | AssuranceStage::ExternalPath,
                AssuranceState::Blocked | AssuranceState::Degraded,
            ) => {
                failed_protocols.push(protocol_id.0.clone());
            }
            _ => {}
        }
    }
    ClientTransferAvailability {
        total: server.enabled_protocols.len(),
        verified: verified_protocols.len(),
        failed: failed_protocols.len(),
        verified_protocols,
        failed_protocols,
        checked_at,
    }
}

pub(super) fn live_direct(
    server: &Server,
    assurance: &[ProtocolAssuranceSample],
    now: DateTime<Utc>,
    lang: Locale,
) -> Markup {
    let Some(row) = assurance.iter().find(|row| {
        row.server_id == server.id
            && row.protocol_id.0 == "vless+reality"
            && server.enabled_protocols.contains(&row.protocol_id)
            && row.client_kind == CLIENT_ROUTE_KIND
    }) else {
        return html! { (tr(lang, "No client test", "Нет проверки")) };
    };
    let client = client_transfer_availability(server, std::slice::from_ref(row), now);
    let Some(at) = client.checked_at else {
        return html! { (tr(lang, "Stale or invalid sample", "Нет свежего замера")) };
    };
    let (tone, label) = match client.status() {
        Status::ClientVerified => ("ok", tr(lang, "Data passed", "Данные прошли")),
        Status::ClientFailed => ("bad", tr(lang, "Transfer failed", "Данные не прошли")),
        _ if row.failure_code.as_deref().is_some_and(|code| {
            code.contains("control") || code.starts_with("client_route_unknown")
        }) =>
        {
            ("unknown", tr(lang, "Control failed", "Сбой контроля"))
        }
        _ => (
            "unknown",
            tr(lang, "Test unavailable", "Проверка недоступна"),
        ),
    };
    html! {
        span data-tone=(tone) { (label) }
        small { "REALITY · " (compact_check_time(at)) }
    }
}

fn client_route_neutral_code(code: Option<&str>) -> bool {
    let Some(code) = code else {
        return false;
    };
    code.contains("template")
        || code.contains("control")
        || code.starts_with("probe_config_")
        || code.starts_with("probe_engine_")
        || code.starts_with("client_route_unknown")
        || code.starts_with("client_route_deadline")
        || code == "no_probe_identity"
}

fn udp_availability(
    server: &Server,
    attributable_protocols: &[&ProtocolId],
    assurance: &[ProtocolAssuranceSample],
    now: DateTime<Utc>,
) -> UdpAvailability {
    let max_age = crate::protocol_assurance_poller::status_max_age();
    let mut verified = 0;
    let mut failed = 0;
    let mut checked_at = None;
    for row in assurance.iter().filter(|row| {
        row.server_id == server.id
            && attributable_protocols.contains(&&row.protocol_id)
            && now
                .signed_duration_since(row.ts)
                .to_std()
                .is_ok_and(|age| age <= max_age)
    }) {
        match (row.stage, row.state) {
            (AssuranceStage::Transfer, AssuranceState::Verified) => verified += 1,
            (
                AssuranceStage::Handshake | AssuranceStage::Transfer,
                AssuranceState::Blocked | AssuranceState::Degraded,
            ) => failed += 1,
            _ => continue,
        }
        checked_at = checked_at.max(Some(row.ts));
    }
    UdpAvailability {
        total: attributable_protocols.len(),
        verified,
        failed,
        checked_at,
    }
}

pub(super) async fn load(
    state: &crate::AppState,
    server: &Server,
    now: DateTime<Utc>,
) -> Availability {
    let transports = Transports::for_server(server, &state.registry);
    let tcp = async {
        if !transports.has_tcp {
            return None;
        }
        state
            .inv
            .current_service_path(&server.id, now, crate::quality_poller::path_max_age_secs())
            .await
            .unwrap_or_else(|error| {
                tracing::warn!(target = "vpnctld::admin", server = %server.id, %error, "current path query failed");
                None
            })
    };
    let assurance = async {
        state
            .inv
            .latest_protocol_assurance_for_server(&server.id)
            .await
            .unwrap_or_else(|error| {
                tracing::warn!(target = "vpnctld::admin", server = %server.id, %error, "protocol assurance query failed");
                Vec::new()
            })
    };
    let (tcp, assurance, report) =
        tokio::join!(tcp, assurance, super::vpn_check::load(state, server));
    let mut result = observations(&transports, server, tcp, &assurance, now);
    result.report = report;
    result
}

fn tcp_status(observation: Option<&Availability>) -> Option<Status> {
    if observation.is_some_and(|record| !record.has_tcp) {
        return None;
    }
    Some(Status::Tcp(
        observation
            .and_then(|record| record.tcp.as_ref())
            .map_or(ServicePathStatus::Unknown, |path| path.status),
    ))
}

fn client_status(observation: Option<&Availability>) -> Status {
    observation.map_or(Status::ClientUnknown, |record| record.client.status())
}

fn attention_status(observation: Option<&Availability>) -> Option<Status> {
    if observation.is_some_and(|record| record.client.failed > 0) {
        return Some(Status::ClientFailed);
    }
    if let Some(status) = tcp_status(observation)
        .filter(|status| *status != Status::Tcp(ServicePathStatus::Available))
    {
        return Some(status);
    }
    if let Some(status) = observation
        .and_then(|record| record.udp.as_ref())
        .filter(|udp| udp.verified < udp.total)
        .map(UdpAvailability::status)
    {
        return Some(status);
    }
    (client_status(observation) == Status::ClientUnknown).then_some(Status::ClientUnknown)
}

fn status_label(status: Status, lang: Locale) -> (&'static str, &'static str, &'static str) {
    use ServicePathStatus::*;
    match status {
        Status::ClientFailed => (
            "client_failed",
            tr(
                lang,
                "Client VPN transfer check failed",
                "VPN из клиентской сети · сбой",
            ),
            "var(--red)",
        ),
        Status::ClientVerified => (
            "client_verified",
            tr(
                lang,
                "Client VPN transfer verified",
                "VPN из клиентской сети · данные прошли",
            ),
            "var(--green)",
        ),
        Status::ClientUnknown => (
            "client_unknown",
            tr(
                lang,
                "Client VPN transfer · Unknown",
                "VPN из клиентской сети · нет подтверждения",
            ),
            "var(--mute)",
        ),
        Status::Tcp(Available) => (
            "available",
            tr(lang, "TCP reachable (port only)", "TCP-порт отвечает"),
            "var(--soft)",
        ),
        Status::Tcp(Degraded) => (
            "degraded",
            tr(
                lang,
                "TCP deterioration",
                "Часть подключений по TCP не прошла",
            ),
            "var(--acc)",
        ),
        Status::Tcp(Unreachable) => (
            "unreachable",
            tr(lang, "TCP unreachable", "TCP недоступен"),
            "var(--acc)",
        ),
        Status::Tcp(Recovering) => (
            "recovering",
            tr(lang, "TCP recovering", "TCP восстанавливается"),
            "var(--mute)",
        ),
        Status::Tcp(Unknown) => (
            "unknown",
            tr(lang, "TCP · Unknown / stale", "TCP · Нет свежих данных"),
            "var(--mute)",
        ),
        Status::UdpVerified => (
            "udp_verified",
            tr(lang, "UDP VPN verified", "VPN по UDP проверен"),
            "var(--soft)",
        ),
        Status::UdpFailed => (
            "udp_failed",
            tr(lang, "UDP VPN check failed", "Ошибка проверки VPN по UDP"),
            "var(--acc)",
        ),
        Status::UdpUnknown => (
            "udp_unknown",
            tr(
                lang,
                "No fresh UDP VPN results",
                "Нет свежих проверок VPN по UDP",
            ),
            "var(--mute)",
        ),
    }
}

fn client_coverage(client: &ClientTransferAvailability, lang: Locale) -> Markup {
    let total = client.total;
    let verified = client.verified;
    let failed = client.failed;
    let unknown = total.saturating_sub(verified + failed);
    let verified_protocols = client.verified_protocols.join(", ");
    let failed_protocols = client.failed_protocols.join(", ");
    html! {
        @if total == 0 {
            (tr(
                lang,
                "no enabled protocols",
                "нет включённых протоколов",
            ))
        } @else {
            (match lang {
                Locale::En => format!("{verified}/{total} verified"),
                Locale::Ru => format!("Успешно {verified} из {total}"),
            })
            @if failed > 0 {
                " · " (match lang {
                    Locale::En => format!("{failed} failed"),
                    Locale::Ru => format!("{failed} с ошибкой"),
                })
            }
            @if unknown > 0 {
                " · " (match lang {
                    Locale::En => format!("{unknown} unverified"),
                    Locale::Ru => format!("{unknown} без подтверждения"),
                })
            }
            @if failed > 0 {
                " · " (match lang {
                    Locale::En => "failed: ",
                    Locale::Ru => "с ошибкой: ",
                }) (failed_protocols)
            }
            @if verified > 0 {
                " · " (match lang {
                    Locale::En => "verified: ",
                    Locale::Ru => "работает: ",
                }) (verified_protocols)
            }
        }
    }
}

fn udp_coverage(udp: &UdpAvailability, lang: Locale) -> Markup {
    let UdpAvailability {
        verified,
        total,
        failed,
        ..
    } = *udp;
    let unknown = total.saturating_sub(verified + failed);
    html! {
        (match lang {
            Locale::En => format!("{verified}/{total} verified"),
            Locale::Ru => format!("Проверено {verified} из {total}"),
        })
        @if failed > 0 {
            " · " (match lang {
                Locale::En => format!("{failed} failed"),
                Locale::Ru => format!("{failed} с ошибкой"),
            })
        }
        @if unknown > 0 {
            " · " (match lang {
                Locale::En => format!("{unknown} unverified"),
                Locale::Ru => format!("{unknown} без подтверждения"),
            })
        }
    }
}

pub(super) fn status_badge(observation: Option<&Availability>, lang: Locale) -> Markup {
    let client = client_status(observation);
    let (client_code, client_label, client_color) = status_label(client, lang);
    html! {
        span data-path-transport="client" data-path-status=(client_code) data-client-transfer=(client_code) style=(format!("display:block;color: {client_color};")) { (client_label) }
        @if let Some(record) = observation {
            small.ed-grid__mut style="display:block;" {
                (client_coverage(&record.client, lang))
                @if let Some(at) = record.client.checked_at {
                    " · " (format_msk_iso(at))
                }
            }
        }
        (super::vpn_check::badge(observation.and_then(|o| o.report.as_ref()), lang))
        @if let Some(status) = tcp_status(observation) {
            @let (code, label, color) = status_label(status, lang);
            span data-path-transport="tcp" data-path-status=(code) style=(format!("display:block;color: {color};")) { (label) }
            @if let Some(state) = observation.and_then(|record| record.tcp.as_ref()) {
                small.ed-grid__mut style="display:block;" {
                    (state.vantage) " · " (format_msk_iso(state.checked_at))
                }
            }
        }
        @if let Some(udp) = observation.and_then(|record| record.udp.as_ref()) {
            @let (code, label, color) = status_label(udp.status(), lang);
            span data-path-transport="udp" data-path-status=(code) style=(format!("display:block;color: {color};")) { (label) }
            @if let Some(at) = udp.checked_at {
                small.ed-grid__mut style="display:block;" {
                    (udp_coverage(udp, lang))
                    " · " (format_msk_iso(at))
                }
            }
        }
    }
}

fn compact_check_time(at: DateTime<Utc>) -> Markup {
    html! {
        time datetime=(at.to_rfc3339()) { (format_local_with_pattern(at, "%H:%M")) }
    }
}

fn fleet_transport_status(observation: Option<&Availability>, lang: Locale) -> Markup {
    let client = client_status(observation);
    let (client_code, client_label, client_color) = status_label(client, lang);
    html! {
        span.ed-availability__status data-path-transport="client" data-path-status=(client_code) data-client-transfer=(client_code) style=(format!("color:{client_color};")) {
            (client_label)
            @if let Some(record) = observation {
                small { (client_coverage(&record.client, lang)) }
                @if let Some(at) = record.client.checked_at {
                    (compact_check_time(at))
                }
            }
        }
        @if let Some(status) = tcp_status(observation) {
            @let (code, label, color) = status_label(status, lang);
            span.ed-availability__status data-path-transport="tcp" data-path-status=(code) style=(format!("color:{color};")) {
                (label)
                @if let Some(state) = observation.and_then(|record| record.tcp.as_ref()) {
                    (compact_check_time(state.checked_at))
                }
            }
        }
        @if let Some(udp) = observation.and_then(|record| record.udp.as_ref()) {
            @let (code, label, color) = status_label(udp.status(), lang);
            span.ed-availability__status data-path-transport="udp" data-path-status=(code) style=(format!("color:{color};")) {
                (label)
                @if let Some(at) = udp.checked_at {
                    small { (udp_coverage(udp, lang)) }
                    (compact_check_time(at))
                }
            }
        }
    }
}

fn fleet_observations(observation: Option<&Availability>, lang: Locale) -> Markup {
    let tcp = observation.and_then(|record| record.tcp.as_ref());
    let client = observation.map(|record| &record.client);
    let udp_at = observation
        .and_then(|record| record.udp.as_ref())
        .and_then(|udp| udp.checked_at);
    let statuses = fleet_transport_status(observation, lang);
    let has_details = tcp.is_some()
        || udp_at.is_some()
        || client.is_some_and(|client| client.checked_at.is_some());
    html! {
        @if has_details {
            details.ed-availability__transports {
                summary { (statuses) }
                dl.ed-availability__checks {
                    @if let Some(path) = tcp {
                        dt { "TCP" }
                        dd {
                            (path.vantage) " · "
                            time datetime=(path.checked_at.to_rfc3339()) { (format_msk_iso(path.checked_at)) }
                        }
                    }
                    @if let Some(client) = client {
                        dt { (tr(lang, "Client VPN", "Из клиентской сети")) }
                        dd {
                            (client_coverage(client, lang))
                            @if let Some(at) = client.checked_at {
                                " · "
                                time datetime=(at.to_rfc3339()) { (format_msk_iso(at)) }
                            }
                        }
                    }
                    @if let Some(at) = udp_at {
                        dt { "UDP" }
                        dd {
                            time datetime=(at.to_rfc3339()) { (format_msk_iso(at)) }
                        }
                    }
                }
            }
        } @else {
            div.ed-availability__transports { (statuses) }
        }
    }
}

pub(super) fn fleet_summary(
    servers: &[vpnctl_core::Server],
    paths: &std::collections::HashMap<vpnctl_core::ServerId, Availability>,
    names: &crate::handlers::admin::helpers::ServerNames,
    lang: Locale,
) -> Markup {
    let statuses = [
        Status::ClientFailed,
        Status::Tcp(ServicePathStatus::Unreachable),
        Status::Tcp(ServicePathStatus::Degraded),
        Status::Tcp(ServicePathStatus::Recovering),
        Status::Tcp(ServicePathStatus::Unknown),
        Status::UdpFailed,
        Status::UdpUnknown,
        Status::ClientUnknown,
        Status::Tcp(ServicePathStatus::Available),
        Status::ClientVerified,
        Status::UdpVerified,
    ];
    let has_status = |server: &Server, status: Status| {
        let path = paths.get(&server.id);
        match status {
            Status::Tcp(_) => tcp_status(path) == Some(status),
            Status::ClientFailed | Status::ClientVerified | Status::ClientUnknown => {
                client_status(path) == status
            }
            _ => path
                .and_then(|record| record.udp.as_ref())
                .is_some_and(|udp| udp.status() == status),
        }
    };
    let mut ordered: Vec<_> = servers.iter().collect();
    ordered.sort_by_key(|server| {
        attention_status(paths.get(&server.id))
            .and_then(|status| statuses.iter().position(|item| *item == status))
            .unwrap_or(statuses.len())
    });
    html! {
        section #fleet-current-path.ed-availability {
            div.ed-availability__heading {
                h2 { (tr(lang, "Availability now", "Доступность сейчас")) }
                @if !servers.is_empty() {
                    span.ed-availability__total {
                        (match lang {
                            Locale::En => format!("{} total", servers.len()),
                            Locale::Ru => format!("Всего {}", servers.len()),
                        })
                    }
                }
            }
            @if servers.is_empty() {
                p {
                    (tr(lang, "No servers to monitor. ", "Пока нет серверов для проверки. "))
                    a href="/admin/servers/new" { (tr(lang, "Add server", "Добавить сервер")) }
                }
            } @else {
                div.ed-availability__counts {
                    @for status in statuses {
                        @let (code, label, color) = status_label(status, lang);
                        @let count = servers.iter().filter(|s| has_status(s, status)).count();
                        @if matches!(
                            status,
                            Status::Tcp(_)
                                | Status::ClientFailed
                                | Status::ClientVerified
                                | Status::ClientUnknown
                        ) || count > 0
                        {
                            span data-path-count=(code) style=(format!("color:{color};")) {
                                (label) " " b { (count) }
                            }
                        }
                    }
                }
                ul.ed-availability__list role="list" {
                    @for server in ordered {
                        @let title = operator_server_title(&server.address, &server.hoster);
                        @let name = operator_panel_name(&server.id, names.configured(&server.id), &server.address);
                        li.ed-availability__row data-path-server=(server.id.0) {
                            a.ed-availability__server href=(format!("/admin/servers/{}/status#current-path-availability", path_segment_encode(&server.id.0))) {
                                @if title.is_empty() {
                                    (name.map_or_else(|| operator_server_reference(&server.id, lang), str::to_owned))
                                } @else {
                                    (title)
                                    @if let Some(name) = name {
                                        " " small { (name) }
                                    }
                                }
                            }
                            (fleet_observations(paths.get(&server.id), lang))
                            (super::vpn_check::badge(paths.get(&server.id).and_then(|o| o.report.as_ref()), lang))
                        }
                    }
                }
            }
            details.ed-availability__help {
                summary { (tr(lang, "How checks work", "Как проверяем доступность")) }
                p {
                    (tr(lang,
                        "TCP results show port reachability. Two failed rounds confirm an outage. Two successful rounds confirm recovery. UDP results come from external VPN client tests. Counts are per transport. The client check transfers data through the VPN. Results apply only to the tested network and protocols.",
                        "Для TCP показана доступность портов. Два неудачных раунда подтверждают отказ. Два успешных раунда подтверждают восстановление. Для UDP показаны результаты внешних проверок VPN. Счётчики ведутся отдельно по каждому транспорту. Из клиентской сети проверяем передачу данных через VPN. Результат относится только к этой сети и указанным протоколам."))
                }
            }
        }
    }
}

pub(super) fn detail_section(
    current: Option<&Availability>,
    incidents: Option<&[ServicePathIncident]>,
    has_protocol_results: bool,
    dnstt_check_server: Option<&ServerId>,
    lang: Locale,
) -> Markup {
    html! {
        section #current-path-availability style="margin-bottom:24px;" {
            h2 { (tr(lang, "Current path availability", "Доступность сейчас")) }
            (status_badge(current, lang))
            @if let Some(server) = dnstt_check_server {
                button.ed-abtn type="button"
                    data-sse-url=(format!("/admin/servers/{}/dnstt-check/sse", path_segment_encode(&server.0)))
                    data-log="dnstt-check-log"
                    data-reload-self="true"
                    data-busy-label=(tr(lang, "Checking DNSTT…", "Проверяем DNSTT…")) {
                    (tr(lang, "Check DNSTT now", "Проверить DNSTT"))
                }
                p.ed-grid__mut {
                    (tr(lang, "One tunnel transfer from the controller.", "Одна проверка передачи через туннель с контроллера."))
                }
                pre #dnstt-check-log aria-live="polite" hidden {}
            }
            @if let Some(record) = current {
                p.ed-grid__mut {
                    (tr(lang,
                        "The client check transfers data through the VPN. Its result applies only to the tested network and protocols. Port checks and manual reports are shown separately.",
                        "Проверяем, проходят ли данные через VPN из клиентской сети. Результат относится только к указанным протоколам. Доступность порта и ручные проверки показаны отдельно.",
                    ))
                    " " a href=(if has_protocol_results { "#protocol-assurance" } else { "#external-readiness" }) {
                        (tr(lang, "Protocol checks", "Проверка протоколов"))
                    }
                    " · "
                    (client_coverage(&record.client, lang))
                }
            }
            @if current.is_some_and(|record| record.udp.is_some()) {
                p.ed-grid__mut {
                    (tr(lang,
                        "An external VPN client confirms a protocol by transferring data through the tunnel. See the result for each protocol.",
                        "Внешний VPN-клиент проверяет передачу данных через туннель. Результат доступен для каждого протокола.",
                    ))
                    " " a href=(if has_protocol_results { "#protocol-assurance" } else { "#external-readiness" }) {
                        (tr(lang, "Protocol checks", "Проверка протоколов"))
                    }
                }
            }
            @if tcp_status(current).is_some() {
                p.ed-grid__mut {
                    (tr(lang,
                        "TCP VPN ports are checked from the named measurement network. A successful check confirms a connection to the port. Node health and protocol tests appear below.",
                        "TCP-порты VPN проверяются из указанной сети. Успешная проверка подтверждает соединение с портом. Состояние узла и проверки протоколов показаны ниже.",
                    ))
                }
                p.ed-grid__mut {
                    (tr(lang,
                        "Two failed rounds confirm an outage. Two successful rounds confirm recovery. With auto-suppress enabled, confirmed outages hide direct routes from subscriptions until recovery.",
                        "Два неудачных раунда подтверждают отказ. Два успешных раунда подтверждают восстановление. При включённом автоскрытии подтверждённый отказ убирает прямые маршруты из подписок до восстановления.",
                    ))
                }
            }
            h3 { (tr(lang, "TCP path incident history", "История отказов TCP")) }
            @match incidents {
                None => { p { (tr(lang, "Incident history could not be loaded.", "Не удалось загрузить историю отказов.")) } }
                Some([]) => { p.ed-grid__mut { (tr(lang, "No recorded incidents yet.", "Зафиксированных эпизодов пока нет.")) } }
                Some(incidents) => {
                    @for incident in incidents {
                        details style="margin:12px 0;" data-path-incident=(incident.id) {
                            summary {
                                (format_msk_iso(incident.first_failure_at)) " · " (incident.vantage) " · "
                                @if let Some(at) = incident.recovered_at {
                                    (tr(lang, "recovered ", "восстановлен ")) (format_msk_iso(at))
                                } @else if incident.confirmed_at.is_some() {
                                    (tr(lang, "confirmed outage, recovery not confirmed", "отказ подтверждён, восстановление не подтверждено"))
                                } @else {
                                    (tr(lang, "deterioration, recovery not confirmed", "ухудшение, восстановление не подтверждено"))
                                }
                            }
                            p {
                                (tr(lang, "Last good round: ", "Последний успешный раунд: "))
                                @if let Some(at) = incident.last_success_at { (format_msk_iso(at)) }
                                @else { (tr(lang, "unknown", "неизвестно")) }
                                " · " (tr(lang, "First deterioration: ", "Первое ухудшение: ")) (format_msk_iso(incident.first_failure_at))
                            }
                            @if let Some(at) = incident.confirmed_at {
                                p { (tr(lang, "Outage confirmed: ", "Отказ подтверждён: ")) (format_msk_iso(at)) }
                            }
                            @if let Some(at) = incident.first_recovery_at {
                                p { (tr(lang, "First recovery success: ", "Первый успех восстановления: ")) (format_msk_iso(at)) }
                            }
                            p.ed-grid__mut {
                                (tr(lang, "The onset lies between the last good round and the first deterioration; exact onset is unknown. User activity is investigation context, not attribution of fault. This snapshot covers recorded streams/bytes, not every kernel or application.",
                                    "Начало находится между последним успехом и первым ухудшением; точная секунда неизвестна. Активность пользователей — контекст расследования, а не список виновных. Срез содержит наблюдавшиеся потоки и байты, а не все ядра и приложения."))
                            }
                            (diagnostics(&incident.diagnostics, lang))
                        }
                    }
                }
            }
        }
    }
}

fn diagnostics(value: &serde_json::Value, lang: Locale) -> Markup {
    let yes = |v: &serde_json::Value, key: &str| {
        if v[key].as_bool() == Some(true) {
            "+"
        } else {
            "—"
        }
    };
    html! {
        p.ed-grid__mut {
            (tr(lang, "Evidence window cutoff: ", "Конец окна до отказа: "))
            (value["cutoff_at"].as_str().unwrap_or("—"))
        }
        div.ed-table-scroll {
            table.ed-grid {
                thead { tr {
                    th { (tr(lang, "User", "Пользователь")) }
                    th { (tr(lang, "Streams 15m", "Потоки 15 мин")) }
                    th { (tr(lang, "Streams 60m", "Потоки 60 мин")) }
                    th { (tr(lang, "Bytes 60m", "Байты 60 мин")) }
                    th { (tr(lang, "Transition streams / bytes", "Переход: потоки / байты")) }
                } }
                tbody {
                    @for user in value["users"].as_array().into_iter().flatten() {
                        @let name = user["user"].as_str().unwrap_or("?");
                        tr {
                            td { a href=(format!("/admin/users/{}", path_segment_encode(name))) { (name) } }
                            td { (yes(user, "live_15m")) }
                            td { (yes(user, "live_60m")) }
                            td { (user["upload_60m"].as_u64().unwrap_or(0).saturating_add(user["download_60m"].as_u64().unwrap_or(0))) }
                            td { (yes(user, "transition_live")) " / " (user["transition_bytes"].as_u64().unwrap_or(0)) }
                        }
                    }
                }
            }
        }
        details {
            summary { (tr(lang, "Node and recent changes snapshot", "Срез узла и последних изменений")) }
            pre { (serde_json::to_string_pretty(value).unwrap_or_default()) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_server(protocols: &[&str]) -> Server {
        Server {
            id: ServerId("s0".into()),
            address: "192.0.2.10".into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: Vec::new(),
            enabled_protocols: protocols
                .iter()
                .map(|protocol| ProtocolId((*protocol).into()))
                .collect(),
            trusted_host_fingerprint: None,
            hoster: "generic".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        }
    }

    fn sample_with(
        client_kind: &str,
        protocol: &str,
        ts: DateTime<Utc>,
        stage: AssuranceStage,
        state: AssuranceState,
        failure_code: Option<&str>,
    ) -> ProtocolAssuranceSample {
        ProtocolAssuranceSample {
            ts,
            server_id: ServerId("s0".into()),
            protocol_id: ProtocolId(protocol.into()),
            client_kind: client_kind.into(),
            stage,
            state,
            latency_ms: None,
            failure_code: failure_code.map(str::to_owned),
        }
    }

    fn client_sample(
        protocol: &str,
        ts: DateTime<Utc>,
        stage: AssuranceStage,
        state: AssuranceState,
    ) -> ProtocolAssuranceSample {
        sample_with("client-route", protocol, ts, stage, state, None)
    }

    fn observe(
        server: &Server,
        tcp: Option<ServicePathState>,
        assurance: &[ProtocolAssuranceSample],
        now: DateTime<Utc>,
    ) -> Availability {
        Availability {
            report: None,
            has_tcp: true,
            tcp,
            client: client_transfer_availability(server, assurance, now),
            udp: None,
        }
    }

    #[test]
    fn unknown_and_tcp_scope_never_claim_full_vpn_readiness() {
        let page = detail_section(None, None, false, None, Locale::En).into_string();
        assert!(page.contains("Unknown / stale"));
        assert!(page.contains("A successful check confirms a connection to the port"));
        assert!(page.contains("could not be loaded"));
    }

    #[test]
    fn evidence_escapes_user_names_and_encodes_links() {
        let page = diagnostics(
            &serde_json::json!({"users": [{"user": "<test/user>"}]}),
            Locale::En,
        )
        .into_string();
        assert!(!page.contains("<test/user>"));
        assert!(page.contains("&lt;test/user&gt;"));
        assert!(page.contains("%2F"));
    }

    #[test]
    fn tcp_available_with_failed_client_transfer_is_shown_as_primary_failure() {
        let now = Utc::now();
        let server = fixture_server(&["vless+reality"]);
        let tcp = ServicePathState {
            status: ServicePathStatus::Available,
            vantage: "spec network".into(),
            checked_at: now,
            last_success_at: Some(now),
        };
        let assurance = [client_sample(
            "vless+reality",
            now,
            AssuranceStage::Transfer,
            AssuranceState::Blocked,
        )];
        let observation = observe(&server, Some(tcp), &assurance, now);
        assert_eq!(
            attention_status(Some(&observation)),
            Some(Status::ClientFailed)
        );
        let page = status_badge(Some(&observation), Locale::En).into_string();
        assert!(page.contains(r#"data-path-transport="client""#));
        assert!(page.contains(r#"data-path-status="client_failed""#));
        assert!(page.contains("Client VPN transfer check failed"));
        assert!(page.contains("0/1 verified"));
        assert!(page.contains("1 failed"));
        assert!(page.contains("failed: vless+reality"));
        assert!(page.contains("TCP reachable (port only)"));
        assert!(
            page.split_once("TCP reachable (port only)")
                .is_some_and(|(before, _)| before.contains("Client VPN transfer check failed"))
        );
        let ru = status_badge(Some(&observation), Locale::Ru).into_string();
        assert!(ru.contains("VPN из клиентской сети · сбой"));
        assert!(ru.contains("с ошибкой: vless+reality"));
    }

    #[test]
    fn client_transfer_unknown_stays_neutral_for_missing_wrong_and_unfresh_results() {
        let now = Utc::now();
        let server = fixture_server(&["vless+reality"]);
        let max_age = crate::protocol_assurance_poller::status_max_age();

        let cases = [
            Vec::new(),
            vec![sample_with(
                "client-route",
                "vless+reality",
                now,
                AssuranceStage::Transfer,
                AssuranceState::Verified,
                Some("transfer_failed"),
            )],
            vec![sample_with(
                "external-runner",
                "vless+reality",
                now,
                AssuranceStage::Transfer,
                AssuranceState::Verified,
                None,
            )],
            vec![client_sample(
                "vless+reality",
                now - max_age - chrono::Duration::seconds(1),
                AssuranceStage::Transfer,
                AssuranceState::Verified,
            )],
            vec![client_sample(
                "vless+reality",
                now + chrono::Duration::seconds(1),
                AssuranceStage::Transfer,
                AssuranceState::Verified,
            )],
            vec![client_sample(
                "vless+reality",
                now,
                AssuranceStage::ExternalPath,
                AssuranceState::Verified,
            )],
            vec![sample_with(
                "client-route",
                "vless+reality",
                now,
                AssuranceStage::ExternalPath,
                AssuranceState::Blocked,
                Some("probe_template_missing"),
            )],
            vec![sample_with(
                "client-route",
                "vless+reality",
                now,
                AssuranceStage::Transfer,
                AssuranceState::Blocked,
                Some("client_route_unknown"),
            )],
        ];
        for assurance in cases {
            let observation = observe(&server, None, &assurance, now);
            assert_eq!(
                observation.client.status(),
                Status::ClientUnknown,
                "{assurance:?}"
            );
            let page = status_badge(Some(&observation), Locale::En).into_string();
            assert!(page.contains(r#"data-path-status="client_unknown""#));
            assert!(!page.contains("client_verified"));
            assert!(!page.contains("client_failed"));
        }
    }

    #[test]
    fn client_transfer_success_requires_fresh_verified_transfer_for_enabled_protocol() {
        let now = Utc::now();
        let server = fixture_server(&["vless+reality", "hysteria2"]);
        let assurance = [
            client_sample(
                "vless+reality",
                now,
                AssuranceStage::Transfer,
                AssuranceState::Verified,
            ),
            client_sample(
                "hysteria2",
                now,
                AssuranceStage::ExternalPath,
                AssuranceState::Unknown,
            ),
            client_sample(
                "shadowsocks-2022",
                now,
                AssuranceStage::Transfer,
                AssuranceState::Verified,
            ),
        ];
        let observation = observe(&server, None, &assurance, now);
        assert_eq!(observation.client.status(), Status::ClientVerified);
        assert_eq!(observation.client.verified, 1);
        assert_eq!(observation.client.total, 2);
        let page = status_badge(Some(&observation), Locale::En).into_string();
        assert!(page.contains(r#"data-path-status="client_verified""#));
        assert!(page.contains("1/2 verified"));
        assert!(page.contains("1 unverified"));
        assert!(page.contains("verified: vless+reality"));
        assert!(!page.contains("2/2 verified"));
        assert!(!page.contains("shadowsocks-2022"));
    }

    #[test]
    fn client_transfer_failure_names_only_the_failed_protocol() {
        let now = Utc::now();
        let server = fixture_server(&["vless+reality", "hysteria2"]);
        let mut failed = client_sample(
            "hysteria2",
            now,
            AssuranceStage::ExternalPath,
            AssuranceState::Degraded,
        );
        failed.ts = now - chrono::Duration::seconds(5);
        let assurance = [
            client_sample(
                "vless+reality",
                now,
                AssuranceStage::Transfer,
                AssuranceState::Verified,
            ),
            failed,
        ];
        let observation = observe(&server, None, &assurance, now);
        assert_eq!(observation.client.status(), Status::ClientFailed);
        let page = status_badge(Some(&observation), Locale::En).into_string();
        assert!(page.contains("1/2 verified"));
        assert!(page.contains("1 failed"));
        assert!(page.contains("failed: hysteria2"));
        assert!(page.contains("verified: vless+reality"));
        assert!(!page.contains("failed: vless+reality"));
        assert!(page.contains(&format_msk_iso(now)));
    }
}
