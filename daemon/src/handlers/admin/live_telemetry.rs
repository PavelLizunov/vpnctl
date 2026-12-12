use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use maud::{Markup, html};
use vpnctl_core::{Server, UserId};

use super::helpers::format_msk_iso;
use crate::i18n::{Locale, tr};
use crate::snapshot_cache::{
    ObservationStatus, ServerSnapshot, SnapshotCache, TelemetryFailure, connection_user,
};

#[derive(Clone)]
pub(super) struct NodeTelemetry {
    pub snapshot: Option<Arc<ServerSnapshot>>,
    pub clash: Option<ObservationStatus>,
    pub stats: Option<ObservationStatus>,
    other_kernels: bool,
}

impl NodeTelemetry {
    pub(super) fn read(cache: &SnapshotCache, server: &Server, vpn_exit: bool) -> Self {
        let other_kernels = server.kernels.iter().any(|kernel| kernel.0 != "sing-box");
        if !vpn_exit || !server.kernels.iter().any(|kernel| kernel.0 == "sing-box") {
            return Self {
                snapshot: None,
                clash: None,
                stats: None,
                other_kernels,
            };
        }
        let (snapshot, clash, stats) = cache.observations(&server.id);
        Self {
            snapshot,
            clash: Some(clash),
            stats: Some(stats),
            other_kernels,
        }
    }

    pub(super) fn count(&self) -> Option<usize> {
        self.snapshot.as_ref().map(|s| s.snapshot.connections.len())
    }

    pub(super) fn cell(&self, lang: Locale) -> Markup {
        html! {
            @if let Some(count) = self.count() { b { (count) } }
            @else { span.ed-grid__mut { (observation_label(self.clash, lang)) } }
            @if self.clash.is_some() && self.other_kernels {
                small.ed-grid__mut { " · " (tr(lang, "sing-box only", "только sing-box")) }
            }
        }
    }
}

pub(super) fn observation_label(status: Option<ObservationStatus>, lang: Locale) -> &'static str {
    match status {
        None => tr(lang, "Not collected", "Не собирается"),
        Some(ObservationStatus::Waiting) => {
            tr(lang, "Awaiting first sample", "Ожидаем первый замер")
        }
        Some(ObservationStatus::Fresh(_)) => tr(lang, "Fresh", "Свежий замер"),
        Some(ObservationStatus::Stale(_)) => tr(lang, "Stale", "Замер устарел"),
        Some(ObservationStatus::Failed(failure, _)) => match failure {
            TelemetryFailure::Configuration => tr(
                lang,
                "SSH route or key unavailable",
                "Недоступен маршрут или ключ SSH",
            ),
            TelemetryFailure::Ssh => tr(
                lang,
                "SSH or remote read failed",
                "Ошибка SSH или чтения на узле",
            ),
            TelemetryFailure::InvalidSnapshot => {
                tr(lang, "Invalid Clash response", "Некорректный ответ Clash")
            }
            TelemetryFailure::ReadStats => tr(lang, "Stats read failed", "Ошибка чтения Stats"),
            TelemetryFailure::StoreStats => tr(
                lang,
                "Could not save byte counters",
                "Ошибка записи счётчиков байтов",
            ),
        },
    }
}

pub(super) fn source_status(status: Option<ObservationStatus>, lang: Locale) -> Markup {
    let stamp = match status {
        Some(
            ObservationStatus::Fresh(at)
            | ObservationStatus::Stale(at)
            | ObservationStatus::Failed(_, at),
        ) => Some(at),
        _ => None,
    };
    html! {
        (observation_label(status, lang))
        @if let Some(at) = stamp {
            " · " time datetime=(at.to_rfc3339()) { (format_msk_iso(at)) }
        }
    }
}

pub(super) fn flow_total<'a>(
    nodes: impl IntoIterator<Item = &'a NodeTelemetry>,
    lang: Locale,
) -> Markup {
    let (sum, fresh, eligible, outside) = nodes.into_iter().fold(
        (0usize, 0, 0, 0),
        |(sum, fresh, eligible, outside), node| match (node.count(), node.clash.is_some()) {
            (Some(count), _) => (sum.saturating_add(count), fresh + 1, eligible + 1, outside),
            (None, true) => (sum, fresh, eligible + 1, outside),
            (None, false) => (sum, fresh, eligible, outside + 1),
        },
    );
    html! {
        span data-live-flows data-fresh-nodes=(fresh) data-total-nodes=(eligible) {
            @if fresh > 0 { b { (sum) } " " (crate::i18n::noun_for(lang, sum as u64, "observed sing-box flow", "observed sing-box flows", "поток sing-box", "потока sing-box", "потоков sing-box")) }
            @else if eligible > 0 { (tr(lang, "No fresh sing-box snapshots", "Нет свежих снимков sing-box")) }
            @else { (observation_label(None, lang)) }
            @if eligible > 0 { " · " (fresh) "/" (eligible) " " (tr(lang, "eligible nodes", "узлов с опросом Clash")) }
            @if outside > 0 { " · " (outside) " " (tr(lang, "outside Clash coverage", "вне покрытия Clash")) }
        }
    }
}

#[derive(Default)]
pub(super) struct Presence {
    per_user: HashMap<String, BTreeMap<String, usize>>,
    fresh: usize,
    eligible: usize,
    has_unattributed_flows: bool,
}

impl Presence {
    pub(super) fn collect<'a>(
        cache: &SnapshotCache,
        servers: impl IntoIterator<Item = &'a Server>,
    ) -> Self {
        let mut result = Self::default();
        for server in servers
            .into_iter()
            .filter(|s| s.kernels.iter().any(|k| k.0 == "sing-box"))
        {
            result.eligible += 1;
            let Some(snapshot) = cache.get_live(&server.id) else {
                continue;
            };
            result.fresh += 1;
            for flow in &snapshot.snapshot.connections {
                if let Some(user) = connection_user(flow) {
                    *result
                        .per_user
                        .entry(user.to_owned())
                        .or_default()
                        .entry(server.id.0.clone())
                        .or_default() += 1;
                } else {
                    result.has_unattributed_flows = true;
                }
            }
        }
        result
    }

    pub(super) fn nodes(&self, user: &UserId) -> impl Iterator<Item = &str> {
        self.per_user
            .get(&user.0)
            .into_iter()
            .flat_map(|counts| counts.keys().map(String::as_str))
    }

    pub(super) fn count(&self, user: &UserId) -> usize {
        self.per_user
            .get(&user.0)
            .map_or(0, |counts| counts.values().sum())
    }

    pub(super) fn coverage(&self, lang: Locale) -> String {
        let hint = tr(
            lang,
            "Fresh Clash snapshots on sing-box nodes",
            "Свежие снимки Clash на узлах sing-box",
        );
        let scope = format!("{hint} · {}/{}", self.fresh, self.eligible);
        if self.has_unattributed_flows {
            let note = tr(
                lang,
                "Some flows have no known user",
                "У части потоков пользователь не определён",
            );
            format!("{scope} · {note}")
        } else {
            scope
        }
    }

    pub(super) fn badge(&self, user: &UserId, lang: Locale) -> Markup {
        let count = self.count(user);
        html! {
            @if count > 0 {
                span.ed-stat.ed-stat--active title=(self.coverage(lang)) {
                    (super::icons::icon("circle"))
                    (tr(lang, "online", "онлайн")) " · " (count) " "
                    (crate::i18n::noun_for(lang, count as u64, "sing-box flow", "sing-box flows", "поток sing-box", "потока sing-box", "потоков sing-box"))
                }
            } @else {
                span.ed-stat.ed-stat--unknown title=(self.coverage(lang)) {
                    @if self.fresh > 0 {
                        (tr(lang, "No user flows observed in sing-box", "Потоки пользователя в sing-box не замечены"))
                    } @else if self.eligible > 0 {
                        (tr(lang, "No fresh sing-box data", "Нет свежих данных sing-box"))
                    } @else {
                        (observation_label(None, lang))
                    }
                }
            }
        }
    }
}
