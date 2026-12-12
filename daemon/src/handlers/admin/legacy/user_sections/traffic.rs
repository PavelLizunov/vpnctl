use std::collections::{BTreeMap, BTreeSet};

use crate::handlers::admin::icons::icon;
use chrono::{Datelike, Utc};
use maud::{Markup, html};

use crate::AppState;
use crate::handlers::admin::helpers::{
    display_tz, humanize_bytes, operator_server_identity, operator_server_option_label,
};
use crate::handlers::admin::legacy::server_detail::status_tile;
use crate::handlers::admin::live_telemetry::Presence;
use crate::handlers::admin::traffic::{ChargedTotal, TrafficBytes, aggregate_user_traffic};
use crate::http_util::path_segment_encode;
use crate::i18n::{K, Locale, t, tr};
use vpnctl_core::ServerId;

#[derive(Clone, Copy, Debug)]
pub(in crate::handlers::admin::legacy) struct VpnSparklineWindow {
    pub(in crate::handlers::admin::legacy) slug: &'static str,
    pub(in crate::handlers::admin::legacy) label_en: &'static str,
    pub(in crate::handlers::admin::legacy) label_ru: &'static str,
    pub(in crate::handlers::admin::legacy) cells: u32,
    pub(in crate::handlers::admin::legacy) bucket_hours: u32,
    pub(in crate::handlers::admin::legacy) per_bucket_en: &'static str,
    pub(in crate::handlers::admin::legacy) per_bucket_ru: &'static str,
}

pub(in crate::handlers::admin::legacy) const VPN_SPARKLINE_WINDOWS: &[VpnSparklineWindow] = &[
    VpnSparklineWindow {
        slug: "24h",
        label_en: "24h",
        label_ru: "24ч",
        cells: 24,
        bucket_hours: 1,
        per_bucket_en: "per hour",
        per_bucket_ru: "в час",
    },
    VpnSparklineWindow {
        slug: "7d",
        label_en: "7 days",
        label_ru: "7 дней",
        cells: 7,
        bucket_hours: 24,
        per_bucket_en: "per day",
        per_bucket_ru: "в сутки",
    },
    VpnSparklineWindow {
        slug: "30d",
        label_en: "30 days",
        label_ru: "30 дней",
        cells: 30,
        bucket_hours: 24,
        per_bucket_en: "per day",
        per_bucket_ru: "в сутки",
    },
    VpnSparklineWindow {
        slug: "all",
        label_en: "all",
        label_ru: "всё",
        cells: 30,
        bucket_hours: 24 * 30,
        per_bucket_en: "per month",
        per_bucket_ru: "в месяц",
    },
];

pub(in crate::handlers::admin::legacy) fn pick_vpn_sparkline_window(
    slug: Option<&str>,
) -> VpnSparklineWindow {
    let s = slug.unwrap_or("24h");
    VPN_SPARKLINE_WINDOWS
        .iter()
        .find(|w| w.slug == s)
        .copied()
        .unwrap_or(VPN_SPARKLINE_WINDOWS[0])
}

/// SQL selects the rolling window. The chart bins every selected sample, even
/// when the page's rendering clock has advanced slightly past the query clock.
#[derive(Clone, Copy, Debug)]
struct VpnChartWindow {
    cells: usize,
    bucket_hours: u32,
    start: i64,
}

impl VpnChartWindow {
    fn bucket_seconds(self) -> i64 {
        i64::from(self.bucket_hours) * 3600
    }

    fn bucket_index(self, ts: i64) -> usize {
        let elapsed = ts.saturating_sub(self.start).max(0);
        ((elapsed / self.bucket_seconds()) as usize).min(self.cells - 1)
    }

    fn bucket_start(self, index: usize) -> i64 {
        self.start + index as i64 * self.bucket_seconds()
    }
}

fn vpn_chart_window_at(
    window: VpnSparklineWindow,
    rows: &[vpnctl_inventory::VpnStatsRow],
    now: i64,
) -> VpnChartWindow {
    let mut cells = window.cells;
    let mut bucket_hours = window.bucket_hours;
    if window.slug == "all" {
        let oldest = rows
            .iter()
            .filter(|row| TrafficBytes::from_row(row).is_some())
            .map(|row| row.ts.timestamp())
            .min()
            .unwrap_or(now);
        let span_seconds = (now - oldest).max(1) as u64;
        let span_buckets = span_seconds.div_ceil(u64::from(bucket_hours) * 3600);
        let bucket_multiple = span_buckets.div_ceil(u64::from(cells)) as u32;
        bucket_hours *= bucket_multiple;
        cells = span_seconds.div_ceil(u64::from(bucket_hours) * 3600) as u32;
    }
    VpnChartWindow {
        cells: cells as usize,
        bucket_hours,
        start: now - i64::from(cells) * i64::from(bucket_hours) * 3600,
    }
}

fn nice_byte_ceiling(n: u64) -> u64 {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;
    const TIB: u64 = 1024 * GIB;
    let units = [
        KIB,
        2 * KIB,
        5 * KIB,
        10 * KIB,
        20 * KIB,
        50 * KIB,
        100 * KIB,
        200 * KIB,
        500 * KIB,
        MIB,
        2 * MIB,
        5 * MIB,
        10 * MIB,
        20 * MIB,
        50 * MIB,
        100 * MIB,
        200 * MIB,
        500 * MIB,
        GIB,
        2 * GIB,
        5 * GIB,
        10 * GIB,
        20 * GIB,
        50 * GIB,
        100 * GIB,
        200 * GIB,
        500 * GIB,
        TIB,
        2 * TIB,
        5 * TIB,
        10 * TIB,
    ];
    for &u in &units {
        if u >= n.max(1) {
            return u;
        }
    }
    n
}

fn x_axis_tick_label(timestamp: i64, bucket_hours: u32) -> String {
    let Some(t) = chrono::DateTime::from_timestamp(timestamp, 0) else {
        return "—".to_owned();
    };
    let fmt = if bucket_hours == 1 {
        "%H:%M"
    } else if bucket_hours == 24 {
        "%d.%m"
    } else {
        "%m.%y"
    };
    t.with_timezone(&display_tz()).format(fmt).to_string()
}

fn vpn_traffic_cells(
    rows: &[vpnctl_inventory::VpnStatsRow],
    chart: VpnChartWindow,
) -> Vec<Option<TrafficBytes>> {
    let mut cells = vec![None::<TrafficBytes>; chart.cells];
    for row in rows {
        if let Some(bytes) = TrafficBytes::from_row(row) {
            cells[chart.bucket_index(row.ts.timestamp())]
                .get_or_insert_default()
                .add(bytes);
        }
    }
    cells
}

fn traffic_trend(cells: &[Option<TrafficBytes>], max: u64, lang: Locale) -> Markup {
    let stride = 1156.0 / cells.len() as f64;
    let x = |index: usize| 2.0 + (index as f64 + 0.5) * stride;
    let y = |bytes: TrafficBytes| 58.0 - bytes.total() as f64 / max.max(1) as f64 * 56.0;
    html! {
        svg width="1160" height="60" viewBox="0 0 1160 60" role="img"
            aria-label=(tr(lang, "Traffic trend. Gaps mark intervals without byte samples.", "Динамика трафика. Пропуски означают отсутствие измерений трафика."))
            style="display: block; width: 100%; height: auto; margin: 8px 0;" {
            @for (index, cell) in cells.iter().enumerate() {
                @if let Some(bytes) = cell {
                    @if let Some(previous) = index.checked_sub(1).and_then(|i| cells[i]) {
                        line x1=(x(index - 1)) y1=(y(previous)) x2=(x(index)) y2=(y(*bytes))
                             stroke="var(--acc)" stroke-width="1.5" {}
                    }
                    circle cx=(x(index)) cy=(y(*bytes)) r="2" fill="var(--acc)" {}
                }
            }
        }
    }
}

fn vpn_traffic_chart(
    samples: &[Option<TrafficBytes>],
    chart: VpnChartWindow,
    window: VpnSparklineWindow,
    lang: Locale,
) -> Markup {
    let interval = if window.slug == "all" {
        format!(
            "{} {} {}",
            tr(lang, "per", "за"),
            chart.bucket_hours / 24,
            tr(lang, "days", "дн.")
        )
    } else {
        tr(lang, window.per_bucket_en, window.per_bucket_ru).to_owned()
    };
    let cells = chart.cells;
    let raw_max = samples
        .iter()
        .flatten()
        .map(|bytes| bytes.total())
        .max()
        .unwrap_or(0);
    let total_window = samples
        .iter()
        .flatten()
        .fold(0u64, |total, bytes| total.saturating_add(bytes.total()));
    let y_max = nice_byte_ceiling(raw_max);
    let vb_w = 720;
    let vb_h = 240;
    let pad_l = 64;
    let pad_r = 16;
    let pad_t = 12;
    let pad_b = 44;
    let plot_w = (vb_w - pad_l - pad_r) as f64;
    let plot_h = (vb_h - pad_t - pad_b) as f64;
    let n_ticks_y: usize = 4;
    let bar_slot = plot_w / cells as f64;
    let bar_gap = if cells > 14 { 2.0 } else { 4.0 };
    let bar_w = (bar_slot - bar_gap).max(2.0);
    let mut svg_inner = String::new();
    for t in 0..=n_ticks_y {
        let frac = t as f64 / n_ticks_y as f64;
        let val = ((y_max as f64) * frac) as u64;
        let y = pad_t as f64 + plot_h - frac * plot_h;
        svg_inner.push_str(&format!(
            r#"<line x1="{x1}" y1="{y:.1}" x2="{x2}" y2="{y:.1}" stroke="var(--rule)" stroke-width="0.5"/>"#,
            x1 = pad_l,
            x2 = vb_w - pad_r,
        ));
        svg_inner.push_str(&format!(
            r#"<text x="{x:.1}" y="{ty:.1}" text-anchor="end" font-family="var(--mono)" font-size="10" fill="var(--mute)">{label}</text>"#,
            x = pad_l as f64 - 6.0,
            ty = y + 3.0,
            label = if val == 0 {
                "0".to_string()
            } else {
                humanize_bytes(val)
            },
        ));
    }
    svg_inner.push_str(&format!(
        r#"<line x1="{x1}" y1="{y:.1}" x2="{x2}" y2="{y:.1}" stroke="var(--ink)" stroke-width="0.8"/>"#,
        x1 = pad_l,
        x2 = vb_w - pad_r,
        y = pad_t as f64 + plot_h,
    ));
    for (i, sample) in samples.iter().enumerate() {
        let x_left = pad_l as f64 + i as f64 * bar_slot + bar_gap / 2.0;
        let bucket_start = chart.bucket_start(i);
        let label = x_axis_tick_label(bucket_start, chart.bucket_hours);
        let (kind, tooltip) = match sample {
            Some(bytes) => (
                if bytes.total() > 0 {
                    "measured"
                } else {
                    "zero"
                },
                format!(
                    "{label}\n↓ {} {}\n↑ {} {}\n{} {}",
                    tr(lang, "download", "получено"),
                    humanize_bytes(bytes.download),
                    tr(lang, "upload", "отправлено"),
                    humanize_bytes(bytes.upload),
                    tr(lang, "total", "всего"),
                    humanize_bytes(bytes.total()),
                ),
            ),
            None => (
                "missing",
                format!(
                    "{label}\n{}",
                    tr(lang, "No traffic samples", "Нет измерений трафика")
                ),
            ),
        };
        svg_inner.push_str(&format!(
            r#"<g data-sample="{kind}"><title>{tooltip}</title><rect x="{x_left:.1}" y="{pad_t}" width="{bar_w:.1}" height="{plot_h:.1}" fill="transparent"/>"#,
        ));
        let baseline = pad_t as f64 + plot_h - 1.5;
        match sample {
            Some(bytes) if bytes.total() == 0 => svg_inner.push_str(&format!(
                r#"<circle cx="{:.1}" cy="{baseline:.1}" r="2" fill="var(--acc)"/>"#,
                x_left + bar_w / 2.0,
            )),
            None => svg_inner.push_str(&format!(
                r#"<line x1="{x_left:.1}" x2="{:.1}" y1="{baseline:.1}" y2="{baseline:.1}" stroke="var(--mute)" stroke-dasharray="2 2"/>"#,
                x_left + bar_w,
            )),
            Some(bytes) => {
                let up_h = (bytes.upload as f64 / y_max as f64) * plot_h;
                let dn_h = (bytes.download as f64 / y_max as f64) * plot_h;
                let up_y = pad_t as f64 + plot_h - up_h;
                let dn_y = up_y - dn_h;
                if bytes.upload > 0 {
                    svg_inner.push_str(&format!(
                        r#"<rect x="{x_left:.1}" y="{up_y:.1}" width="{bar_w:.1}" height="{:.1}" fill="var(--soft)"/>"#,
                        up_h.max(0.8),
                    ));
                }
                if bytes.download > 0 {
                    svg_inner.push_str(&format!(
                        r#"<rect x="{x_left:.1}" y="{dn_y:.1}" width="{bar_w:.1}" height="{:.1}" fill="var(--acc)"/>"#,
                        dn_h.max(0.8),
                    ));
                }
            }
        }
        svg_inner.push_str("</g>");
    }
    let tick_every = match cells {
        0..=8 => 1,
        9..=16 => 2,
        17..=32 => 5,
        _ => 6,
    };
    for i in 0..cells {
        if i % tick_every != 0 && i != cells - 1 {
            continue;
        }
        let x_center = pad_l as f64 + i as f64 * bar_slot + bar_slot / 2.0;
        let bucket_start = chart.bucket_start(i);
        let label = x_axis_tick_label(bucket_start, chart.bucket_hours);
        svg_inner.push_str(&format!(
            r#"<text x="{x:.1}" y="{y}" text-anchor="middle" font-family="var(--mono)" font-size="10" fill="var(--mute)">{label}</text>"#,
            x = x_center,
            y = vb_h - pad_b + 18,
        ));
    }
    let svg = format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {vb_w} {vb_h}" preserveAspectRatio="xMidYMid meet" role="img" aria-label="{label}" style="display: block; width: 100%; max-width: 720px; height: auto;">{svg_inner}</svg>"#,
        label = tr(
            lang,
            "Measured VPN traffic chart",
            "График измеренного VPN-трафика"
        ),
    );
    html! {
        div style="margin: 12px 0; padding: 12px 14px; background: var(--paper); border: 1px solid var(--rule);" {
            (maud::PreEscaped(svg))
            div style="display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 12px; font-family: var(--mono); font-size: 11px; color: var(--mute); margin-top: 4px; padding: 0 4px;" {
                span {
                    span style="display: inline-block; width: 10px; height: 10px; background: var(--acc); vertical-align: middle; margin-right: 4px;" {}
                    (tr(lang, "download", "загрузка"))
                    "  ·  "
                    span style="display: inline-block; width: 10px; height: 10px; background: var(--soft); vertical-align: middle; margin-right: 4px;" {}
                    (tr(lang, "upload", "отправка"))
                    " · " (tr(lang, "● 0 B recorded", "● записано 0 Б"))
                    " · " (tr(lang, "╌ no sample", "╌ нет измерений"))
                }
                span {
                    (tr(lang, "max ", "макс "))
                    b style="color: var(--ink);" { (humanize_bytes(raw_max)) }
                    " " (interval) "  ·  "
                    (tr(lang, "total ", "всего "))
                    b style="color: var(--ink);" { (humanize_bytes(total_window)) }
                }
            }
        }
    }
}

pub(in crate::handlers::admin::legacy) fn window_picker_section(
    base_url: &str,
    active_slug: &str,
    lang: Locale,
) -> Markup {
    html! {
        div id="timeframe" style="margin: 20px 0 6px; padding: 10px 14px; border: 1px solid var(--rule); background: var(--paper); display: flex; flex-wrap: wrap; gap: 18px; align-items: baseline;" {
            span style="font-family: var(--mono); font-size: 11px; color: var(--mute); text-transform: uppercase; letter-spacing: 0.14em;" {
                (tr(lang, "Window", "Окно"))
            }
            div style="display: flex; gap: 14px; font-family: var(--mono); font-size: 13px;" {
                @for w in VPN_SPARKLINE_WINDOWS {
                    @let label = match lang {
                        Locale::En => w.label_en,
                        Locale::Ru => w.label_ru,
                    };
                    @if w.slug == active_slug {
                        span style="font-weight: 600; color: var(--ink); border-bottom: 1.5px solid var(--ink); padding-bottom: 1px;" {
                            (label)
                        }
                    } @else {
                        a href=(format!("{base_url}?vpn_window={}#timeframe", w.slug))
                          style="color: var(--mute); text-decoration: none; border-bottom: 1px dotted var(--mute); padding-bottom: 1px;" {
                            (label)
                        }
                    }
                }
            }
            span style="font-family: var(--serif); font-style: italic; color: var(--mute); font-size: 11px; margin-left: auto;" {
                (tr(
                    lang,
                    "Period for traffic statistics.",
                    "Период для статистики трафика.",
                ))
            }
        }
    }
}

pub(crate) const DEFAULT_TRAFFIC_THRESHOLD_PCT: u8 = 80;

fn fmt_traffic_progress(used: u64, limit: u64) -> String {
    let pct = if limit == 0 {
        0
    } else {
        ((used as u128 * 100) / limit as u128).min(999) as u32
    };
    format!(
        "{used} / {limit} ({pct}%)",
        used = humanize_bytes(used),
        limit = humanize_bytes(limit),
    )
}

/// Render GiB with enough decimal places to round-trip sub-GiB caps.
/// A one-decimal field turned a 50 MiB cap into `0.0`, so saving the unchanged
/// form silently cleared it.
fn format_limit_gib(bytes: u64) -> String {
    let mut text = format!("{:.9}", bytes as f64 / 1_073_741_824.0);
    while text.ends_with('0') {
        text.pop();
    }
    if text.ends_with('.') {
        text.push('0');
    }
    text
}

fn project_month_end(used: u64) -> Option<u64> {
    if used == 0 {
        return None;
    }
    let now = Utc::now();
    let day = u64::from(now.day()).max(1);
    let days_in_month = u64::from(days_in_month(now.year(), now.month()));
    let projected = (u128::from(used) * u128::from(days_in_month)) / u128::from(day);
    Some(projected.min(u128::from(u64::MAX)) as u64)
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
            if leap { 29 } else { 28 }
        }
        _ => 30,
    }
}

pub(crate) async fn user_traffic_limit_section(
    state: &AppState,
    uid: &vpnctl_core::UserId,
    lang: Locale,
    traffic_filters: Option<(&str, Option<&str>)>,
) -> Markup {
    let return_to = if traffic_filters.is_some() {
        "traffic"
    } else {
        "overview"
    };
    let used = state
        .inv
        .user_traffic_this_month(uid)
        .await
        .map(Some)
        .unwrap_or_else(|e| {
            tracing::warn!(target = "vpnctld::admin", user = %uid, error = %e, "user_traffic_this_month failed");
            None
        });
    let (limit_opt, threshold_opt) = match state.inv.get_user_traffic_limit(uid).await {
        Ok(limit) => limit,
        Err(e) => {
            tracing::warn!(target = "vpnctld::admin", user = %uid, error = %e, "get_user_traffic_limit failed");
            return html! {
                div.ed-rule {}
                div.ed-art-eyebrow { (tr(lang, "Traffic limit · month-to-date", "Лимит трафика · с начала месяца")) }
                p.ed-alert role="alert" {
                    (tr(lang, "Traffic limit unavailable. Reload this page before editing the limit.", "Лимит трафика недоступен. Обнови страницу перед изменением лимита."))
                }
                p {
                    (tr(lang, "Used this month: ", "Использовано в этом месяце: "))
                    @match used {
                        Some(bytes) => (humanize_bytes(bytes)),
                        None => (tr(lang, "unknown", "неизвестно")),
                    }
                }
            };
        }
    };
    let threshold_eff = threshold_opt.unwrap_or(DEFAULT_TRAFFIC_THRESHOLD_PCT);
    html! {
        section id="traffic-limit" {
        div.ed-rule {}
        div.ed-art-eyebrow { (tr(lang, "Traffic limit · month-to-date", "Лимит трафика · с начала месяца")) }
        @match (limit_opt, used) {
            (Some(lim), Some(used)) if lim > 0 => {
                @let pct = ((used as u128 * 100) / lim as u128).min(999) as u32;
                @let over_threshold = pct >= u32::from(threshold_eff);
                @let over_limit = pct >= 100;
                p style="font-family: var(--serif); font-style: italic; font-size: 12px; color: var(--mute); margin: 6px 0 14px;" {
                    (tr(
                        lang,
                        "Recorded bytes from all servers since the start of the UTC month, with each server’s multiplier. Alert threshold ",
                        "Учтённый трафик по всем серверам с начала месяца по UTC, с учётом коэффициентов. Порог оповещения ",
                    ))
                    span.ed-mono { (threshold_eff) "%" } "."
                }
                div style="font-family: var(--mono); font-size: 13px; margin: 0 0 8px;" {
                    (fmt_traffic_progress(used, lim))
                    @if over_limit {
                        " · "
                        span style="color: var(--acc); font-weight: 600;" { (tr(lang, "OVER LIMIT", "СВЕРХ ЛИМИТА")) }
                    } @else if over_threshold {
                        " · "
                        span style="color: var(--acc);" { (tr(lang, "near limit", "у лимита")) }
                    }
                }
                @let bar_pct = pct.min(100);
                @let bar_fill = if over_threshold { "var(--acc)" } else { "var(--ink)" };
                @let _ = over_limit;
                div style="height: 8px; background: var(--rule); margin-bottom: 16px; overflow: hidden;" {
                    div style=(format!("height: 100%; width: {bar_pct}%; background: {bar_fill};")) {}
                }
                @if let Some(projected) = project_month_end(used) {
                    @let proj_pct = ((projected as u128 * 100) / lim as u128).min(999) as u32;
                    @let proj_over = proj_pct >= 100;
                    p style="font-family: var(--mono); font-size: 12px; margin: 0 0 14px; color: var(--mute);" {
                        (tr(lang, "projected ", "прогноз "))
                        span style=(if proj_over { "color: var(--acc); font-weight: 600;" } else { "color: var(--ink);" }) {
                            (humanize_bytes(projected))
                        }
                        (tr(lang, " by month-end (", " к концу месяца ("))
                        (proj_pct) (tr(lang, "% of cap)", "% лимита)"))
                        @if proj_over {
                            " · "
                            (tr(lang, "on track to exceed the cap", "по тренду превысит лимит"))
                        }
                    }
                }
                p style="font-family: var(--mono); font-size: 12px; margin: 0 0 14px; color: var(--mute);" {
                    @if over_limit {
                        (tr(lang, "over the cap by ", "сверх лимита на "))
                        b style="color: var(--acc);" { (humanize_bytes(used.saturating_sub(lim))) }
                    } @else {
                        (tr(lang, "remaining this month: ", "остаток за месяц: "))
                        b style="color: var(--ink);" { (humanize_bytes(lim.saturating_sub(used))) }
                    }
                    " · " (tr(lang, "calendar-month cap", "лимит календарного месяца"))
                }
            }
            (limit, None) => {
                p role="status" {
                    (tr(lang, "Used this month: unknown. Reload to retry.", "Использовано в этом месяце: неизвестно. Обнови страницу для повторной проверки."))
                    @if let Some(lim) = limit {
                        " " (tr(lang, "Monthly cap: ", "Месячный лимит: ")) (humanize_bytes(lim))
                    }
                }
            }
            (_, Some(used)) => {
                p style="font-family: var(--serif); font-style: italic; font-size: 12px; color: var(--mute); margin: 6px 0 14px;" {
                    (tr(lang, "Recorded usage this month (UTC) ", "Учтённый расход за месяц (UTC) "))
                    span.ed-mono { (humanize_bytes(used)) }
                    (tr(lang, " — no monthly cap configured. Set one below to get the ", " — месячный лимит не задан. Задай ниже, чтобы получать "))
                    span.ed-mono { (DEFAULT_TRAFFIC_THRESHOLD_PCT) "%-" (tr(lang, "of-limit alert", "от-лимита алерт")) }
                    (tr(lang, " on the dashboard.", " на дашборде."))
                }
            }
        }

        details.ed-traffic-disclosure open[return_to == "overview"] {
            summary { (tr(lang, "Edit monthly limit and alert", "Изменить лимит и порог оповещения")) }
            form method="post"
                 action=(format!("/admin/users/{}/traffic-limit", path_segment_encode(&uid.0)))
                 style="display: flex; gap: 10px; align-items: baseline; flex-wrap: wrap; padding: 10px 12px; background: var(--paper); border: 1px solid var(--rule);" {
                input type="hidden" name="limit_loaded" value="1";
                input type="hidden" name="return_to" value=(return_to);
                @if let Some((window, selected_node)) = traffic_filters {
                    input type="hidden" name="vpn_window" value=(pick_vpn_sparkline_window(Some(window)).slug);
                    @if let Some(node) = selected_node {
                        input type="hidden" name="vpn_server" value=(node);
                    }
                }
                label for="user-limit-gib" style="font-family: var(--mono); font-size: 11px; color: var(--mute); letter-spacing: 0.14em; text-transform: uppercase;" {
                    (tr(lang, "limit", "лимит"))
                }
                @let limit_gib_value = limit_opt.map(format_limit_gib).unwrap_or_default();
                @let limit_bytes_value = limit_opt.map(|bytes| bytes.to_string()).unwrap_or_default();
                input type="hidden" name="limit_gib_loaded" value=(limit_gib_value);
                input type="hidden" name="limit_bytes_loaded" value=(limit_bytes_value);
                input id="user-limit-gib" type="number" name="limit_gib" step="any" min="0" max="100000"
                      value=(limit_gib_value)
                      placeholder=(tr(lang, "no cap", "нет лимита"))
                      title=(tr(
                          lang,
                          "Monthly cap in GiB (upload + download summed). 0 / empty = no cap. Resets on the first of each month.",
                          "Месячный лимит в GiB (upload + download суммой). 0 / пусто = без лимита. Сбрасывается первого числа месяца.",
                      ))
                      style="max-width: 130px; padding: 4px 8px; border: 1px solid var(--rule-s); background: var(--paper); font-family: var(--mono); font-size: 12px; color: var(--ink);";
                span style="font-family: var(--mono); font-size: 11px; color: var(--mute);" { (tr(lang, "GiB / month", "GiB / месяц")) }
                label for="user-limit-threshold" style="font-family: var(--mono); font-size: 11px; color: var(--mute); letter-spacing: 0.14em; text-transform: uppercase; margin-left: 8px;" {
                    (tr(lang, "alert at", "алерт при"))
                }
                input id="user-limit-threshold" type="number" name="threshold_pct" step="1" min="1" max="100"
                      value=(threshold_eff)
                      title=(tr(
                          lang,
                          "Fire a dashboard alert (and Telegram if configured) when used / cap >= this percent. Default 80%.",
                          "Поднять алерт на дашборде (и в Telegram, если настроен), когда израсходовано ≥ этого процента лимита. По умолчанию 80%.",
                      ))
                      style="max-width: 56px; padding: 4px 8px; border: 1px solid var(--rule-s); background: var(--paper); font-family: var(--mono); font-size: 12px; color: var(--ink);";
                span style="font-family: var(--mono); font-size: 11px; color: var(--mute);" { "%" }
                button type="submit"
                       title=(tr(
                           lang,
                           "Set both fields. 0 GiB = clear the limit (no cap).",
                           "Сохраняет оба поля. 0 GiB = снять лимит.",
                       ))
                       style="padding: 4px 12px; border: 1px solid var(--ink); background: var(--ink); color: var(--paper); font-family: var(--mono); font-size: 11px; cursor: pointer; margin-left: auto;" {
                    (icon("save")) (t(lang, K::BtnSave))
                }
            }
        }
        }
    }
}

fn user_traffic_href(uid: &str, slug: &str, server: Option<&str>) -> String {
    let mut href = format!(
        "/admin/users/{}/traffic?vpn_window={slug}",
        path_segment_encode(uid)
    );
    if let Some(server) = server {
        href.push_str("&vpn_server=");
        href.push_str(&path_segment_encode(server));
    }
    href.push_str("#timeframe");
    href
}

fn user_traffic_controls(
    uid: &str,
    active_slug: &str,
    selected_server: Option<&str>,
    servers: &[(String, String)],
    lang: Locale,
) -> Markup {
    let base = format!("/admin/users/{}/traffic", path_segment_encode(uid));
    html! {
        div id="timeframe" style="margin: 20px 0 6px; padding: 10px 14px; border: 1px solid var(--rule); background: var(--paper); display: flex; flex-wrap: wrap; gap: 18px; align-items: baseline;" {
            span style="font-family: var(--mono); font-size: 11px; color: var(--mute); text-transform: uppercase; letter-spacing: 0.14em;" {
                (tr(lang, "Window", "Окно"))
            }
            div style="display: flex; gap: 14px; font-family: var(--mono); font-size: 13px;" {
                @for w in VPN_SPARKLINE_WINDOWS {
                    @let label = match lang {
                        Locale::En => w.label_en,
                        Locale::Ru => w.label_ru,
                    };
                    @if w.slug == active_slug {
                        span style="font-weight: 600; color: var(--ink); border-bottom: 1.5px solid var(--ink); padding-bottom: 1px;" {
                            (label)
                        }
                    } @else {
                        a href=(user_traffic_href(uid, w.slug, selected_server))
                          style="color: var(--mute); text-decoration: none; border-bottom: 1px dotted var(--mute); padding-bottom: 1px;" {
                            (label)
                        }
                    }
                }
            }
        }
        form method="get" action=(base)
             style="display: flex; flex-wrap: wrap; gap: 12px; align-items: end; margin: 0 0 16px; padding: 10px 14px; border: 1px solid var(--rule); border-top: 0; background: var(--paper);" {
            input type="hidden" name="vpn_window" value=(active_slug);
            label style="display: grid; gap: 4px; font-family: var(--mono); font-size: 10px; color: var(--mute); letter-spacing: 0.10em; text-transform: uppercase;" {
                (tr(lang, "Server", "Сервер"))
                select name="vpn_server" style="min-width: 180px; padding: 4px 8px; border: 1px solid var(--rule-s); background: var(--paper); color: var(--ink); font-family: var(--mono); font-size: 12px;" {
                    option value="" selected[selected_server.is_none()] { (tr(lang, "All servers", "Все серверы")) }
                    @for (sid, label) in servers {
                        option value=(sid.as_str()) selected[selected_server == Some(sid.as_str())] { (label) }
                    }
                }
            }
            button type="submit"
                   style="padding: 4px 12px; border: 1px solid var(--ink); background: var(--ink); color: var(--paper); font-family: var(--mono); font-size: 11px; cursor: pointer;" {
                (tr(lang, "apply", "применить"))
            }
            @if selected_server.is_some() {
                a href=(user_traffic_href(uid, active_slug, None))
                  style="font-family: var(--mono); font-size: 11px; color: var(--mute); text-decoration: none; border-bottom: 1px dotted var(--mute); padding-bottom: 1px;" {
                    (tr(lang, "Clear server filter", "Сбросить фильтр сервера"))
                }
            }
            span style="font-family: var(--serif); font-style: italic; color: var(--mute); font-size: 11px; margin-left: auto;" {
                (tr(
                    lang,
                    "The chart and byte totals use this rolling period and server filter.",
                    "График и объём трафика учитывают выбранный сервер и период до текущего момента.",
                ))
            }
        }
    }
}

pub(crate) async fn live_vpn_stats_section(
    state: &AppState,
    uid: &vpnctl_core::UserId,
    window_slug: Option<&str>,
    server_slug: Option<&str>,
    fleet_servers: &[vpnctl_core::Server],
    lang: Locale,
) -> Markup {
    let window = pick_vpn_sparkline_window(window_slug);
    let selected_server = server_slug.filter(|value| !value.is_empty());
    let selected_id = selected_server.map(|id| ServerId(id.to_owned()));
    let since_hours = if window.slug == "all" {
        u32::MAX
    } else {
        window.cells * window.bucket_hours
    };
    let (all_rows, load_failed) = match state.inv.recent_vpn_stats_for_user(uid, since_hours).await
    {
        Ok(rows) => (rows, false),
        Err(e) => {
            tracing::warn!(target = "vpnctld::admin", user = %uid, error = %e, "recent_vpn_stats_for_user failed");
            (Vec::new(), true)
        }
    };

    let chart_now = Utc::now().timestamp();
    let (all_servers, coefficients_failed) = match state.inv.list_servers().await {
        Ok(servers) => (servers, false),
        Err(e) => {
            tracing::warn!(target = "vpnctld::admin", user = %uid, error = %e, "list_servers (traffic selector) failed");
            (Vec::new(), true)
        }
    };
    let all_servers: BTreeMap<_, _> = all_servers
        .into_iter()
        .map(|server| (server.id.0.clone(), server))
        .collect();
    let selected_unavailable =
        !coefficients_failed && selected_server.is_some_and(|id| !all_servers.contains_key(id));
    let presence = Presence::collect(
        &state.snapshot_cache,
        fleet_servers
            .iter()
            .filter(|server| selected_server == Some(server.id.0.as_str())),
    );
    let coefficients: BTreeMap<String, f64> = all_servers
        .values()
        .filter(|server| server.usage_coefficient.is_finite())
        .map(|server| (server.id.0.clone(), server.usage_coefficient))
        .collect();
    let mut option_ids: BTreeSet<String> =
        all_rows.iter().map(|row| row.server_id.0.clone()).collect();
    if let Ok(granted) = state.inv.servers_for_user(uid).await {
        option_ids.extend(granted.into_iter().map(|server| server.id.0));
    }
    if let Some(selected) = selected_server {
        option_ids.insert(selected.to_string());
    }
    let fleet: BTreeMap<_, _> = match state.inv.list_fleet_billing().await {
        Ok(items) => items
            .into_iter()
            .map(|item| (item.server_id.0.clone(), item))
            .collect(),
        Err(e) => {
            tracing::warn!(target = "vpnctld::admin", error = %e, "server name lookup for traffic selector failed");
            BTreeMap::new()
        }
    };
    let server_fields = |id: &ServerId| {
        if let Some(item) = fleet.get(&id.0) {
            (
                item.display_name.as_deref(),
                item.address.as_str(),
                item.hoster.as_str(),
            )
        } else if let Some(server) = all_servers.get(&id.0) {
            (None, server.address.as_str(), server.hoster.as_str())
        } else {
            (None, "", "")
        }
    };
    let server_identity = |id: &ServerId| {
        let (name, address, hoster) = server_fields(id);
        operator_server_identity(id, name, address, hoster, lang)
    };
    let mut server_options = Vec::with_capacity(option_ids.len());
    for id in option_ids {
        let id = ServerId(id);
        let (name, address, hoster) = server_fields(&id);
        let mut label = operator_server_option_label(&id, name, address, hoster, lang);
        if let Some(coefficient) = coefficients.get(&id.0)
            && (*coefficient - 1.0).abs() > f64::EPSILON
        {
            label = format!("{label} · ×{coefficient:.2}");
        }
        server_options.push((id.0, label));
    }

    let rows: Vec<vpnctl_inventory::VpnStatsRow> = all_rows
        .into_iter()
        .filter(|row| selected_server.is_none_or(|server| row.server_id.0 == server))
        .collect();
    let chart = vpn_chart_window_at(window, &rows, chart_now);
    let per_server = aggregate_user_traffic(&rows);
    let mut total_bytes = TrafficBytes::default();
    let mut charges = ChargedTotal::default();
    let mut charges_known = !coefficients_failed;
    for (server, summary) in &per_server {
        if let Some(bytes) = summary.bytes {
            total_bytes.add(bytes);
            if let Some(coefficient) = coefficients.get(server) {
                charges.add(bytes.weighted(*coefficient));
            } else {
                charges_known = false;
            }
        }
    }
    let weighted_total = charges_known.then(|| charges.value());
    let peak = per_server
        .values()
        .filter_map(|sample| sample.observed_peak)
        .max();
    let sample_count = rows
        .iter()
        .filter(|row| TrafficBytes::from_row(row).is_some())
        .count();
    let cells = vpn_traffic_cells(&rows, chart);

    let window_label = match lang {
        Locale::En => window.label_en,
        Locale::Ru => window.label_ru,
    };
    html! {
        div.ed-rule {}
        div.ed-art-eyebrow {
            (tr(lang, "Recorded VPN traffic · ", "Учтённый VPN-трафик · "))
            (window_label)
            @if let Some(server) = &selected_id {
                " · " (server_identity(server))
            }
        }
        p style="font-family: var(--serif); font-style: italic; font-size: 12px; color: var(--mute); margin: 6px 0 0;" {
            (tr(
                lang,
                "Measured bytes come from counters that identify this user. Charged bytes apply each server’s usage multiplier.",
                "Измеренные байты берутся из счётчиков, которые определяют этого пользователя. Расход для лимита учитывает коэффициент каждого сервера.",
            ))
        }
        (user_traffic_controls(
            &uid.0,
            window.slug,
            selected_server,
            &server_options,
            lang,
        ))
        @if selected_server.is_some() && !selected_unavailable {
            p {
                (tr(lang, "Current sing-box presence", "Текущая активность sing-box")) " · "
                (presence.badge(uid, lang))
            }
        }
        @if selected_unavailable {
            p role="status" { (tr(lang, "The selected server is unavailable. Select a server or clear the filter.", "Выбранный сервер недоступен. Выберите сервер или сбросьте фильтр.")) }
        } @else if load_failed {
            p style="font-family: var(--serif); font-style: italic; color: var(--mute);" {
                (tr(lang, "(temporarily unavailable — please retry)", "(временно недоступно — повтори попытку)"))
            }
        } @else if per_server.is_empty() {
            p style="font-family: var(--serif); font-style: italic; font-size: 12px; color: var(--mute); margin: 6px 0 14px;" {
                (tr(lang, "No traffic samples for this selection. Choose another period or check the node’s status.", "Для выбранного периода и узла нет измерений. Выберите другой период или проверьте состояние узла.")) " "
                @if let Some(node) = selected_server {
                    a href=(format!("/admin/servers/{}/status", path_segment_encode(node))) {
                        (tr(lang, "Open node status", "Состояние узла"))
                    }
                } @else {
                    a href="/admin/servers" { (tr(lang, "View servers", "К серверам")) }
                }
            }
        } @else {
            div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin: 12px 0 18px;" {
                @let display_bytes = |bytes| (sample_count > 0).then(|| humanize_bytes(bytes)).unwrap_or_else(|| "—".into());
                (status_tile(tr(lang, "uploaded (measured)", "Отправлено"), &display_bytes(total_bytes.upload), "var(--ink)"))
                (status_tile(tr(lang, "downloaded (measured)", "Получено"), &display_bytes(total_bytes.download), "var(--ink)"))
                (status_tile(tr(lang, "total (measured)", "Измеренный трафик"), &display_bytes(total_bytes.total()), "var(--ink)"))
                (status_tile(tr(lang, "charged (weighted)", "В зачёт лимита"), &weighted_total.map(|bytes| display_bytes(bytes as u64)).unwrap_or_else(|| "—".into()), "var(--ink)"))
                (status_tile(tr(lang, "observed peak on one server", "Наблюдавшийся пик на одном сервере"), &peak.map(|count| count.to_string()).unwrap_or_else(|| "—".into()), "var(--ink)"))
            }
            @if sample_count == 0 {
                p { (tr(lang, "No byte samples for this selection.", "Для выбранного периода и серверов нет измерений трафика.")) }
            } @else if weighted_total.is_none() {
                p role="status" style="font-family: var(--serif); font-style: italic; font-size: 12px; color: var(--acc); margin: -4px 0 14px;" {
                    (tr(
                        lang,
                        "Charged totals unavailable: a node usage coefficient could not be read. Measured bytes are unaffected.",
                        "Начисленные итоги недоступны: не удалось прочитать коэффициент узла. Фактические байты показаны без изменений.",
                    ))
                }
            }
            @if let Some(trend_max) = cells.iter().flatten().map(|bytes| bytes.total()).max() {
                div style="margin: 6px 0 18px;" {
                    div style="font-family: var(--mono); font-size: 10px; letter-spacing: 0.14em; text-transform: uppercase; color: var(--mute); margin-bottom: 2px;" {
                        (tr(lang, "traffic trend · ", "тренд трафика · ")) (window_label)
                        @if let Some(server) = &selected_id {
                            " · " (server_identity(server))
                        }
                    }
                    (traffic_trend(&cells, trend_max, lang))
                    div style="font-family: var(--mono); font-size: 10px; color: var(--mute);" {
                        (tr(lang, "max ", "макс ")) (humanize_bytes(trend_max))
                        (tr(lang, " per bucket", " на интервал"))
                    }
                }
            }
            @if !per_server.is_empty() {
                div.ed-traffic-table tabindex="0" role="region" aria-label=(tr(lang, "Traffic by node", "Расход по узлам")) {
                    table style="width: 100%; border-collapse: collapse; font-family: var(--mono); font-size: 11px;" {
                        thead {
                            tr style="border-bottom: 1px solid var(--ink);" {
                                th style="text-align: left; padding: 6px 8px; font-weight: 500; color: var(--mute); letter-spacing: 0.10em; text-transform: uppercase; font-size: 10px;" { (tr(lang, "server", "сервер")) }
                                th title=(tr(
                                    lang,
                                    "Upload attributed to this user by the server’s accounting counters in the selected period.",
                                    "Отправленные данные, которые счётчики сервера отнесли к этому пользователю за выбранный период.",
                                ))
                                   style="text-align: right; padding: 6px 8px; font-weight: 500; color: var(--mute); letter-spacing: 0.10em; text-transform: uppercase; font-size: 10px;" { (tr(lang, "uploaded · measured", "отправлено · измерено")) }
                                th title=(tr(lang, "Download attributed to this user in the same period.", "Полученные данные этого пользователя за тот же период."))
                                   style="text-align: right; padding: 6px 8px; font-weight: 500; color: var(--mute); letter-spacing: 0.10em; text-transform: uppercase; font-size: 10px;" { (tr(lang, "downloaded · measured", "принято · измерено")) }
                                th style="text-align: right; padding: 6px 8px; font-weight: 500; color: var(--mute); letter-spacing: 0.10em; text-transform: uppercase; font-size: 10px;" { (tr(lang, "total · measured", "всего · измерено")) }
                                th title=(tr(
                                    lang,
                                    "Measured traffic for the selected period, multiplied by this node’s usage coefficient. The monthly balance above includes all nodes.",
                                    "Трафик за выбранный период с учётом коэффициента узла. Выше показан расход за календарный месяц по всем узлам.",
                                ))
                                   style="text-align: right; padding: 6px 8px; font-weight: 500; color: var(--mute); letter-spacing: 0.10em; text-transform: uppercase; font-size: 10px;" { (tr(lang, "charged · weighted", "начислено · взвешено")) }
                                th title=(tr(
                                    lang,
                                    "Highest recorded number of simultaneous flows attributed to this user on the server. A dash means there is no positive flow observation in this period.",
                                    "Наибольшее записанное число одновременных потоков пользователя на сервере. Прочерк означает, что за этот период потоки пользователя не зафиксированы.",
                                ))
                                   style="text-align: right; padding: 6px 8px; font-weight: 500; color: var(--mute); letter-spacing: 0.10em; text-transform: uppercase; font-size: 10px;" { (tr(lang, "observed flow peak", "пик потоков")) }
                            }
                        }
                        tbody {
                            @for (server_id, summary) in &per_server {
                                @let display = |value: Option<u64>| value.map(humanize_bytes).unwrap_or_else(|| "—".into());
                                @let weighted = summary.bytes.zip(coefficients.get(server_id))
                                    .map(|(bytes, coefficient)| bytes.weighted(*coefficient) as u64);
                                tr style="border-bottom: 1px dotted var(--rule);" {
                                    td style="padding: 5px 8px; color: var(--ink);" {
                                        a href=(format!("/admin/servers/{}/activity?vpn_window={}#server-traffic", path_segment_encode(server_id), window.slug))
                                          style="color: var(--ink); border-bottom: 1px dotted var(--ink); text-decoration: none;" {
                                            (server_identity(&ServerId(server_id.clone())))
                                        }
                                    }
                                    td style="padding: 5px 8px; text-align: right; color: var(--ink);" { (display(summary.bytes.map(|bytes| bytes.upload))) }
                                    td style="padding: 5px 8px; text-align: right; color: var(--ink);" { (display(summary.bytes.map(|bytes| bytes.download))) }
                                    td style="padding: 5px 8px; text-align: right; color: var(--ink); font-weight: 600;" { (display(summary.bytes.map(TrafficBytes::total))) }
                                    td style="padding: 5px 8px; text-align: right; color: var(--ink);" { (display(weighted)) }
                                    td style="padding: 5px 8px; text-align: right; color: var(--ink);" { (summary.observed_peak.map(|count| count.to_string()).unwrap_or_else(|| "—".into())) }
                                }
                            }
                        }
                    }
                }
            }
            @if sample_count > 0 {
                div id="vpn-traffic" {
                    (vpn_traffic_chart(&cells, chart, window, lang))
                }
                p style="font-family: var(--serif); font-style: italic; font-size: 12px; color: var(--mute); margin-top: 10px;" {
                    (tr(lang, "Aggregated from ", "Записей трафика ")) (sample_count)
                    @if let Locale::En = lang {
                        (if sample_count == 1 { " byte record" } else { " byte records" })
                    }
                    " · "
                    (tr(lang, "Time in MSK. Older data can include UTC daily rollups.", "Время по Москве. История может включать суточные итоги по UTC."))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traffic_window_links_encode_legacy_node_ids() {
        assert_eq!(
            user_traffic_href("u0", "7d", Some("2001:db8::1")),
            "/admin/users/u0/traffic?vpn_window=7d&vpn_server=2001%3Adb8%3A%3A1#timeframe"
        );
    }

    fn row_at(ts: i64, up: u64, down: u64) -> vpnctl_inventory::VpnStatsRow {
        vpnctl_inventory::VpnStatsRow {
            ts: chrono::DateTime::from_timestamp(ts, 0).unwrap_or_else(Utc::now),
            server_id: vpnctl_core::ServerId("s1".into()),
            user_id: None,
            upload_bytes: up,
            download_bytes: down,
            active_connections: 1,
        }
    }

    #[test]
    fn all_window_includes_old_rollups_without_padding_a_short_history() {
        let now = 1_700_000_000;
        let all = pick_vpn_sparkline_window(Some("all"));
        let old = row_at(now - 1500 * 86_400, 100, 200);
        let chart = vpn_chart_window_at(all, std::slice::from_ref(&old), now);
        assert!(chart.cells <= 30 && chart.start <= old.ts.timestamp());
        assert_eq!(
            vpn_traffic_cells(&[old], chart)[0].map(TrafficBytes::total),
            Some(300)
        );

        let new = row_at(now - 3600, 100, 200);
        let chart = vpn_chart_window_at(all, std::slice::from_ref(&new), now);
        assert_eq!(chart.cells, 1);
    }

    #[test]
    fn chart_keeps_query_selected_boundary_rows_and_visually_distinguishes_gaps() {
        let now = 1_700_000_000;
        let mut zero = row_at(now - 10 * 3600, 0, 0);
        zero.active_connections = 0;
        let rows = vec![
            row_at(now - 24 * 3600 - 1, 10, 20), // Query clock slightly precedes the chart clock.
            row_at(now, 3, 4),
            zero,
            row_at(now - 3 * 3600, 0, 0), // Positive Clash flows, no byte sample.
        ];
        let window = pick_vpn_sparkline_window(Some("24h"));
        let chart = vpn_chart_window_at(window, &rows, now);
        let samples = vpn_traffic_cells(&rows, chart);
        assert_eq!(samples.len(), 24);
        assert_eq!(samples[0].map(TrafficBytes::total), Some(30));
        assert_eq!(samples[23].map(TrafficBytes::total), Some(7));
        assert_eq!(samples[14].map(TrafficBytes::total), Some(0));
        assert!(samples[21].is_none());
        let en = vpn_traffic_chart(&samples, chart, window, Locale::En).into_string();
        let ru = vpn_traffic_chart(&samples, chart, window, Locale::Ru).into_string();
        assert_eq!(en.matches(r#"data-sample="measured""#).count(), 2);
        assert_eq!(en.matches(r#"data-sample="zero""#).count(), 1);
        assert_eq!(en.matches(r#"data-sample="missing""#).count(), 21);
        assert!(en.contains("No traffic samples") && en.contains("total 0 B"));
        assert!(ru.contains("Нет измерений трафика") && ru.contains("всего 0 B"));
    }

    #[test]
    fn traffic_limit_display_round_trips_sub_gib_caps() {
        assert_eq!(format_limit_gib(50 * 1024 * 1024), "0.048828125");
        assert_eq!(format_limit_gib(5 * 1_073_741_824), "5.0");
        assert_eq!(format_limit_gib(1_073_741_824 + 536_870_912), "1.5");
    }
}
