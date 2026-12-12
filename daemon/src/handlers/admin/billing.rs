use std::collections::{BTreeMap, BTreeSet};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use chrono::{NaiveDate, Utc};
use maud::{Markup, html};

use super::helpers::{
    error_resp, format_msk_iso, internal_error, operator_server_identity, render_page,
    theme_accent_lang,
};
use crate::AppState;
use crate::handlers::admin::icons::icon;
use crate::http_util::path_segment_encode;
use crate::i18n::{Locale, tr};
use vpnctl_boosty_bridge::{BoostyIncomeSummary, SyncReport};
use vpnctl_inventory::{BillingCycle, CurrencySettings, ServerBillingItem};

mod metered;
mod provider_balances;

pub(crate) use metered::{metered_billing_editor, metered_billing_terms};

pub(crate) async fn servers_billing(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Result<Markup, Response> {
    let (theme, accent, lang) = theme_accent_lang(&headers);

    let (items, settings, rates) = tokio::try_join!(
        state.inv.list_fleet_billing(),
        state.inv.get_currency_settings(),
        state.inv.list_currency_rates(),
    )
    .map_err(|_| {
        tracing::error!(target = "vpnctld::currency", "could not load billing data");
        error_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            tr(
                lang,
                "Could not load billing data. Reload the page and try again.",
                "Не удалось загрузить данные об оплате. Обновите страницу и повторите попытку.",
            ),
        )
    })?;

    let (boosty_report, provider_balances) = tokio::join!(
        state.inv.boosty_last_report(),
        provider_balances::Balances::fetch(),
    );
    let (boosty_income, boosty_note) = boosty_estimate(boosty_report, lang);

    let today = Utc::now().date_naive();
    let display_cur = &settings.display_currency;

    let markup_bps = settings
        .markup_overrides
        .get(display_cur)
        .copied()
        .unwrap_or(settings.default_markup_bps);

    // Individual prices and stored payment snapshots are i64 hundredths.
    // Widen each one before summing, including before annualizing the fleet.
    let mut monthly_totals_raw: BTreeMap<String, i128> = BTreeMap::new();
    let mut missing_tariffs = Vec::new();
    let mut failed_cost_currencies = BTreeSet::new();
    let mut due_soon_count = 0usize;
    let mut overdue_count = 0usize;
    let mut converted_count = 0usize;
    let mut next_due: Option<(&ServerBillingItem, i64, NaiveDate)> = None;

    let mut fleet_monthly_converted_minor = 0_i128;
    let mut fleet_total_spend_converted_minor = 0_i128;
    let mut total_payments_count = 0_u64;
    let mut incomplete_spend_servers = BTreeSet::new();

    struct ComputedServerItem<'a> {
        item: &'a ServerBillingItem,
        converted_monthly: Option<i64>,
        total_spend: i128,
        payment_count: u64,
        spend_complete: bool,
    }

    let mut computed_items = Vec::with_capacity(items.len());

    for item in &items {
        let payments = state
            .inv
            .list_server_payments(&item.server_id)
            .await
            .map_err(|e| internal_error(anyhow::Error::new(e)))?;
        let pcount = payments.len() as u64;
        let mut spend = 0_i128;
        let mut spend_complete = true;
        for payment in &payments {
            match payment.historical_spend_in(display_cur.as_str()) {
                Some(amount) => spend += i128::from(amount),
                None => spend_complete = false,
            }
        }
        if !spend_complete {
            incomplete_spend_servers.insert(item.server_id.0.clone());
        }

        fleet_total_spend_converted_minor += spend;
        total_payments_count += pcount;

        let mut conv_monthly = None;

        let monthly_cost = if let Some(billing) = &item.billing {
            Some((
                vpnctl_inventory::monthly_equivalent(billing.amount_cents, billing.billing_cycle),
                &billing.currency,
            ))
        } else {
            item.metered_billing
                .as_ref()
                .map(|billing| (billing.monthly_estimate_cents(), &billing.currency))
        };
        if let Some((monthly_cents, currency)) = monthly_cost {
            let total = monthly_totals_raw.entry(currency.clone()).or_default();
            *total += i128::from(monthly_cents);

            if let Some(conv) = state
                .inv
                .convert_amount(monthly_cents, currency, display_cur)
                .await
                .map_err(|e| internal_error(anyhow::Error::new(e)))?
            {
                converted_count += 1;
                fleet_monthly_converted_minor += i128::from(conv.amount_minor);
                conv_monthly = Some(conv.amount_minor);
            } else {
                failed_cost_currencies.insert(currency.clone());
            }
        } else {
            missing_tariffs.push(item);
        }

        if let Some(b) = &item.billing
            && let Ok(due) = vpnctl_inventory::validate_due_date(&b.due_date)
        {
            let days = (due - today).num_days();
            if days < 0 {
                overdue_count += 1;
            } else if days <= 7 {
                due_soon_count += 1;
            }

            if next_due.is_none()
                || days < next_due.as_ref().map(|(_, d, _)| *d).unwrap_or(i64::MAX)
            {
                next_due = Some((item, days, due));
            }
        }

        computed_items.push(ComputedServerItem {
            item,
            converted_monthly: conv_monthly,
            total_spend: spend,
            payment_count: pcount,
            spend_complete,
        });
    }

    let fleet_annual_converted_minor = fleet_monthly_converted_minor * 12;
    let fleet_costs_complete = missing_tariffs.is_empty() && failed_cost_currencies.is_empty();
    // Conversion returns None for either a missing rate or an amount outside
    // the conversion range. Check the cause only once per failed currency.
    let mut missing_rate_currencies = Vec::new();
    let mut oversized_cost_currencies = Vec::new();
    for currency in failed_cost_currencies {
        if state
            .inv
            .get_rate(&currency, display_cur)
            .await
            .map_err(|e| internal_error(anyhow::Error::new(e)))?
            .is_some()
        {
            oversized_cost_currencies.push(currency);
        } else {
            missing_rate_currencies.push(currency);
        }
    }
    let show_costs = fleet_costs_complete || converted_count > 0;
    let included_servers = html! {
        (tr(lang, "Servers included", "Учтено серверов")) " · " (converted_count) " / " (items.len())
    };
    let monthly_expenses = html! {
        @if !fleet_costs_complete {
            span style="color: var(--warm);" {
                (tr(lang, "Incomplete", "Неполный итог"))
            }
            @if converted_count > 0 { " · " }
        }
        @if show_costs {
            (format_amount(fleet_monthly_converted_minor, display_cur))
            " "
            span style="font-weight: 400; font-size: 11px; color: var(--mute);" {
                (tr(lang, "/mo", "/мес"))
            }
        }
    };

    let mut boosty_mrr_converted_minor: Option<i64> = None;
    let mut boosty_total_revenue_converted_minor: Option<i64> = None;

    if let Some(inc) = boosty_income {
        if inc.mrr_rub_cents > 0 {
            if let Ok(Some(conv)) = state
                .inv
                .convert_amount_spot(inc.mrr_rub_cents, "RUB", display_cur)
                .await
            {
                boosty_mrr_converted_minor = Some(conv.amount_minor);
            }
        } else {
            boosty_mrr_converted_minor = Some(0);
        }

        if inc.total_revenue_rub_cents > 0 {
            if let Ok(Some(conv)) = state
                .inv
                .convert_amount_spot(inc.total_revenue_rub_cents, "RUB", display_cur)
                .await
            {
                boosty_total_revenue_converted_minor = Some(conv.amount_minor);
            }
        } else {
            boosty_total_revenue_converted_minor = Some(0);
        }
    }

    let mrr_out_of_range = boosty_income.is_some()
        && boosty_mrr_converted_minor.is_none()
        && matches!(state.inv.get_rate("RUB", display_cur).await, Ok(Some(_)));
    let mrr_conversion_issue = if mrr_out_of_range {
        tr(
            lang,
            "Income exceeds the conversion limit",
            "Доход превышает предел пересчёта",
        )
    } else {
        tr(lang, "No rate for RUB", "Нет курса к RUB")
    };
    let complete_mrr = boosty_mrr_converted_minor.filter(|_| fleet_costs_complete);
    let net_monthly_margin_minor =
        complete_mrr.map(|mrr| i128::from(mrr) - fleet_monthly_converted_minor);
    let coverage =
        complete_mrr.and_then(|mrr| cost_coverage(mrr, fleet_monthly_converted_minor, lang));

    let body = html! {
        div.ed-art-eyebrow { (crate::i18n::t(lang, crate::i18n::K::PageServers)) }

        div.ed-tabs style="margin-bottom: 18px;" {
            a.ed-tab href="/admin/servers" {
                (crate::i18n::tr(lang, "All servers", "Все серверы"))
            }
            a.ed-tab.ed-tab--on href="/admin/servers/billing" {
                (crate::i18n::tr(lang, "Billing & Rental", "Оплата и аренда"))
            }
            a.ed-tab href="/admin/monitoring/security" {
                (super::server_security::label(lang))
            }
        }

        div.ed-headrow {
            h1.ed-sumbar__h {
                (crate::i18n::tr(lang, "Server rental & payment schedule", "График аренды и оплаты серверов"))
            }
            span.ed-tip title=(crate::i18n::tr(
                lang,
                "Payment schedules, metered rental estimates, and currency conversion across all leased servers.",
                "График платежей, оценка расходов на оплату по потреблению и пересчёт валют по всем арендованным серверам.",
            )) { (icon("info")) }
        }

        (provider_balances.render(lang))

        div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; margin: 12px 0 16px; padding: 10px 14px; background: var(--paper-2); border: 1px solid var(--rule); font-family: var(--mono); font-size: 11px;" {
            (currency_settings_form(&settings, lang))

            div style="display: flex; align-items: center; gap: 8px;" {
                form method="post" action="/admin/servers/billing/refresh-rates" style="margin: 0;" {
                    input type="hidden" name="return_to" value="/admin/servers/billing" {}
                    button type="submit" class="ed-abtn ed-abtn--secondary ed-abtn--sm" title=(crate::i18n::tr(lang, "Fetch live rates from public central bank APIs", "Загрузить свежие курсы из публичных API центробанков")) {
                        (icon("rotate-cw")) " " (crate::i18n::tr(lang, "Refresh rates", "Обновить курсы"))
                    }
                }
            }
        }

        @if !rates.is_empty() {
            div style="font-family: var(--mono); font-size: 10px; color: var(--mute); margin: -10px 0 16px 4px;" {
                (crate::i18n::tr(lang, "Active rates (EUR base): ", "Действующие курсы (база EUR): "))
                @let rates_text = rates
                    .iter()
                    .filter(|r| ["USD", "RUB", "CHF", "SEK"].contains(&r.target_currency.as_str()))
                    .map(|r| format!("1 EUR = {:.2} {}", r.rate_micros as f64 / 1_000_000.0, r.target_currency))
                    .collect::<Vec<_>>()
                    .join(" · ");
                (rates_text)
            }
        }

        @if !missing_tariffs.is_empty() {
            div.ed-alert.ed-alert--warn #missing-rental-costs role="alert" style="margin: 12px 0 16px; overflow-wrap: anywhere;" {
                (tr(lang,
                    "Incomplete totals. Set up billing for these servers to calculate profit and cost coverage.",
                    "Неполные итоги. Чтобы рассчитать прибыль и покрытие расходов, укажите стоимость аренды этих серверов.",
                ))
                ul {
                    @for item in &missing_tariffs {
                        li {
                            a href=(format!("/admin/servers/{}/setup#rental-billing", path_segment_encode(&item.server_id.0))) {
                                (billing_server_identity(item, lang))
                            }
                        }
                    }
                }
            }
        }

        @if !missing_rate_currencies.is_empty() {
            div.ed-alert.ed-alert--warn role="alert" style="margin: 12px 0 16px;" {
                (crate::i18n::tr(lang,
                    "Incomplete totals. Missing exchange rates for: ",
                    "Неполные итоги. Нет курсов для валют: ",
                ))
                (missing_rate_currencies.join(", "))
                (crate::i18n::tr(lang,
                    ". Profit and cost coverage are unavailable.",
                    ". Прибыль и покрытие расходов недоступны.",
                ))
            }
        }

        @if !oversized_cost_currencies.is_empty() {
            div.ed-alert.ed-alert--warn role="alert" style="margin: 12px 0 16px;" {
                (tr(lang,
                    "Some rental costs exceed the conversion limit. Check the amounts or change the display currency.",
                    "Часть расходов на аренду превышает предел пересчёта. Проверьте суммы или смените валюту сводки.",
                ))
                " · " (oversized_cost_currencies.join(", "))
            }
        }

        @if !incomplete_spend_servers.is_empty() {
            div.ed-alert.ed-alert--warn role="alert" style="margin: 12px 0 16px;" {
                (crate::i18n::tr(lang,
                    "Incomplete Total Spend. Payments without a stored snapshot in ",
                    "Неполный итог выплат. Платежи без сохранённого снимка в ",
                ))
                (display_cur)
                (crate::i18n::tr(lang,
                    " are excluded. Servers: ",
                    " исключены. Серверы: ",
                ))
                (incomplete_spend_servers.iter().cloned().collect::<Vec<_>>().join(", "))
            }
        }

        @if let Some(inc) = boosty_income {
            div.ed-rule style="margin: 12px 0 16px;" {}
            div.ed-headrow {
                h2.ed-sumbar__h style="font-size: 15px;" {
                    (crate::i18n::tr(lang, "Financial Balance & P&L", "Финансовый баланс и окупаемость (P&L)"))
                }
                span.ed-tip title=(crate::i18n::tr(
                    lang,
                    "Net margin comparing monthly Boosty subscriber revenue against server fleet leasing costs in the display currency.",
                    "Сравнение регулярного дохода с подписок Boosty и расходов на аренду серверов в выбранной валюте сводки.",
                )) { (icon("info")) }
            }

            (boosty_note)
            div.ed-fact-grid style="margin: 10px 0 20px; overflow-wrap: anywhere;" {
                div.ed-fact {
                    div style="font-family: var(--mono); font-size: 10px; color: var(--mute); letter-spacing: 0.08em; text-transform: uppercase;" {
                        (crate::i18n::tr(lang, "Boosty Income (MRR)", "Доход Boosty (MRR)"))
                    }
                    div style="margin-top: 6px; font-family: var(--mono); font-size: 14px; font-weight: 600; color: var(--ink);" {
                        @match boosty_mrr_converted_minor {
                            Some(mrr) => {
                                span style="color: var(--green);" { (format_amount(mrr, display_cur)) }
                                " "
                                span style="font-weight: 400; font-size: 11px; color: var(--mute);" {
                                    (crate::i18n::tr(lang, "/mo", "/мес"))
                                }
                            }
                            None => {
                                (format_amount(inc.mrr_rub_cents, "RUB"))
                                " · "
                                span style="color: var(--mute); font-style: italic; font-weight: 400;" {
                                    (mrr_conversion_issue)
                                }
                            }
                        }
                    }
                    div style="margin-top: 4px; font-family: var(--mono); font-size: 11px; color: var(--mute);" {
                        (tr(lang, "Paying subscribers", "Платящие подписчики")) " · " (inc.active_payers)
                        " · "
                        (tr(lang, "Cumulative subscriber payments in this report", "Накопленные платежи подписчиков из отчёта"))
                        " · "
                        @match boosty_total_revenue_converted_minor {
                            Some(rev) => (format_amount(rev, display_cur)),
                            None => (format_amount(inc.total_revenue_rub_cents, "RUB")),
                        }
                    }
                }

                div.ed-fact {
                    div style="font-family: var(--mono); font-size: 10px; color: var(--mute); letter-spacing: 0.08em; text-transform: uppercase;" {
                        (crate::i18n::tr(lang, "Server Expenses", "Расходы на серверы"))
                    }
                    div style="margin-top: 6px; font-family: var(--mono); font-size: 14px; font-weight: 600; color: var(--ink);" {
                        (monthly_expenses)
                    }
                    div style="margin-top: 4px; font-family: var(--mono); font-size: 11px; color: var(--mute);" {
                        (included_servers)
                        @if total_payments_count > 0 {
                            " · " (tr(lang, "Recorded spend", "Учтённые выплаты")) " · "
                            (format_amount(fleet_total_spend_converted_minor, display_cur))
                            @if !incomplete_spend_servers.is_empty() {
                                " · " span style="color: var(--warm);" {
                                    (tr(lang, "Incomplete", "Неполный итог"))
                                }
                            }
                        }
                    }
                }

                div.ed-fact {
                    div style="font-family: var(--mono); font-size: 10px; color: var(--mute); letter-spacing: 0.08em; text-transform: uppercase;" {
                        (crate::i18n::tr(lang, "Net Margin (P&L)", "Чистая прибыль (P&L)"))
                    }
                    div style="margin-top: 6px; font-family: var(--mono); font-size: 14px; font-weight: 600;" {
                        @match net_monthly_margin_minor {
                            Some(net) if net > 0 => {
                                span style="color: var(--green);" {
                                    "+" (format_amount(net, display_cur))
                                }
                                " "
                                span style="font-weight: 400; font-size: 11px; color: var(--mute);" {
                                    (crate::i18n::tr(lang, "/mo", "/мес"))
                                }
                            }
                            Some(net) if net < 0 => {
                                span style="color: var(--warm);" {
                                    (format_amount(net, display_cur))
                                }
                                " "
                                span style="font-weight: 400; font-size: 11px; color: var(--mute);" {
                                    (crate::i18n::tr(lang, "/mo", "/мес"))
                                }
                            }
                            Some(_) => {
                                span style="color: var(--ink);" {
                                    (format_amount(0, display_cur))
                                }
                                " "
                                span style="font-weight: 400; font-size: 11px; color: var(--mute);" {
                                    (crate::i18n::tr(lang, "/mo (breakeven)", "/мес (в ноль)"))
                                }
                            }
                            None => {
                                span style="color: var(--mute); font-style: italic; font-weight: 400;" {
                                    @if !fleet_costs_complete {
                                        (crate::i18n::tr(lang, "Incomplete expenses", "Неполные расходы"))
                                    } @else {
                                        (mrr_conversion_issue)
                                    }
                                }
                            }
                        }
                    }
                    div style="margin-top: 4px; font-family: var(--mono); font-size: 11px; color: var(--mute);" {
                        @match &coverage {
                            Some(text) => (text),
                            None => {
                                @if !fleet_costs_complete || mrr_out_of_range {
                                    (crate::i18n::tr(lang, "cost coverage unavailable", "покрытие расходов недоступно"))
                                } @else if fleet_monthly_converted_minor == 0 {
                                    (tr(lang, "zero server expenses", "нулевые расходы на серверы"))
                                } @else {
                                    (crate::i18n::tr(lang, "awaiting exchange rate", "ожидает курса валюты"))
                                }
                            }
                        }
                    }
                }
            }
        } @else {
            (boosty_note)
        }

        div.ed-rule style="margin: 12px 0 16px;" {}

        div.ed-fact-grid style="margin: 14px 0 20px; overflow-wrap: anywhere;" {
            div.ed-fact {
                div style="font-family: var(--mono); font-size: 10px; color: var(--mute); letter-spacing: 0.08em; text-transform: uppercase;" {
                    (crate::i18n::tr(lang, "Next payment", "Ближайший платёж"))
                }
                div style="margin-top: 6px; font-family: var(--mono); font-size: 14px; font-weight: 600; color: var(--ink);" {
                    @match next_due {
                        Some((item, days, due)) => {
                            a href=(format!("/admin/servers/{}", path_segment_encode(&item.server_id.0))) style="color: var(--ink); text-decoration: underline;" {
                                (billing_server_identity(item, lang))
                            }
                            @if let Some(ref b) = item.billing {
                                " · " (format_amount(b.amount_cents, &b.currency))
                            }
                            div style="margin-top: 4px; font-size: 11px; font-weight: 400;" {
                                (due.format("%d.%m.%Y").to_string()) " (" (format_days_badge(days, lang)) ")"
                            }
                        }
                        None => {
                            span style="color: var(--mute); font-style: italic; font-weight: 400;" {
                                (crate::i18n::tr(lang, "No scheduled payments", "Нет запланированных платежей"))
                            }
                        }
                    }
                }
            }

            div.ed-fact {
                div style="font-family: var(--mono); font-size: 10px; color: var(--mute); letter-spacing: 0.08em; text-transform: uppercase;" {
                    (crate::i18n::tr(lang, "Budget (Month / Year)", "Бюджет (месяц / год)"))
                    @if markup_bps != 10_000 {
                        " · ×" (format_markup_coefficient(markup_bps))
                    }
                }
                div style="margin-top: 6px; font-family: var(--mono); font-size: 14px; font-weight: 600; color: var(--ink);" {
                    (monthly_expenses)
                    @if show_costs {
                        " · "
                        (format_amount(fleet_annual_converted_minor, display_cur))
                        " "
                        span style="font-weight: 400; font-size: 11px; color: var(--mute);" {
                            (crate::i18n::tr(lang, "/yr", "/год"))
                        }
                    }
                }
                div style="margin-top: 4px; font-family: var(--mono); font-size: 11px; color: var(--mute);" {
                    (included_servers)
                    @if !monthly_totals_raw.is_empty() {
                        " · " (tr(lang, "Before conversion", "До пересчёта")) " · "
                        @let raw_list = monthly_totals_raw
                            .iter()
                            .map(|(c, a)| format_amount(*a, c))
                            .collect::<Vec<_>>()
                            .join(" + ");
                        (raw_list)
                    }
                }
            }

            div.ed-fact {
                div style="font-family: var(--mono); font-size: 10px; color: var(--mute); letter-spacing: 0.08em; text-transform: uppercase;" {
                    (crate::i18n::tr(lang, "Total Spend (To Date)", "Всего выплачено (Total Spend)"))
                }
                div style="margin-top: 6px; font-family: var(--mono); font-size: 14px; font-weight: 600; color: var(--ink);" {
                    @if fleet_total_spend_converted_minor > 0 {
                        (format_amount(fleet_total_spend_converted_minor, display_cur))
                    } @else {
                        span style="color: var(--mute); font-style: italic; font-weight: 400;" {
                            (format_amount(0, display_cur))
                        }
                    }
                }
                div style="margin-top: 4px; font-family: var(--mono); font-size: 11px; color: var(--mute);" {
                    @if total_payments_count > 0 {
                        (total_payments_count) " " (crate::i18n::tr(lang, "recorded payments", "зафиксированных платежей"))
                    } @else {
                        (crate::i18n::tr(lang, "No recorded payments", "Нет зафиксированных платежей"))
                    }
                    @if !incomplete_spend_servers.is_empty() {
                        " · " span style="color: var(--warm);" {
                            (crate::i18n::tr(lang, "Incomplete", "Неполный итог"))
                        }
                    }
                }
            }

            div.ed-fact {
                div style="font-family: var(--mono); font-size: 10px; color: var(--mute); letter-spacing: 0.08em; text-transform: uppercase;" {
                    (crate::i18n::tr(lang, "Attention status", "Требуют внимания"))
                }
                div style="margin-top: 6px; font-family: var(--mono); font-size: 14px; font-weight: 600;" {
                    @if overdue_count > 0 {
                        span style="color: var(--red);" {
                            (icon("triangle-alert")) " "
                            (overdue_count) " " (crate::i18n::tr(lang, "overdue", "просрочено"))
                        }
                    } @else if due_soon_count > 0 {
                        span style="color: var(--warm);" {
                            (icon("clock")) " "
                            (due_soon_count) " " (crate::i18n::tr(lang, "due within 7 days", "к оплате до 7 дней"))
                        }
                    } @else if !missing_tariffs.is_empty() {
                        a href="#missing-rental-costs" style="color: var(--warm);" {
                            (tr(lang, "Missing rental costs", "Не указана стоимость аренды"))
                        }
                    } @else {
                        span style="color: var(--green);" {
                            (icon("check")) " " (crate::i18n::tr(lang, "All payments on schedule", "Все платежи в графике"))
                        }
                    }
                }
                div style="margin-top: 4px; font-family: var(--mono); font-size: 11px; color: var(--mute);" {
                    (crate::i18n::tr(lang, "overdue / due ≤ 7 days", "просрочено / срок ≤ 7 дней"))
                }
            }
        }

        div.ed-grid-wrap {
            table.ed-grid {
                thead {
                    tr {
                        th style="width: 34px;" { "№" }
                        th { (crate::i18n::tr(lang, "server", "сервер")) }
                        th { (crate::i18n::tr(lang, "next due", "срок оплаты")) }
                        th { (crate::i18n::tr(lang, "days left", "до оплаты")) }
                        th { (crate::i18n::tr(lang, "cycle & amount", "тариф и сумма")) }
                        th { (crate::i18n::tr(lang, "in display currency", "в валюте сводки")) }
                        th { (crate::i18n::tr(lang, "total spend", "всего оплачено")) }
                        th { (crate::i18n::tr(lang, "auto-renew", "автопродление")) }
                        th { (crate::i18n::tr(lang, "hoster console", "личный кабинет")) }
                        th { (crate::i18n::tr(lang, "notes", "заметки")) }
                        th style="text-align: right;" { (crate::i18n::tr(lang, "actions", "действия")) }
                    }
                }
                tbody {
                    @for (idx, comp) in computed_items.iter().enumerate() {
                        @let item = comp.item;
                        @let sid_enc = path_segment_encode(&item.server_id.0);

                        tr {
                            td.ed-grid__mut { (format!("{:02}", idx + 1)) }
                            td {
                                a.ed-grid__id href=(format!("/admin/servers/{sid_enc}")) {
                                    (billing_server_identity(item, lang))
                                }
                            }
                            @match (item.billing.as_ref(), item.metered_billing.as_ref()) {
                                (Some(b), _) => {
                                    @let due_res = vpnctl_inventory::validate_due_date(&b.due_date);
                                    td.ed-grid__sm {
                                        @match due_res {
                                            Ok(d) => (d.format("%d.%m.%Y").to_string()),
                                            Err(_) => (b.due_date),
                                        }
                                    }
                                    td.ed-grid__sm {
                                        @match due_res {
                                            Ok(d) => (format_days_badge((d - today).num_days(), lang)),
                                            Err(_) => { span style="color: var(--warm);" { "invalid date" } },
                                        }
                                    }
                                    td.ed-grid__sm {
                                        b { (format_amount(b.amount_cents, &b.currency)) }
                                        " / "
                                        (cycle_label(b.billing_cycle, lang))
                                    }
                                }
                                (None, Some(b)) => {
                                    td.ed-grid__mut { "—" }
                                    td.ed-grid__mut { "—" }
                                    td.ed-grid__sm { (metered_billing_terms(b, lang)) }
                                }
                                (None, None) => {
                                    td.ed-grid__mut { "—" }
                                    td.ed-grid__mut { (crate::i18n::tr(lang, "unconfigured", "не настроено")) }
                                    td.ed-grid__mut { "—" }
                                }
                            }
                            @if item.billing.is_some() || item.metered_billing.is_some() {
                                td.ed-grid__sm {
                                    @match comp.converted_monthly {
                                        Some(conv_m) => {
                                            b { (format_amount(conv_m, display_cur)) }
                                            " " (crate::i18n::tr(lang, "/mo", "/мес"))
                                        }
                                        None => { span.ed-grid__mut { "—" } }
                                    }
                                }
                                td.ed-grid__sm {
                                    @if comp.total_spend > 0 {
                                        b { (format_amount(comp.total_spend, display_cur)) }
                                        " "
                                        span.ed-grid__mut.ed-grid__sm {
                                            "(" (comp.payment_count) ")"
                                        }
                                    } @else if item.metered_billing.is_some() && comp.payment_count == 0 {
                                        span.ed-grid__mut { "—" }
                                    } @else {
                                        span.ed-grid__mut { (format_amount(0, display_cur)) }
                                    }
                                    @if !comp.spend_complete {
                                        " · " span style="color: var(--warm);" {
                                            (crate::i18n::tr(lang, "Incomplete", "Неполный итог"))
                                        }
                                    }
                                }
                            } @else {
                                td.ed-grid__mut { "—" }
                                td.ed-grid__mut { "—" }
                            }
                            @match (item.billing.as_ref(), item.metered_billing.as_ref()) {
                                (Some(b), _) => {
                                    td.ed-grid__sm {
                                        @if b.auto_renew {
                                            span style="color: var(--green);" {
                                                (icon("check")) " " (crate::i18n::tr(lang, "Card / Auto", "Карта / Авто"))
                                            }
                                        } @else {
                                            span style="color: var(--mute);" {
                                                (crate::i18n::tr(lang, "Manual", "Вручную"))
                                            }
                                        }
                                    }
                                    td.ed-grid__sm {
                                        @match b.billing_url {
                                            Some(ref url) => {
                                                a.ed-abtn.ed-abtn--secondary.ed-abtn--sm href=(url) target="_blank" rel="noopener noreferrer" {
                                                    (crate::i18n::tr(lang, "Console ↗", "В кабинет ↗"))
                                                }
                                            }
                                            None => { span.ed-grid__mut { "—" } }
                                        }
                                    }
                                    td.ed-grid__sm title=(b.notes.as_deref().unwrap_or("")) {
                                        @match b.notes {
                                            Some(ref n) if !n.is_empty() => (truncate_str(n, 20)),
                                            _ => { span.ed-grid__mut { "—" } },
                                        }
                                    }
                                    td style="text-align: right; white-space: nowrap;" {
                                        form method="post" action=(format!("/admin/servers/{sid_enc}/billing/advance")) style="display: inline; margin: 0 4px 0 0;" {
                                            input type="hidden" name="return_to" value="/admin/servers/billing" {}
                                            button type="submit" class="ed-abtn ed-abtn--sm" title=(crate::i18n::tr(lang, "Mark paid and advance due date by 1 cycle", "Отметить оплату и сдвинуть дату на 1 цикл")) {
                                                (icon("check")) " " (crate::i18n::tr(lang, "+1 cycle", "+1 цикл"))
                                            }
                                        }
                                    }
                                }
                                (None, Some(_)) => {
                                    td.ed-grid__mut { "—" }
                                    td.ed-grid__mut { "—" }
                                    td.ed-grid__mut { "—" }
                                    td style="text-align: right;" {
                                        a.ed-abtn.ed-abtn--secondary.ed-abtn--sm
                                            href=(format!("/admin/servers/{sid_enc}/setup#rental-billing")) {
                                            (crate::i18n::tr(lang, "Edit billing", "Изменить условия"))
                                        }
                                    }
                                }
                                (None, None) => {
                                    td.ed-grid__mut { "—" }
                                    td.ed-grid__mut { "—" }
                                    td.ed-grid__mut { "—" }
                                    td style="text-align: right;" {
                                        a.ed-abtn.ed-abtn--secondary.ed-abtn--sm
                                            href=(format!("/admin/servers/{sid_enc}/setup#rental-billing")) {
                                            (tr(lang, "Set up billing", "Настроить оплату"))
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        section style="margin-top: 32px; border-top: 1px solid var(--rule); padding-top: 20px;" {
            div.ed-art-eyebrow {
                (crate::i18n::tr(lang, "Configure server rental parameters", "Настройка параметров аренды сервера"))
            }

            p style="font-family: var(--serif); font-size: 13px; color: var(--mute); margin: 6px 0 16px;" {
                (crate::i18n::tr(
                    lang,
                    "Select a server. Choose fixed-term billing if you pay a set price for a month or another period. Choose metered billing if your hosting provider charges for actual usage.",
                    "Выберите сервер. Если хостер берёт фиксированную сумму за месяц или другой срок, выберите оплату за период. Если счёт зависит от фактического использования, выберите оплату по потреблению.",
                ))
            }

            datalist id="currency_list" {
                option value="EUR" { "EUR (€)" }
                option value="USD" { "USD ($)" }
                option value="RUB" { "RUB (₽)" }
                option value="CHF" { "CHF" }
                option value="SEK" { "SEK (kr)" }
                option value="GBP" { "GBP (£)" }
                option value="TRY" { "TRY (₺)" }
                option value="KGS" { "KGS (сом)" }
                option value="KZT" { "KZT (₸)" }
            }

            @for comp in &computed_items {
                @let item = comp.item;
                @let sid_enc = path_segment_encode(&item.server_id.0);
                @let b_opt = item.billing.as_ref();

                details style="margin-bottom: 8px; border: 1px solid var(--rule); background: var(--paper-2); padding: 10px 14px;" {
                    summary style="cursor: pointer; font-family: var(--mono); font-size: 12px; font-weight: 600; color: var(--ink);" {
                        (billing_server_identity(item, lang))
                        " · "
                        @if let Some(b) = b_opt {
                            span style="color: var(--green); font-weight: 400;" {
                                (crate::i18n::tr(lang, "Configured", "Настроено"))
                                " (" (format_amount(b.amount_cents, &b.currency)) ")"
                            }
                            @if comp.total_spend > 0 {
                                span style="color: var(--mute); font-weight: 400; margin-left: 8px;" {
                                    "· " (crate::i18n::tr(lang, "Total spend: ", "Всего оплачено: "))
                                    (format_amount(comp.total_spend, display_cur))
                                }
                            }
                            @if !comp.spend_complete {
                                " · " span style="color: var(--warm);" {
                                    (crate::i18n::tr(lang, "Incomplete Total Spend", "Неполный итог выплат"))
                                }
                            }
                        } @else if item.metered_billing.is_some() {
                            span style="color: var(--green); font-weight: 400;" {
                                (crate::i18n::tr(lang, "Metered billing", "Оплата по потреблению"))
                            }
                        } @else {
                            span style="color: var(--warm); font-weight: 400;" {
                                (crate::i18n::tr(lang, "Set up billing", "Настроить оплату"))
                            }
                        }
                    }

                    @if let Some(metered) = &item.metered_billing {
                        p.ed-form-hint { (metered_billing_terms(metered, lang)) }
                    }
                    @if b_opt.is_none() {
                        (metered_billing_editor(&sid_enc, "/admin/servers/billing", item.metered_billing.as_ref(), lang))
                    }
                    @if item.metered_billing.is_none() {
                        details open[b_opt.is_some()] {
                            summary { (crate::i18n::tr(lang, "Fixed-term billing", "Оплата за период")) }
                                form method="post" action=(format!("/admin/servers/{sid_enc}/billing"))
                                     style="margin: 14px 0 4px; max-width: 1080px; display: flex; flex-direction: column; gap: 12px; font-family: var(--mono); font-size: 11px;" {
                                    input type="hidden" name="return_to" value="/admin/servers/billing" {}
                                    input type="hidden" name="billing_mode" value="calendar" {}

                                    div style="display: flex; flex-wrap: wrap; gap: 12px; align-items: flex-end;" {
                                        div style="flex: 0 0 140px;" {
                                            label for=(format!("rental-due-date-{sid_enc}")) style="display: block; color: var(--mute); margin-bottom: 4px; font-size: 10px; text-transform: uppercase; letter-spacing: 0.05em;" {
                                                (crate::i18n::tr(lang, "Due date", "Дата оплаты"))
                                            }
                                            input type="date" name="due_date" id=(format!("rental-due-date-{sid_enc}")) required
                                                   value=(b_opt.map(|b| b.due_date.as_str()).unwrap_or(""))
                                                   style="width: 100%; box-sizing: border-box; height: 32px; padding: 5px 8px; border: 1px solid var(--rule); background: var(--paper); color: var(--ink);" {}
                                        }

                                        div style="flex: 0 0 130px;" {
                                            label for=(format!("rental-cycle-{sid_enc}")) style="display: block; color: var(--mute); margin-bottom: 4px; font-size: 10px; text-transform: uppercase; letter-spacing: 0.05em;" {
                                                (crate::i18n::tr(lang, "Billing cycle", "Период"))
                                            }
                                            select name="billing_cycle" id=(format!("rental-cycle-{sid_enc}")) style="width: 100%; box-sizing: border-box; height: 32px; padding: 5px 8px; border: 1px solid var(--rule); background: var(--paper); color: var(--ink);" {
                                                @let cur_cycle = b_opt.map(|b| b.billing_cycle).unwrap_or(BillingCycle::Monthly);
                                                option value="monthly" selected[cur_cycle == BillingCycle::Monthly] { (crate::i18n::tr(lang, "Monthly", "1 месяц")) }
                                                option value="quarterly" selected[cur_cycle == BillingCycle::Quarterly] { (crate::i18n::tr(lang, "Quarterly (3 mo)", "3 месяца")) }
                                                option value="semi-annual" selected[cur_cycle == BillingCycle::SemiAnnual] { (crate::i18n::tr(lang, "Semi-annual (6 mo)", "6 месяцев")) }
                                                option value="annual" selected[cur_cycle == BillingCycle::Annual] { (crate::i18n::tr(lang, "Annual (12 mo)", "1 год")) }
                                            }
                                        }

                                        div style="flex: 0 0 95px;" {
                                            label for=(format!("rental-amount-{sid_enc}")) style="display: block; color: var(--mute); margin-bottom: 4px; font-size: 10px; text-transform: uppercase; letter-spacing: 0.05em;" {
                                                (crate::i18n::tr(lang, "Amount", "Стоимость"))
                                            }
                                            input type="text" name="amount" id=(format!("rental-amount-{sid_enc}")) placeholder="0.00"
                                                   value=(b_opt.map(|b| format_hundredths(b.amount_cents)).unwrap_or_default())
                                                   style="width: 100%; box-sizing: border-box; height: 32px; padding: 5px 8px; border: 1px solid var(--rule); background: var(--paper); color: var(--ink); text-align: right;" {}
                                        }

                                        div style="flex: 0 0 80px;" {
                                            label for=(format!("rental-currency-{sid_enc}")) style="display: block; color: var(--mute); margin-bottom: 4px; font-size: 10px; text-transform: uppercase; letter-spacing: 0.05em;" {
                                                (crate::i18n::tr(lang, "Currency", "Валюта"))
                                            }
                                            input list="currency_list" name="currency" id=(format!("rental-currency-{sid_enc}")) maxlength="8"
                                                   value=(b_opt.map(|b| b.currency.as_str()).unwrap_or("EUR"))
                                                   style="width: 100%; box-sizing: border-box; height: 32px; padding: 5px 8px; border: 1px solid var(--rule); background: var(--paper); color: var(--ink); text-transform: uppercase; text-align: center;" {}
                                        }

                                        div style="flex: 0 0 110px;" {
                                            label for=(format!("rental-past-paid-{sid_enc}")) style="display: block; color: var(--mute); margin-bottom: 4px; font-size: 10px; text-transform: uppercase; letter-spacing: 0.05em;"
                                                  title=(crate::i18n::tr(lang, "Past cycles already paid (history record)", "Сколько циклов было оплачено ранее (запись в историю)")) {
                                                (crate::i18n::tr(lang, "Past paid", "Оплачено ранее"))
                                            }
                                            input type="number" min="0" max="120" name="initial_payments_count" id=(format!("rental-past-paid-{sid_enc}")) placeholder="0"
                                                   style="width: 100%; box-sizing: border-box; height: 32px; padding: 5px 8px; border: 1px solid var(--rule); background: var(--paper); color: var(--ink); text-align: right;" {}
                                        }

                                        div style="margin-left: auto; padding-bottom: 6px;" {
                                            label style="display: inline-flex; align-items: center; gap: 6px; cursor: pointer; color: var(--ink); font-size: 11px;" {
                                                @let auto = b_opt.map(|b| b.auto_renew).unwrap_or(false);
                                                input type="checkbox" name="auto_renew" value="1" checked[auto] {}
                                                (crate::i18n::tr(lang, "Auto-renewal (card charge)", "Автосписание с карты"))
                                            }
                                        }
                                    }

                                    div style="display: flex; flex-wrap: wrap; gap: 12px; align-items: flex-end;" {
                                        div style="flex: 1.2 1 240px;" {
                                            label for=(format!("rental-url-{sid_enc}")) style="display: block; color: var(--mute); margin-bottom: 4px; font-size: 10px; text-transform: uppercase; letter-spacing: 0.05em;" {
                                                (crate::i18n::tr(lang, "Hoster portal URL", "Ссылка на кабинет хостера"))
                                            }
                                            input type="url" name="billing_url" id=(format!("rental-url-{sid_enc}")) placeholder="https://..."
                                                   value=(b_opt.and_then(|b| b.billing_url.as_deref()).unwrap_or(""))
                                                   style="width: 100%; box-sizing: border-box; height: 32px; padding: 5px 8px; border: 1px solid var(--rule); background: var(--paper); color: var(--ink);" {}
                                        }

                                        div style="flex: 1 1 200px;" {
                                            label for=(format!("rental-notes-{sid_enc}")) style="display: block; color: var(--mute); margin-bottom: 4px; font-size: 10px; text-transform: uppercase; letter-spacing: 0.05em;" {
                                                (crate::i18n::tr(lang, "Notes / contract", "Заметки / договор"))
                                            }
                                            input type="text" name="notes" id=(format!("rental-notes-{sid_enc}")) placeholder=(crate::i18n::tr(lang, "Account, card, contract...", "Аккаунт, карта, заметка..."))
                                                   value=(b_opt.and_then(|b| b.notes.as_deref()).unwrap_or(""))
                                                   style="width: 100%; box-sizing: border-box; height: 32px; padding: 5px 8px; border: 1px solid var(--rule); background: var(--paper); color: var(--ink);" {}
                                        }

                                        div style="flex: 0 0 auto;" {
                                            button type="submit" class="ed-abtn ed-abtn--primary"
                                                   style="height: 32px; padding: 0 16px; display: inline-flex; align-items: center; gap: 6px; box-sizing: border-box;" {
                                                (icon("check")) " " (crate::i18n::tr(lang, "Save parameters", "Сохранить"))
                                            }
                                        }
                                    }
                                }
                        }
                    }
                    @if b_opt.is_some() || item.metered_billing.is_some() {
                        (clear_billing_form(&sid_enc, "/admin/servers/billing", b_opt.is_none(), lang))
                    }
                }
            }
        }
    };

    Ok(render_page(&state, "servers", &theme, &accent, lang, body).await)
}

pub(crate) fn clear_billing_form(
    sid_enc: &str,
    return_to: &str,
    expected_metered: bool,
    lang: Locale,
) -> Markup {
    let mode = if expected_metered {
        "clear-metered"
    } else {
        "clear-calendar"
    };
    html! {
        form.ed-form-actions method="post" action=(format!("/admin/servers/{sid_enc}/billing")) {
            input type="hidden" name="return_to" value=(return_to);
            input type="hidden" name="billing_mode" value=(mode);
            button.ed-abtn.ed-abtn--danger.ed-abtn--sm type="submit" {
                (crate::i18n::tr(lang, "Clear billing configuration", "Сбросить настройки оплаты"))
            }
        }
    }
}

fn billing_server_identity(item: &ServerBillingItem, lang: Locale) -> Markup {
    operator_server_identity(
        &item.server_id,
        item.display_name.as_deref(),
        &item.address,
        &item.hoster,
        lang,
    )
}

fn snapshot_income(json: &str) -> Option<BoostyIncomeSummary> {
    // Parse the typed report directly so duplicate fields are rejected.
    if !json.trim_start().starts_with('{') {
        return None;
    }
    let report: SyncReport = serde_json::from_str(json).ok()?;
    if report.subscribers.is_empty() {
        // Older reports can default a missing list to empty. Only an explicit
        // empty list can establish zero income for an empty roster.
        let saved: serde_json::Value = serde_json::from_str(json).ok()?;
        saved.get("subscribers")?.as_array()?;
    }
    Some(report.income_summary())
}

fn boosty_estimate(
    report: Result<Option<(String, String)>, vpnctl_inventory::SqliteInventoryError>,
    lang: Locale,
) -> (Option<BoostyIncomeSummary>, Markup) {
    let missing = matches!(&report, Ok(None));
    let (income, synced_at) = match report {
        Ok(Some((json, timestamp))) => (
            snapshot_income(&json),
            chrono::DateTime::parse_from_rfc3339(&timestamp).ok(),
        ),
        _ => (None, None),
    };
    let unreadable = !missing && income.is_none();
    let note = html! {
        p class=(if unreadable { "ed-alert ed-alert--warn" } else { "ed-form-hint" })
          role=[unreadable.then_some("alert")] style="overflow-wrap: anywhere;" {
            @if let Some(at) = synced_at {
                (tr(lang, "Last Boosty sync", "Последняя синхронизация Boosty"))
                " · " time datetime=(at.to_rfc3339()) { (format_msk_iso(at.to_utc())) } ". "
            } @else if income.is_some() {
                (tr(lang, "Last Boosty sync time unavailable. ", "Время последней синхронизации Boosty неизвестно. "))
            }
            @if missing {
                (tr(lang,
                    "No Boosty report yet. Sync subscriptions to estimate monthly income.",
                    "Отчёта Boosty пока нет. Синхронизируйте подписки для оценки месячного дохода.",
                ))
            } @else if unreadable {
                (tr(lang,
                    "Could not read the saved Boosty report. Sync subscriptions again to update the estimate.",
                    "Не удалось прочитать сохранённый отчёт Boosty. Повторите синхронизацию подписок, чтобы обновить оценку.",
                ))
            } @else {
                (tr(lang,
                    "Monthly income is estimated from active subscription prices in the saved report. The data may be out of date.",
                    "Месячный доход оценён по ценам активных подписок из сохранённого отчёта. Данные могли устареть.",
                ))
            }
            " " a href="/admin/boosty?view=sync" {
                (tr(lang, "Open Boosty sync", "Открыть синхронизацию Boosty"))
            }
        }
    };
    (income, note)
}

fn format_markup_coefficient(bps: i64) -> String {
    if bps % 100 == 0 {
        return format_hundredths(bps / 100);
    }
    let sign = if bps < 0 { "-" } else { "" };
    let magnitude = bps.unsigned_abs();
    format!("{sign}{}.{:04}", magnitude / 10_000, magnitude % 10_000)
}

fn currency_settings_form(settings: &CurrencySettings, lang: Locale) -> Markup {
    const CODES: [&str; 9] = [
        "RUB", "EUR", "USD", "CHF", "SEK", "GBP", "TRY", "KGS", "KZT",
    ];
    let display = settings.display_currency.as_str();
    let coefficient = format_markup_coefficient(settings.default_markup_bps);
    let fee = i128::from(settings.default_markup_bps) - 10_000;
    html! {
        form method="post" action="/admin/servers/billing/settings" style="flex: 1 1 42rem; min-width: 0; margin: 0;" {
            input type="hidden" name="return_to" value="/admin/servers/billing";
            div.ed-form-row--inline style="align-items: end; margin-bottom: 6px;" {
                div.ed-form-row style="flex: 1 1 9rem;" {
                    label.ed-form-label for="billing-display-currency" {
                        (tr(lang, "Display currency", "Валюта сводки"))
                    }
                    select.ed-field id="billing-display-currency" name="display_currency" {
                        @if !CODES.contains(&display) {
                            option value=(display) selected { (display) }
                        }
                        @for code in CODES {
                            option value=(code) selected[code == display] {
                                (code)
                                @if !currency_symbol(code).is_empty() {
                                    " (" (currency_symbol(code)) ")"
                                }
                            }
                        }
                    }
                }
                div.ed-form-row style="flex: 1 1 15rem;" {
                    label.ed-form-label for="billing-fee-coefficient" {
                        (tr(lang, "Default markup coefficient", "Общий коэффициент наценки"))
                        " (" @if fee > 0 { "+" } (format_hundredths(fee)) "%)"
                    }
                    // A text field keeps all four places even at the i64 limit
                    // and allows either decimal separator in both locales.
                    input.ed-field id="billing-fee-coefficient" type="text" inputmode="decimal"
                        name="markup_coeff" value=(coefficient) required aria-describedby="billing-markup-hint";
                }
                div.ed-form-row style="flex: 1 1 12rem;" {
                    label.ed-form-label for="billing-auto-refresh" {
                        (tr(lang, "Automatic rate updates", "Автообновление курсов"))
                    }
                    select.ed-field id="billing-auto-refresh" name="auto_refresh" aria-describedby="billing-refresh-hint" {
                        option value="0" selected[!settings.auto_refresh] { (tr(lang, "Off", "Выключено")) }
                        option value="1" selected[settings.auto_refresh] { (tr(lang, "On", "Включено")) }
                    }
                }
                button.ed-abtn.ed-abtn--secondary type="submit" { (tr(lang, "Apply", "Применить")) }
            }
            p.ed-form-hint #billing-markup-hint {
                (tr(lang,
                    "Use up to four decimal places. Enter 1.00 for a zero default markup.",
                    "Укажите до четырёх знаков после запятой или точки. Чтобы убрать общую наценку, введите 1,00.",
                ))
                @if let Some(&bps) = settings.markup_overrides.get(display) {
                    @let active = format_markup_coefficient(bps);
                    " " strong {
                        (match lang {
                            Locale::En => format!("For conversions to {display}, the individual coefficient {active} takes priority over the default."),
                            Locale::Ru => format!("При пересчёте в {display} действует индивидуальный коэффициент {active}. Он имеет приоритет над общим."),
                        })
                    }
                }
            }
            p.ed-form-hint #billing-refresh-hint {
                (tr(lang,
                    "When enabled, rates update every 12 hours. To update now, click “Refresh rates”.",
                    "Если включить автообновление, курсы будут обновляться каждые 12 часов. Чтобы обновить их сейчас, нажмите «Обновить курсы».",
                ))
            }
        }
    }
}

fn currency_symbol(code: &str) -> &'static str {
    match code {
        "EUR" => "€",
        "USD" => "$",
        "RUB" => "₽",
        "GBP" => "£",
        "CHF" => "CHF",
        "SEK" => "kr",
        "TRY" => "₺",
        "KZT" => "₸",
        _ => "",
    }
}

pub(crate) fn format_hundredths(cents: impl Into<i128>) -> String {
    let cents = cents.into();
    let sign = if cents < 0 { "-" } else { "" };
    let magnitude = cents.unsigned_abs();
    format!("{sign}{}.{:02}", magnitude / 100, magnitude % 100)
}

fn format_amount(cents: impl Into<i128>, currency: &str) -> String {
    let sym = currency_symbol(currency);
    let unit = if sym.is_empty() { currency } else { sym };
    format!("{} {unit}", format_hundredths(cents))
}

fn cost_coverage(mrr: i64, expenses: i128, lang: Locale) -> Option<String> {
    if expenses <= 0 {
        return None;
    }
    let label = tr(lang, "cost coverage", "покрытие расходов");
    let income = i128::from(mrr);
    if income >= expenses {
        // Both arguments fit i64 in this branch. Round each display value once.
        let percent = (income * 100 + expenses / 2) / expenses;
        let tenths = (income * 10 + expenses / 2) / expenses;
        Some(format!(
            "{label}: {percent}% ({}.{}×)",
            tenths / 10,
            tenths % 10
        ))
    } else if income > 0 {
        // Floor below break-even so even a one-cent shortfall stays visible.
        let percent = income * 100 / expenses;
        let deficit = tr(lang, "deficit", "дефицит");
        Some(format!(
            "{label}: {percent}% ({deficit}: {}%)",
            100 - percent
        ))
    } else {
        Some(format!("{label}: 0%"))
    }
}

fn format_days_badge(days: i64, lang: crate::i18n::Locale) -> Markup {
    let text = match (days, lang) {
        (d, crate::i18n::Locale::Ru) if d < 0 => format!("просрочено на {} дн.", -d),
        (d, crate::i18n::Locale::En) if d < 0 => format!("overdue {}d", -d),
        (0, crate::i18n::Locale::Ru) => "оплата сегодня".to_string(),
        (0, crate::i18n::Locale::En) => "due today".to_string(),
        (d, crate::i18n::Locale::Ru) => format!("через {d} дн."),
        (d, crate::i18n::Locale::En) => format!("in {d}d"),
    };
    if days < 0 {
        html! {
            span style="color: var(--red); font-weight: 600;" { (text) }
        }
    } else if days == 0 {
        html! {
            span style="color: var(--red); font-weight: 600;" { (text) }
        }
    } else if days <= 3 {
        html! {
            span style="color: var(--warm); font-weight: 600;" { (text) }
        }
    } else if days <= 7 {
        html! {
            span style="color: var(--ink); font-weight: 600;" { (text) }
        }
    } else {
        html! {
            span style="color: var(--green);" { (text) }
        }
    }
}

pub(crate) fn cycle_label(cycle: BillingCycle, lang: crate::i18n::Locale) -> &'static str {
    match (cycle, lang) {
        (BillingCycle::Monthly, crate::i18n::Locale::Ru) => "мес",
        (BillingCycle::Monthly, crate::i18n::Locale::En) => "mo",
        (BillingCycle::Quarterly, crate::i18n::Locale::Ru) => "3 мес",
        (BillingCycle::Quarterly, crate::i18n::Locale::En) => "quarter",
        (BillingCycle::SemiAnnual, crate::i18n::Locale::Ru) => "6 мес",
        (BillingCycle::SemiAnnual, crate::i18n::Locale::En) => "6 mo",
        (BillingCycle::Annual, crate::i18n::Locale::Ru) => "год",
        (BillingCycle::Annual, crate::i18n::Locale::En) => "yr",
    }
}

fn truncate_str(s: &str, max_len: usize) -> String {
    if s.chars().count() > max_len {
        format!("{}…", s.chars().take(max_len).collect::<String>())
    } else {
        s.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_amount_uses_hundredths_for_every_currency() {
        assert_eq!(format_amount(12_345, "EUR"), "123.45 €");
        assert_eq!(format_amount(12_345, "JPY"), "123.45 JPY");
        assert_eq!(format_amount(12_345, "KRW"), "123.45 KRW");
        assert_eq!(format_amount(0, "KGS"), "0.00 KGS");
        assert_eq!(format_amount(-1, "USD"), "-0.01 $");
        assert_eq!(format_amount(-107, "CHF"), "-1.07 CHF");
        assert_eq!(format_amount(i64::MIN, "RUB"), "-92233720368547758.08 ₽");
        assert_eq!(format_amount(i64::MAX, "JPY"), "92233720368547758.07 JPY");
        assert_eq!(
            format_hundredths(i128::MIN),
            "-1701411834604692317316873037158841057.28"
        );
    }

    #[test]
    fn coverage_keeps_a_one_cent_shortfall_visible_at_large_amounts() {
        let max = i128::from(i64::MAX);
        assert_eq!(
            cost_coverage(i64::MAX, max + 1, Locale::En).as_deref(),
            Some("cost coverage: 99% (deficit: 1%)")
        );
        assert_eq!(
            cost_coverage(i64::MAX, max * 2, Locale::Ru).as_deref(),
            Some("покрытие расходов: 50% (дефицит: 50%)")
        );
        assert_eq!(
            cost_coverage(i64::MAX, 1, Locale::En).as_deref(),
            Some("cost coverage: 922337203685477580700% (9223372036854775807.0×)")
        );
        assert_eq!(cost_coverage(100, 0, Locale::En), None);
    }

    #[test]
    fn boosty_requires_an_explicit_subscriber_list_even_for_zero_income() {
        for json in [
            "{}",
            "[]",
            r#"{"subscribers":null}"#,
            r#"{"subscribers":[],"subscribers":[]}"#,
            r#"{"subscribers":[{"price":false}]}"#,
        ] {
            assert_eq!(snapshot_income(json), None);
        }
        assert_eq!(
            snapshot_income(r#"{"subscribers":[]}"#),
            Some(BoostyIncomeSummary::default())
        );
    }

    #[test]
    fn boosty_read_failure_is_sanitized_and_distinct_from_no_report() {
        let failure = vpnctl_inventory::SqliteInventoryError::Invalid("internal detail".into());
        let (income, warning) = boosty_estimate(Err(failure), Locale::En);
        assert!(income.is_none());
        assert!(warning.0.contains("Could not read the saved Boosty report"));
        assert!(!warning.0.contains("internal detail"));
        assert!(warning.0.contains(r#"href="/admin/boosty?view=sync""#));
        let (income, missing) = boosty_estimate(Ok(None), Locale::Ru);
        assert!(income.is_none());
        assert!(missing.0.contains("Отчёта Boosty пока нет"));
        assert!(!missing.0.contains("Не удалось прочитать"));
    }

    #[test]
    fn boosty_note_dates_the_saved_estimate_and_links_to_sync() {
        let saved = (
            r#"{"subscribers":[]}"#.into(),
            "2024-01-02T03:04:05Z".into(),
        );
        let (income, note) = boosty_estimate(Ok(Some(saved)), Locale::En);
        assert_eq!(income, Some(BoostyIncomeSummary::default()));
        assert!(note.0.contains(r#"<time datetime="2024-01-02T03:04:05"#));
        assert!(note.0.contains("The data may be out of date."));
        assert!(note.0.contains(r#"href="/admin/boosty?view=sync""#));

        let saved = (r#"{"subscribers":[]}"#.into(), "invalid timestamp".into());
        let (_, note) = boosty_estimate(Ok(Some(saved)), Locale::Ru);
        assert!(
            note.0
                .contains("Время последней синхронизации Boosty неизвестно.")
        );
        assert!(!note.0.contains("invalid timestamp"));
    }
}
