use maud::{Markup, html};
use vpnctl_inventory::{MeteredBillingCadence, ServerMeteredBilling};

use crate::handlers::admin::icons::icon;
use crate::i18n::{Locale, tr};

fn cadence_label(cadence: MeteredBillingCadence, lang: Locale) -> &'static str {
    match cadence {
        MeteredBillingCadence::Hourly => tr(lang, "Hourly", "Почасовая оплата"),
        MeteredBillingCadence::TenMinutes => tr(lang, "Every 10 minutes", "Каждые 10 минут"),
    }
}

fn exact_decimal(micros: i64) -> String {
    let units = micros / 1_000_000;
    let fraction = micros % 1_000_000;
    if fraction == 0 {
        units.to_string()
    } else {
        let digits = format!("{fraction:06}");
        format!("{units}.{}", digits.trim_end_matches('0'))
    }
}

pub(crate) fn metered_billing_terms(billing: &ServerMeteredBilling, lang: Locale) -> Markup {
    html! {
        b { (exact_decimal(billing.monthly_estimate_micros)) " " (billing.currency) }
        " " (tr(lang, "/mo estimate", "/мес (оценка)"))
        br;
        (cadence_label(billing.cadence, lang))
        @if let Some(hourly_rate) = billing.hourly_rate_micros {
            " · " (exact_decimal(hourly_rate)) " " (billing.currency)
            " " (tr(lang, "/hr", "/ч"))
        }
    }
}

pub(crate) fn metered_billing_editor(
    sid_enc: &str,
    return_to: &str,
    current: Option<&ServerMeteredBilling>,
    lang: Locale,
) -> Markup {
    let cadence_id = format!("metered-{sid_enc}-cadence");
    let rate_id = format!("metered-{sid_enc}-hourly-rate");
    let rate_hint_id = format!("metered-{sid_enc}-hourly-rate-hint");
    let estimate_id = format!("metered-{sid_enc}-estimate");
    let currency_id = format!("metered-{sid_enc}-currency");
    let cadence = current.map_or(MeteredBillingCadence::Hourly, |b| b.cadence);

    let form = html! {
        form.ed-form method="post" action=(format!("/admin/servers/{sid_enc}/billing")) {
            input type="hidden" name="return_to" value=(return_to);
            input type="hidden" name="billing_mode" value="metered";
            div.ed-form-grid {
                div.ed-form-row {
                    label.ed-form-label for=(cadence_id) { (tr(lang, "Billing interval", "Интервал тарификации")) }
                    select.ed-field id=(cadence_id) name="cadence" {
                        @for option in [MeteredBillingCadence::Hourly, MeteredBillingCadence::TenMinutes] {
                            option value=(option.as_str()) selected[option == cadence] {
                                (cadence_label(option, lang))
                            }
                        }
                    }
                }
                div.ed-form-row {
                    label.ed-form-label for=(currency_id) { (tr(lang, "Currency", "Валюта")) }
                    input.ed-field id=(currency_id) type="text" name="currency" required
                        maxlength="3" pattern="[A-Za-z]{3}"
                        value=(current.map_or("EUR", |b| b.currency.as_str()));
                }
                div.ed-form-row {
                    label.ed-form-label for=(estimate_id) { (tr(lang, "Monthly estimate", "Оценка за месяц")) }
                    input.ed-field id=(estimate_id) type="text" inputmode="decimal" name="monthly_estimate" required
                        value=(current.map(|b| exact_decimal(b.monthly_estimate_micros)).unwrap_or_default());
                }
                div.ed-form-row {
                    label.ed-form-label for=(rate_id) { (tr(lang, "Hourly rate", "Ставка за час")) }
                    input.ed-field id=(rate_id) type="text" inputmode="decimal" name="hourly_rate"
                        aria-describedby=(rate_hint_id)
                        value=(current.and_then(|b| b.hourly_rate_micros).map(exact_decimal).unwrap_or_default());
                    p.ed-form-hint id=(rate_hint_id) {
                        (tr(lang, "Required for hourly billing. Leave blank for 10-minute billing.",
                            "Обязательна для почасовой оплаты. Для оплаты каждые 10 минут оставьте поле пустым."))
                    }
                }
            }
            div.ed-form-actions {
                button.ed-btn-primary type="submit" {
                    (icon("check")) (tr(lang, "Save metered billing", "Сохранить параметры оплаты"))
                }
            }
        }
    };

    if current.is_some() {
        form
    } else {
        html! {
            details {
                summary { (tr(lang, "Metered billing", "Оплата по потреблению")) }
                (form)
            }
        }
    }
}
