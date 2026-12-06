use maud::{Markup, html};

use crate::i18n::{Locale, tr};

mod api;

use api::{ReadIssue, ServersCampSummary, ServerspaceBalance};

const TOP_UP_DAYS: f64 = 7.0;

pub(super) struct Balances {
    serverscamp: Result<ServersCampSummary, ReadIssue>,
    serverspace: Result<ServerspaceBalance, ReadIssue>,
}

impl Balances {
    pub(super) fn render(&self, lang: Locale) -> Markup {
        let serverscamp = match &self.serverscamp {
            Ok(summary) => serverscamp_balance(summary, lang),
            Err(issue) => issue_text(*issue, lang),
        };
        let serverspace = match &self.serverspace {
            Ok(balance) => serverspace_balance(balance, lang),
            Err(issue) => issue_text(*issue, lang),
        };
        let clouding = html! {
            p {
                (tr(lang, "Balance unavailable through the API.", "Баланс недоступен через API."))
            }
        };

        html! {
            section aria-labelledby="provider-balances-heading" style="margin-top: 18px;" {
                h2.ed-sumbar__h #provider-balances-heading style="font-size: 15px;" {
                    (tr(lang, "Provider balances", "Балансы у провайдеров"))
                }
                div.ed-fact-grid style="grid-template-columns: repeat(auto-fit, minmax(min(100%, 220px), 1fr)); margin-top: 8px;" {
                    (provider_card("ServersCamp", "https://platform.serverscamp.com/", &serverscamp, lang))
                    (provider_card("Serverspace", "https://my.serverspace.io/", &serverspace, lang))
                    (provider_card("Clouding", "https://portal.clouding.io/", &clouding, lang))
                }
            }
        }
    }
}

fn provider_card(name: &str, portal: &str, details: &Markup, lang: Locale) -> Markup {
    let link = tr(lang, "Open portal", "Открыть кабинет");
    html! {
        article.ed-fact style="overflow-wrap: anywhere;" {
            h3.ed-sumbar__h style="font-size: 15px;" { (name) }
            (details)
            a.ed-abtn.ed-abtn--secondary.ed-abtn--sm href=(portal) aria-label=(format!("{link} {name}")) {
                (link)
            }
        }
    }
}

fn serverscamp_balance(summary: &ServersCampSummary, lang: Locale) -> Markup {
    let balance = summary.paid_balance_eur;
    let reserve_days = summary.reserve_days();
    let top_up_soon = [summary.runway_days, reserve_days]
        .into_iter()
        .flatten()
        .any(|days| days <= TOP_UP_DAYS);
    html! {
        p {
            (tr(lang, "Paid balance", "Оплаченный баланс")) " · "
            strong { (format_balance(balance, "EUR", lang)) }
        }
        @if let Some(days) = summary.runway_days {
            p { (tr(lang, "Runway reported by ServersCamp", "Срок до исчерпания по данным ServersCamp")) " · " (format_days(days, lang)) }
        } @else {
            p { (tr(lang, "No current hourly VPS spend.", "Сейчас нет почасовых расходов на VPS.")) }
        }
        @if let Some(days) = reserve_days {
            p {
                (tr(
                    lang,
                    "Estimated time until only one month of the current VPS fleet cost is left",
                    "Примерный срок до остатка в размере месячной стоимости текущего парка VPS",
                )) " · " (format_days(days, lang))
            }
        }
        (funding_status(balance, top_up_soon, lang))
    }
}

fn serverspace_balance(account: &ServerspaceBalance, lang: Locale) -> Markup {
    html! {
        p { (tr(lang, "Project", "Проект")) " " (account.project_id) }
        p {
            (tr(lang, "Balance", "Баланс")) " · "
            strong { (format_balance(account.balance, &account.currency, lang)) }
        }
        @if let Some(days) = account.runway_days {
            p {
                (tr(
                    lang,
                    "Estimated runway at the average spend over seven completed days",
                    "Примерный срок до исчерпания при средних расходах за семь завершённых дней",
                )) " · " (format_days(days, lang))
            }
        }
        (funding_status(account.balance, account.runway_days.is_some_and(|days| days <= TOP_UP_DAYS), lang))
    }
}

fn funding_status(balance: f64, top_up_soon: bool, lang: Locale) -> Markup {
    html! {
        @if balance <= 0.0 {
            p style="color: var(--red);" { strong { (tr(lang, "Top up now", "Пополните баланс сейчас")) } }
        } @else if top_up_soon {
            p style="color: var(--warm);" { strong { (tr(lang, "Top up soon", "Скоро потребуется пополнение")) } }
        }
    }
}

fn issue_text(issue: ReadIssue, lang: Locale) -> Markup {
    let text = match issue {
        ReadIssue::NotConfigured => tr(
            lang,
            "API access is not configured.",
            "Доступ к API не настроен.",
        ),
        ReadIssue::InvalidConfig => tr(
            lang,
            "API access configuration is invalid.",
            "Проверьте настройки доступа к API.",
        ),
        ReadIssue::RequestFailed => tr(
            lang,
            "Could not load the balance from the API.",
            "Не удалось получить баланс через API.",
        ),
        ReadIssue::InvalidResponse => tr(
            lang,
            "The API returned invalid balance data.",
            "API вернул некорректные данные о балансе.",
        ),
        ReadIssue::ProjectMismatch => tr(
            lang,
            "The API returned a different project.",
            "API вернул другой проект.",
        ),
    };
    html! { p { (text) } }
}

fn format_balance(balance: f64, currency: &str, lang: Locale) -> String {
    if balance != 0.0 && balance.abs() < 0.01 {
        let operator = if balance > 0.0 { "<" } else { ">" };
        let limit = format_decimal(0.01_f64.copysign(balance), lang);
        format!("{operator}{limit} {currency}")
    } else {
        format!("{} {currency}", format_decimal(balance, lang))
    }
}

fn format_days(days: f64, lang: Locale) -> String {
    format!("{} {}", format_decimal(days, lang), tr(lang, "d", "дн."))
}

fn format_decimal(number: f64, lang: Locale) -> String {
    let number = if number == 0.0 { 0.0 } else { number };
    let text = format!("{number:.2}");
    match lang {
        Locale::En => text,
        Locale::Ru => text.replace('.', ","),
    }
}

#[cfg(test)]
mod tests;
