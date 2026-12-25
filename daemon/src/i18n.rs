use axum::http::HeaderMap;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Locale {
    #[default]
    En,
    Ru,
}

impl Locale {
    pub fn from_request(headers: &HeaderMap) -> Self {
        for cookie_hdr in headers.get_all("cookie") {
            let Ok(raw) = cookie_hdr.to_str() else {
                continue;
            };
            for kv in raw.split(';') {
                let kv = kv.trim();
                if let Some(val) = kv.strip_prefix("vpnctl_lang=") {
                    return match val {
                        "ru" => Locale::Ru,
                        _ => Locale::En,
                    };
                }
            }
        }
        if let Some(al) = headers.get("accept-language").and_then(|v| v.to_str().ok()) {
            let first = al.split(',').next().unwrap_or("").trim();
            if first.starts_with("ru") {
                return Locale::Ru;
            }
        }
        Locale::En
    }

    pub fn from_lang_code(code: Option<&str>) -> Self {
        match code {
            Some("ru") => Locale::Ru,
            _ => Locale::En,
        }
    }

    pub fn cookie_value(self) -> &'static str {
        match self {
            Locale::En => "en",
            Locale::Ru => "ru",
        }
    }

    pub fn html_lang(self) -> &'static str {
        match self {
            Locale::En => "en",
            Locale::Ru => "ru",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum K {
    MastSubtitle,
    NavPrimary,
    NavMenu,
    NavSearch,
    NavSignOut,
    NavDashboard,
    NavMonitoring,
    NavServers,
    NavUsers,
    NavAudit,
    NavAlerts,
    NavSettings,
    NavBoosty,
    NavCorp,
    NavOperator,
    FootStack,

    BtnDeploy,
    BtnSave,
    BtnHide,
    BtnUnhide,
    BtnBlock,
    BtnUnblock,
    BtnDisable,
    BtnEnable,
    BtnAck,
    BtnFilter,
    BtnReset,
    BtnExportCsv,

    PageDashboard,
    PageMonitoring,
    PageServers,
    PageUsers,
    PageAudit,
    PageAlerts,
    PageSettings,
    EyebrowServerAccess,
    EyebrowEnabledProtocols,
    EyebrowHeavyUsers,
    EyebrowAlertsLimit,
    EyebrowLiveStats,
    EyebrowTrustedFingerprint,

    EyebrowKernelRollup,
    KernelRollupOnTarget,
    KernelRollupStale,
    KernelRollupNoData,

    EyebrowDriftDetail,

    EyebrowPresence,
}

pub fn tr(loc: Locale, en: &'static str, ru: &'static str) -> &'static str {
    match loc {
        Locale::En => en,
        Locale::Ru => ru,
    }
}

pub fn n_of(
    loc: Locale,
    n: u64,
    en_one: &'static str,
    en_many: &'static str,
    ru_one: &'static str,
    ru_few: &'static str,
    ru_many: &'static str,
) -> String {
    format!(
        "{n} {}",
        noun_for(loc, n, en_one, en_many, ru_one, ru_few, ru_many)
    )
}

pub fn noun_for(
    loc: Locale,
    n: u64,
    en_one: &'static str,
    en_many: &'static str,
    ru_one: &'static str,
    ru_few: &'static str,
    ru_many: &'static str,
) -> &'static str {
    match loc {
        Locale::En => {
            if n == 1 {
                en_one
            } else {
                en_many
            }
        }
        Locale::Ru => {
            let last_two = n % 100;
            let last = n % 10;
            if (11..=14).contains(&last_two) {
                ru_many
            } else if last == 1 {
                ru_one
            } else if (2..=4).contains(&last) {
                ru_few
            } else {
                ru_many
            }
        }
    }
}

pub fn t(loc: Locale, k: K) -> &'static str {
    use K::*;
    use Locale::*;
    match (loc, k) {
        (En, MastSubtitle) => "— a daily report from your fleet",
        (Ru, MastSubtitle) => "— ежедневный отчёт по твоему парку серверов",
        (En, NavPrimary) => "Main navigation",
        (Ru, NavPrimary) => "Основная навигация",
        (En, NavMenu) => "Menu",
        (Ru, NavMenu) => "Меню",
        (En, NavSearch) => "Search",
        (Ru, NavSearch) => "Поиск",
        (En, NavSignOut) => "Sign out",
        (Ru, NavSignOut) => "Выйти",
        (En, NavDashboard) => "Dashboard",
        (Ru, NavDashboard) => "Дашборд",
        (En, NavMonitoring) => "Monitoring",
        (Ru, NavMonitoring) => "Мониторинг",
        (En, NavServers) => "Servers",
        (Ru, NavServers) => "Серверы",
        (En, NavUsers) => "Users",
        (Ru, NavUsers) => "Пользователи",
        (En, NavAudit) => "Audit",
        (Ru, NavAudit) => "Аудит",
        (En, NavAlerts) => "Alerts",
        (Ru, NavAlerts) => "Алерты",
        (En, NavSettings) => "Settings",
        (Ru, NavSettings) => "Настройки",
        (En, NavBoosty) | (Ru, NavBoosty) => "Boosty",
        (En, NavCorp) | (Ru, NavCorp) => "Corp",
        (En, NavOperator) => "operator",
        (Ru, NavOperator) => "оператор",
        (En, FootStack) => "· axum + maud",
        (Ru, FootStack) => "· axum + maud",

        (En, BtnDeploy) => "deploy →",
        (Ru, BtnDeploy) => "деплой →",
        (En, BtnSave) => "save",
        (Ru, BtnSave) => "сохранить",
        (En, BtnHide) => "hide",
        (Ru, BtnHide) => "скрыть",
        (En, BtnUnhide) => "unhide",
        (Ru, BtnUnhide) => "показать",
        (En, BtnBlock) => "block",
        (Ru, BtnBlock) => "заблокировать",
        (En, BtnUnblock) => "unblock",
        (Ru, BtnUnblock) => "разблокировать",
        (En, BtnDisable) => "disable",
        (Ru, BtnDisable) => "выключить",
        (En, BtnEnable) => "enable",
        (Ru, BtnEnable) => "включить",
        (En, BtnAck) => "ack",
        (Ru, BtnAck) => "принять",
        (En, BtnFilter) => "filter",
        (Ru, BtnFilter) => "фильтр",
        (En, BtnReset) => "reset",
        (Ru, BtnReset) => "сброс",
        (En, BtnExportCsv) => "export csv",
        (Ru, BtnExportCsv) => "экспорт csv",

        (En, PageDashboard) => "Dashboard",
        (Ru, PageDashboard) => "Дашборд",
        (En, PageMonitoring) => "Monitoring",
        (Ru, PageMonitoring) => "Мониторинг",
        (En, PageServers) => "Servers",
        (Ru, PageServers) => "Серверы",
        (En, PageUsers) => "Users",
        (Ru, PageUsers) => "Пользователи",
        (En, PageAudit) => "Audit log",
        (Ru, PageAudit) => "Журнал аудита",
        (En, PageAlerts) => "Alerts",
        (Ru, PageAlerts) => "Алерты",
        (En, PageSettings) => "Settings",
        (Ru, PageSettings) => "Настройки",
        (En, EyebrowServerAccess) => "Server access",
        (Ru, EyebrowServerAccess) => "Доступ к серверам",
        (En, EyebrowEnabledProtocols) => "Enabled protocols",
        (Ru, EyebrowEnabledProtocols) => "Включённые протоколы",
        (En, EyebrowHeavyUsers) => "Heavy users · last 24h",
        (Ru, EyebrowHeavyUsers) => "Тяжёлые пользователи · за 24ч",
        (En, EyebrowAlertsLimit) => "Limit alerts",
        (Ru, EyebrowAlertsLimit) => "Лимит-алерты",
        (En, EyebrowLiveStats) => "Live VPN stats · last 24h",
        (Ru, EyebrowLiveStats) => "Живая статистика VPN · за 24ч",
        (En, EyebrowTrustedFingerprint) => "Trusted host fingerprint",
        (Ru, EyebrowTrustedFingerprint) => "Доверенный отпечаток хоста",

        (En, EyebrowKernelRollup) => "Kernel rollup · sing-box",
        (Ru, EyebrowKernelRollup) => "Версии ядер · sing-box",
        (En, KernelRollupOnTarget) => "on target",
        (Ru, KernelRollupOnTarget) => "на целевой",
        (En, KernelRollupStale) => "stale",
        (Ru, KernelRollupStale) => "устаревших",
        (En, KernelRollupNoData) => {
            "No on-node version data yet — versions land on the next health probe."
        }
        (Ru, KernelRollupNoData) => {
            "Версий с нод ещё нет — появятся на следующей проверке здоровья."
        }

        (En, EyebrowDriftDetail) => "Drift detail · on-node UUIDs",
        (Ru, EyebrowDriftDetail) => "Детальный дрейф · UUID на ноде",

        (En, EyebrowPresence) => "Presence",
        (Ru, EyebrowPresence) => "Присутствие",
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use axum::http::HeaderMap;

    fn hm(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            let name = axum::http::header::HeaderName::from_bytes(k.as_bytes())
                .expect("test header name must be ASCII");
            let val = axum::http::HeaderValue::from_str(v)
                .expect("test header value must be valid bytes");
            h.append(name, val);
        }
        h
    }

    #[test]
    fn locale_selection_and_tr_table() {
        let lang_cases = [
            (Some("ru"), Locale::Ru),
            (Some("en"), Locale::En),
            (Some("de"), Locale::En),
            (Some(""), Locale::En),
            (None, Locale::En),
        ];
        for (code, expected) in lang_cases {
            assert_eq!(
                Locale::from_lang_code(code),
                expected,
                "from_lang_code({code:?})"
            );
        }

        let request_cases: [(&[(&str, &str)], Locale); 11] = [
            (&[], Locale::En),
            (
                &[
                    ("cookie", "vpnctl_lang=ru; other=foo"),
                    ("accept-language", "en-US,en;q=0.9"),
                ],
                Locale::Ru,
            ),
            (
                &[
                    ("cookie", "vpnctl_lang=en"),
                    ("accept-language", "ru-RU,ru;q=0.9"),
                ],
                Locale::En,
            ),
            (
                &[("accept-language", "ru-RU,ru;q=0.9,en;q=0.8")],
                Locale::Ru,
            ),
            (&[("accept-language", "ru")], Locale::Ru),
            (&[("accept-language", "en-US,en;q=0.9")], Locale::En),
            (&[("cookie", "vpnctl_lang=de")], Locale::En),
            (&[("cookie", "vpnctl_lang")], Locale::En),
            (
                &[("cookie", "foo=bar; vpnctl_lang=ru; baz=qux")],
                Locale::Ru,
            ),
            (
                &[
                    ("cookie", "other=123; vpnctl_lang=ru"),
                    ("cookie", "vpnctl_lang=en"),
                ],
                Locale::Ru,
            ),
            (
                &[("cookie", "foo=bar"), ("cookie", "vpnctl_lang=ru")],
                Locale::Ru,
            ),
        ];
        for (headers, expected) in request_cases {
            assert_eq!(
                Locale::from_request(&hm(headers)),
                expected,
                "from_request({headers:?})"
            );
        }

        for (locale, expected) in [(Locale::En, "Hello"), (Locale::Ru, "Привет")] {
            assert_eq!(tr(locale, "Hello", "Привет"), expected, "tr({locale:?})");
        }
    }

    #[test]
    fn translation_table_covers_every_key_for_both_locales() {
        let pairs = [
            (K::NavDashboard, "Dashboard", "Дашборд"),
            (K::NavServers, "Servers", "Серверы"),
            (K::NavSettings, "Settings", "Настройки"),
            (K::BtnDeploy, "deploy →", "деплой →"),
            (K::BtnHide, "hide", "скрыть"),
            (K::BtnSave, "save", "сохранить"),
            (K::EyebrowServerAccess, "Server access", "Доступ к серверам"),
            (
                K::EyebrowDriftDetail,
                "Drift detail · on-node UUIDs",
                "Детальный дрейф · UUID на ноде",
            ),
            (K::EyebrowPresence, "Presence", "Присутствие"),
        ];
        for (k, en, ru) in pairs {
            assert_eq!(t(Locale::En, k), en, "EN mismatch for {k:?}");
            assert_eq!(t(Locale::Ru, k), ru, "RU mismatch for {k:?}");
            assert_ne!(en, ru, "expected EN != RU for {k:?}");
        }
    }

    #[test]
    fn plural_declension_table() {
        let cases: [(Locale, u64, &str); 13] = [
            (Locale::En, 1, "1 country"),
            (Locale::En, 2, "2 countries"),
            (Locale::En, 0, "0 countries"),
            (Locale::Ru, 1, "1 страна"),
            (Locale::Ru, 2, "2 страны"),
            (Locale::Ru, 4, "4 страны"),
            (Locale::Ru, 5, "5 стран"),
            (Locale::Ru, 11, "11 стран"),
            (Locale::Ru, 12, "12 стран"),
            (Locale::Ru, 21, "21 страна"),
            (Locale::Ru, 22, "22 страны"),
            (Locale::Ru, 111, "111 стран"),
            (Locale::Ru, 33, "33 страны"),
        ];
        for (locale, n, expected) in cases {
            assert_eq!(
                n_of(
                    locale,
                    n,
                    "country",
                    "countries",
                    "страна",
                    "страны",
                    "стран",
                ),
                expected,
                "n_of({locale:?}, {n})"
            );
        }
    }
}
