use std::collections::BTreeMap;
use std::time::Duration;

use serde::de::{DeserializeOwned, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;
use vpnctl_inventory::{CurrencyRate, SqliteInventory, positive_decimal_units};

const PRIMARY_RATES_URL: &str = "https://api.frankfurter.dev/v2/rates?base=EUR";
const FALLBACK_RATES_URL: &str = "https://open.er-api.com/v6/latest/EUR";

// Two sequential requests must leave time for storage in the 15s admin route.
const PROVIDER_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const DEFAULT_REFRESH_INTERVAL_SECS: u64 = 12 * 3600;

/// Every ingested pair is EUR-based; quotes are the other side of the pair.
const RATE_BASE: &str = "EUR";

#[derive(Debug, Deserialize)]
struct FrankfurterEntry {
    base: String,
    quote: String,
    rate: ProviderRate,
}

#[derive(Debug, Deserialize)]
struct OpenErApiResponse {
    result: String,
    base_code: String,
    #[serde(deserialize_with = "quote_pairs")]
    rates: Vec<(String, ProviderRate)>,
}

// A valid JSON number can be unusable for a single quote. Any other JSON
// type is a schema error, even for an identity pair we would otherwise skip.
#[derive(Debug)]
struct ProviderRate {
    micros: Option<i64>,
}

impl<'de> Deserialize<'de> for ProviderRate {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let number = <&RawValue>::deserialize(deserializer)?.get();
        let micros = match number.bytes().next() {
            Some(b'0'..=b'9') => positive_decimal_units(number, 6).filter(|&micros| micros > 0),
            Some(b'-') => None,
            _ => return Err(serde::de::Error::custom("expected a numeric exchange rate")),
        };
        Ok(Self { micros })
    }
}

// Serde accepts positional arrays for named structs. Require the actual
// provider object so an array cannot assign a base by field position.
struct RateObject<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for RateObject<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = <&RawValue>::deserialize(deserializer)?.get();
        if !raw.starts_with('{') {
            return Err(serde::de::Error::custom("expected a rate object"));
        }
        serde_json::from_str(raw)
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

// Collect map entries before normalizing them. Deserializing into a map
// directly would silently discard duplicate keys before validation.
fn quote_pairs<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<(String, ProviderRate)>, D::Error> {
    struct Pairs;
    impl<'map> Visitor<'map> for Pairs {
        type Value = Vec<(String, ProviderRate)>;

        fn expecting(&self, writer: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            writer.write_str("a currency rates object")
        }

        fn visit_map<M: MapAccess<'map>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut pairs = Vec::new();
            while let Some(pair) = map.next_entry()? {
                pairs.push(pair);
            }
            Ok(pairs)
        }
    }
    deserializer.deserialize_map(Pairs)
}

// Only static failure categories may cross the provider boundary. Transport
// and deserialization errors can contain the request URL or response data.
type FetchResult<T> = Result<T, &'static str>;

/// Quote currency -> rate in micros, for validated EUR-based pairs only.
type ValidRates = BTreeMap<String, i64>;

fn validate_quotes(
    quotes: impl IntoIterator<Item = (String, ProviderRate)>,
) -> FetchResult<ValidRates> {
    let mut rates = ValidRates::new();
    for (mut quote, rate) in quotes {
        if quote.len() != 3 || !quote.bytes().all(|b| b.is_ascii_alphabetic()) {
            return Err("invalid quote currency");
        }
        quote.make_ascii_uppercase();
        if quote == RATE_BASE {
            continue;
        }
        let Some(micros) = rate.micros else {
            continue;
        };
        if rates.insert(quote, micros).is_some() {
            return Err("duplicate quote currency");
        }
    }
    if rates.is_empty() {
        return Err("no usable EUR-based rates");
    }
    Ok(rates)
}

pub async fn refresh_exchange_rates(inv: &SqliteInventory) -> anyhow::Result<usize> {
    refresh_exchange_rates_from_urls(inv, PRIMARY_RATES_URL, FALLBACK_RATES_URL).await
}

pub async fn refresh_exchange_rates_from_urls(
    inv: &SqliteInventory,
    primary_url: &str,
    fallback_url: &str,
) -> anyhow::Result<usize> {
    let client = vpnctl_http::client_builder()?
        .timeout(PROVIDER_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| anyhow::anyhow!("could not initialize exchange rate client"))?;

    let (rates, provider) = match fetch_frankfurter_from_url(&client, primary_url).await {
        Ok(rates) => (rates, "frankfurter"),
        Err(primary_err) => {
            tracing::warn!(
                target = "vpnctld::currency",
                reason = primary_err,
                "frankfurter rate fetch rejected; trying open-er-api"
            );
            match fetch_open_er_api_from_url(&client, fallback_url).await {
                Ok(rates) => (rates, "open-er-api"),
                Err(fallback_err) => {
                    tracing::warn!(
                        target = "vpnctld::currency",
                        reason = fallback_err,
                        "open-er-api rate fetch rejected"
                    );
                    anyhow::bail!(
                        "exchange rate refresh failed: frankfurter: {primary_err}; open-er-api: {fallback_err}"
                    );
                }
            }
        }
    };

    let now_utc = chrono::Utc::now().to_rfc3339();
    let mut stored_count = 0usize;
    let total = rates.len();

    for (quote, rate_micros) in rates {
        let rate_row = CurrencyRate {
            base_currency: RATE_BASE.to_string(),
            target_currency: quote,
            rate_micros,
            source: provider.to_string(),
            fetched_at: now_utc.clone(),
        };

        if inv.upsert_currency_rate(&rate_row).await.is_ok() {
            stored_count += 1;
        }
    }

    if stored_count < total {
        tracing::warn!(
            target = "vpnctld::currency",
            provider,
            failed = total - stored_count,
            "failed to store exchange rates"
        );
    }
    if stored_count == 0 {
        anyhow::bail!("no exchange rates were stored from {provider}");
    }

    tracing::info!(
        target = "vpnctld::currency",
        provider = %provider,
        count = stored_count,
        "successfully refreshed exchange rates"
    );

    Ok(stored_count)
}

async fn fetch_document<T: DeserializeOwned>(
    client: &reqwest::Client,
    url: &str,
) -> FetchResult<T> {
    let mut response = client.get(url).send().await.map_err(|_| "request failed")?;
    if !response.status().is_success() {
        return Err("unsuccessful HTTP status");
    }
    if response
        .content_length()
        .is_some_and(|size| size > MAX_RESPONSE_BYTES as u64)
    {
        return Err("response too large");
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| "body read failed")? {
        if chunk.len() > MAX_RESPONSE_BYTES - body.len() {
            return Err("response too large");
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| "malformed rate document")
}

async fn fetch_frankfurter_from_url(
    client: &reqwest::Client,
    url: &str,
) -> FetchResult<ValidRates> {
    let entries: Vec<RateObject<FrankfurterEntry>> = fetch_document(client, url).await?;
    if entries
        .iter()
        .any(|RateObject(entry)| entry.base != RATE_BASE)
    {
        return Err("unexpected base currency");
    }
    validate_quotes(
        entries
            .into_iter()
            .map(|RateObject(entry)| (entry.quote, entry.rate)),
    )
}

async fn fetch_open_er_api_from_url(
    client: &reqwest::Client,
    url: &str,
) -> FetchResult<ValidRates> {
    let RateObject(data): RateObject<OpenErApiResponse> = fetch_document(client, url).await?;
    if data.result != "success" {
        return Err("unsuccessful provider result");
    }
    if data.base_code != RATE_BASE {
        return Err("unexpected base currency");
    }
    validate_quotes(data.rates)
}

pub fn spawn_exchange_rate_poller(inv: SqliteInventory) -> tokio::task::JoinHandle<()> {
    use tokio::time::{MissedTickBehavior, interval};

    tokio::spawn(async move {
        let mut tick = interval(Duration::from_secs(DEFAULT_REFRESH_INTERVAL_SECS));
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        tick.tick().await;

        tokio::time::sleep(Duration::from_secs(30)).await;

        let should_initial = match inv.get_currency_settings().await {
            Ok(s) => s.auto_refresh,
            Err(_) => false,
        };

        if should_initial && refresh_exchange_rates(&inv).await.is_err() {
            tracing::warn!(
                target = "vpnctld::currency",
                "initial exchange rate refresh failed; cached rates will be used"
            );
        }
        if inv.advance_auto_renew_servers().await.is_err() {
            tracing::warn!(
                target = "vpnctld::currency",
                "initial auto-advance of server billing cycles failed"
            );
        }

        loop {
            tick.tick().await;

            let should_refresh = match inv.get_currency_settings().await {
                Ok(s) => s.auto_refresh,
                Err(_) => false,
            };

            if should_refresh && refresh_exchange_rates(&inv).await.is_err() {
                tracing::warn!(
                    target = "vpnctld::currency",
                    "periodic exchange rate refresh failed; existing cached rates preserved"
                );
            }
            if inv.advance_auto_renew_servers().await.is_err() {
                tracing::warn!(
                    target = "vpnctld::currency",
                    "periodic auto-advance of server billing cycles failed"
                );
            }
        }
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::{Body, Bytes};
    use axum::http::StatusCode;
    use axum::routing::get;
    use std::convert::Infallible;
    use tempfile::TempDir;

    // Shape of a live Frankfurter v2 `?base=EUR` reply.
    const FRANKFURTER_OK: &str = r#"[
        {"date":"2026-12-12","base":"EUR","quote":"USD","rate":1.0855},
        {"date":"2026-12-12","base":"EUR","quote":"RUB","rate":89.5}
    ]"#;

    // Shape of a live open.er-api.com `/v6/latest/EUR` reply (rates include EUR).
    const OPEN_ER_OK: &str = r#"{
        "result":"success","base_code":"EUR","time_last_update_unix":1,
        "rates":{"EUR":1.0,"USD":1.1,"RUB":90.25,"ZZZ":0.0}
    }"#;

    struct MockProviders {
        primary_url: String,
        fallback_url: String,
        server: tokio::task::JoinHandle<()>,
    }

    impl MockProviders {
        async fn refresh(&self, inv: &SqliteInventory) -> anyhow::Result<usize> {
            refresh_exchange_rates_from_urls(inv, &self.primary_url, &self.fallback_url).await
        }
    }

    impl Drop for MockProviders {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    async fn mock_providers(
        primary: (StatusCode, &str),
        fallback: (StatusCode, &str),
    ) -> MockProviders {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        // The primary sends Content-Length. The fallback streams without it.
        let primary = (primary.0, primary.1.to_owned());
        let (status, body) = (fallback.0, Bytes::copy_from_slice(fallback.1.as_bytes()));
        let app = Router::new()
            .route("/primary", get(move || async move { primary }))
            .route(
                "/fallback",
                get(move || async move {
                    let split = body.len() / 2;
                    let chunks = [
                        Ok::<_, Infallible>(body.slice(..split)),
                        Ok(body.slice(split..)),
                    ];
                    (status, Body::from_stream(tokio_stream::iter(chunks)))
                }),
            );
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        MockProviders {
            primary_url: format!("{base}/primary"),
            fallback_url: format!("{base}/fallback"),
            server,
        }
    }

    async fn inventory() -> (TempDir, SqliteInventory) {
        let dir = TempDir::new().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .expect("open");
        (dir, inv)
    }

    async fn stored_pairs(inv: &SqliteInventory) -> Vec<(String, i64, String)> {
        let mut rows: Vec<(String, i64, String)> = inv
            .list_currency_rates()
            .await
            .unwrap()
            .into_iter()
            .map(|r| (r.target_currency, r.rate_micros, r.source))
            .collect();
        rows.sort();
        rows
    }

    #[tokio::test]
    async fn stalled_providers_time_out_before_the_router_without_echoing_urls() {
        let (_dir, inv) = inventory().await;
        // A local listener that never replies lets both deadlines elapse on
        // Tokio's clock, without relying on a particular port being unused.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/private-path", listener.local_addr().unwrap());
        tokio::time::pause();
        let started = tokio::time::Instant::now();
        let err = tokio::time::timeout(
            Duration::from_secs(15),
            refresh_exchange_rates_from_urls(&inv, &url, &url),
        )
        .await
        .expect("both attempts must fit in the router budget")
        .expect_err("neither provider replied");
        let elapsed = started.elapsed();
        tokio::time::resume();
        assert!((Duration::from_secs(10)..Duration::from_secs(11)).contains(&elapsed));
        let message = format!("{err:#}");
        assert!(!message.contains("private-path") && !message.contains("127.0.0.1"));
        assert!(inv.list_currency_rates().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn frankfurter_rates_are_validated_and_stored() {
        let (_dir, inv) = inventory().await;
        let mock = mock_providers(
            (StatusCode::OK, FRANKFURTER_OK),
            (StatusCode::OK, OPEN_ER_OK),
        )
        .await;

        let stored = mock.refresh(&inv).await.unwrap();
        assert_eq!(stored, 2);
        assert_eq!(
            stored_pairs(&inv).await,
            vec![
                ("RUB".to_string(), 89_500_000, "frankfurter".to_string()),
                ("USD".to_string(), 1_085_500, "frankfurter".to_string()),
            ]
        );
    }

    #[tokio::test]
    async fn unusable_primary_rates_use_fallback() {
        let (_dir, inv) = inventory().await;
        // Zero, negative and identity rates carry no usable quote.
        let primary = r#"[
            {"base":"EUR","quote":"USD","rate":0.0},
            {"base":"EUR","quote":"RUB","rate":-1.5},
            {"base":"EUR","quote":"EUR","rate":1.0}
        ]"#;
        let mock = mock_providers((StatusCode::OK, primary), (StatusCode::OK, OPEN_ER_OK)).await;

        let stored = mock.refresh(&inv).await.unwrap();
        assert_eq!(stored, 2, "only the two real fallback quotes are usable");
        assert_eq!(
            stored_pairs(&inv).await,
            vec![
                ("RUB".to_string(), 90_250_000, "open-er-api".to_string()),
                ("USD".to_string(), 1_100_000, "open-er-api".to_string()),
            ],
            "EUR=1 identity and ZZZ=0 rates must not be stored"
        );
    }

    #[tokio::test]
    async fn malformed_primary_documents_use_fallback_before_any_writes() {
        let (_dir, inv) = inventory().await;
        for primary in [
            r#"[{"base":"EUR","quote":"GBP","rate":0.9},{"base":"USD","quote":"RUB","rate":89.5}]"#,
            r#"[{"quote":"GBP","rate":1.0}]"#,
            r#"[{"base":"EUR","quote":"US","rate":1.0}]"#,
            r#"[{"base":"EUR","quote":"US1","rate":1.1}]"#,
            r#"[{"base":"EUR","quote":"USD","rate":1.0},{"base":"EUR","quote":"usd","rate":1.1}]"#,
            r#"[["EUR","USD",1.0]]"#,
            r#"[{"message":"not found"}]"#,
            "[]",
            "{",
        ] {
            let mock =
                mock_providers((StatusCode::OK, primary), (StatusCode::OK, OPEN_ER_OK)).await;
            assert_eq!(mock.refresh(&inv).await.expect("fallback must succeed"), 2);
            let rates = inv.list_currency_rates().await.unwrap();
            assert_eq!(rates.len(), 2);
            assert!(rates.iter().all(|row| row.source == "open-er-api"));
        }
    }

    #[tokio::test]
    async fn bounds_apply_to_declared_and_streamed_documents_before_parsing() {
        let (_dir, inv) = inventory().await;
        let padding = |json: &str| format!("{json}{}", " ".repeat(MAX_RESPONSE_BYTES - json.len()));
        let primary = padding(FRANKFURTER_OK) + " ";
        let fallback = padding(OPEN_ER_OK);
        let mock = mock_providers((StatusCode::OK, &primary), (StatusCode::OK, &fallback)).await;
        assert_eq!(mock.refresh(&inv).await.unwrap(), 2);
        let cached = inv.list_currency_rates().await.unwrap();
        assert!(cached.iter().all(|rate| rate.source == "open-er-api"));

        let oversized = fallback + " ";
        let mock = mock_providers((StatusCode::OK, &primary), (StatusCode::OK, &oversized)).await;
        let err = mock
            .refresh(&inv)
            .await
            .expect_err("both bodies exceed the limit");
        assert_eq!(err.to_string().matches("response too large").count(), 2);
        assert_eq!(inv.list_currency_rates().await.unwrap(), cached);
    }

    #[test]
    fn json_numbers_round_to_micros_once_with_exact_ties() {
        for (token, expected) in [
            ("1.0000024999999999999999999", 1_000_002),
            ("1.0000025", 1_000_003),
            ("10000025e-7", 1_000_003),
            ("0.10000025E+1", 1_000_003),
            ("9.9999995", 10_000_000),
            ("0.0000005", 1),
            ("5e-7", 1),
            ("1e12", 1_000_000_000_000_000_000),
            ("9223372036854.7758065", i64::MAX),
            ("9223372036854.775807", i64::MAX),
            ("9223372036854.77580749999999", i64::MAX),
            ("9223372036854775807E-6", i64::MAX),
        ] {
            let rate = serde_json::from_str::<ProviderRate>(token).unwrap();
            assert_eq!(rate.micros, Some(expected), "{token}");
        }
        for token in [
            "-1",
            "-0",
            "0.0",
            "0.000000499999999999999",
            "4.999999999e-7",
            "9223372036854.7758075",
            "9223372036854.775808",
            "1e13",
            "1e400",
            "1e-400",
            "1e9223372036854775807",
            "1e-9223372036854775808",
            "1e+9223372036854775808",
            "1e-9223372036854775809",
        ] {
            let rate = serde_json::from_str::<ProviderRate>(token).unwrap();
            assert_eq!(rate.micros, None, "{token}");
        }
    }

    #[test]
    fn long_mantissas_can_cancel_large_exponents_without_expanding_them() {
        let zeros = "0".repeat(4096);
        for (token, expected) in [
            (format!("0.{zeros}5e+4090"), Some(1)),
            (format!("10000025{zeros}e-4103"), Some(1_000_003)),
            (format!("1e+{zeros}0"), Some(1_000_000)),
            (format!("1e{}", "9".repeat(4096)), None),
        ] {
            assert_eq!(
                serde_json::from_str::<ProviderRate>(&token).unwrap().micros,
                expected
            );
        }
    }

    #[tokio::test]
    async fn both_providers_keep_exact_quotes_beside_extreme_json_numbers() {
        let (_dir, inv) = inventory().await;
        let primary = r#"[
            {"base":"EUR","quote":"GBP","rate":1e400},
            {"base":"EUR","quote":"JPY","rate":0.0000005},
            {"base":"EUR","quote":"RUB","rate":9223372036854.775807},
            {"base":"EUR","quote":"SEK","rate":1e-400},
            {"base":"EUR","quote":"USD","rate":1.0000025},
            {"base":"EUR","quote":"CHF","rate":9223372036854.7758075}
        ]"#;
        let fallback = r#"{"result":"success","base_code":"EUR","rates":{
            "GBP":1e400,"JPY":5E-7,"RUB":9223372036854775807e-6,
            "SEK":1e-400,"USD":0.10000025E+1,"CHF":9223372036854.7758075
        }}"#;
        let unusable = r#"[{"base":"EUR","quote":"GBP","rate":1e400}]"#;
        for (first, second, source) in [
            (primary, OPEN_ER_OK, "frankfurter"),
            (unusable, fallback, "open-er-api"),
        ] {
            let mock = mock_providers((StatusCode::OK, first), (StatusCode::OK, second)).await;
            assert_eq!(mock.refresh(&inv).await.unwrap(), 3);
            assert_eq!(
                stored_pairs(&inv).await,
                vec![
                    ("JPY".to_string(), 1, source.to_string()),
                    ("RUB".to_string(), i64::MAX, source.to_string()),
                    ("USD".to_string(), 1_000_003, source.to_string()),
                ]
            );
        }
    }

    #[tokio::test]
    async fn nonnumeric_rates_reject_the_whole_document_even_with_usable_siblings() {
        let (_dir, inv) = inventory().await;
        for invalid in [r#""1.25""#, "null", "false", "[]", "{}", "1e+", "01", "NaN"] {
            let primary = r#"[{"base":"EUR","quote":"USD","rate":1.1},{"base":"EUR","quote":"GBP","rate":VALUE}]"#
                .replace("VALUE", invalid);
            let fallback =
                r#"{"result":"success","base_code":"EUR","rates":{"RUB":92.0,"EUR":VALUE}}"#
                    .replace("VALUE", invalid);
            let mock =
                mock_providers((StatusCode::OK, &primary), (StatusCode::OK, &fallback)).await;
            assert!(mock.refresh(&inv).await.is_err(), "{invalid}");
            assert!(inv.list_currency_rates().await.unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn out_of_range_micros_leave_cached_quotes_unchanged() {
        let (_dir, inv) = inventory().await;
        let cached = CurrencyRate {
            base_currency: "EUR".into(),
            target_currency: "USD".into(),
            rate_micros: 1_100_000,
            source: "open-er-api".into(),
            fetched_at: "2026-12-01T00:00:00Z".into(),
        };
        inv.upsert_currency_rate(&cached).await.unwrap();
        let primary = r#"[
            {"base":"EUR","quote":"USD","rate":1e400},
            {"base":"EUR","quote":"rub","rate":89.5}
        ]"#;
        let mock = mock_providers((StatusCode::OK, primary), (StatusCode::OK, OPEN_ER_OK)).await;

        let stored = mock.refresh(&inv).await.unwrap();
        assert_eq!(stored, 1);
        let rows = inv.list_currency_rates().await.unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].target_currency, "RUB");
        assert_eq!(rows[0].rate_micros, 89_500_000);
        assert_eq!(rows[1], cached);
    }

    #[tokio::test]
    async fn ignored_inserts_and_updates_only_count_pairs_actually_saved() {
        use sqlx::Connection;

        let (dir, inv) = inventory().await;
        let cached = CurrencyRate {
            base_currency: "EUR".into(),
            target_currency: "RUB".into(),
            rate_micros: 88_000_000,
            source: "open-er-api".into(),
            fetched_at: "2000-01-01T00:00:00Z".into(),
        };
        inv.upsert_currency_rate(&cached).await.unwrap();
        let options = sqlx::sqlite::SqliteConnectOptions::new().filename(dir.path().join("inv.db"));
        let mut db = sqlx::sqlite::SqliteConnection::connect_with(&options)
            .await
            .unwrap();
        sqlx::query(
            "CREATE TRIGGER ignore_usd BEFORE INSERT ON currency_rates
             WHEN NEW.target_currency = 'USD' BEGIN SELECT RAISE(IGNORE); END",
        )
        .execute(&mut db)
        .await
        .unwrap();
        sqlx::query(
            "CREATE TRIGGER ignore_rub BEFORE UPDATE ON currency_rates
             WHEN NEW.target_currency = 'RUB' BEGIN SELECT RAISE(IGNORE); END",
        )
        .execute(&mut db)
        .await
        .unwrap();
        let mock = mock_providers(
            (StatusCode::OK, FRANKFURTER_OK),
            (StatusCode::OK, OPEN_ER_OK),
        )
        .await;
        let error = mock
            .refresh(&inv)
            .await
            .expect_err("both writes were ignored");
        assert_eq!(
            format!("{error:#}"),
            "no exchange rates were stored from frankfurter"
        );
        assert_eq!(
            inv.list_currency_rates().await.unwrap().as_slice(),
            std::slice::from_ref(&cached)
        );

        // The failed RUB update comes first. The USD insert must still run.
        sqlx::query("DROP TRIGGER ignore_usd")
            .execute(&mut db)
            .await
            .unwrap();
        assert_eq!(mock.refresh(&inv).await.unwrap(), 1);
        let rows = inv.list_currency_rates().await.unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows[0], cached,
            "preserve the old quote, source and timestamp"
        );
        assert_eq!(rows[1].target_currency, "USD");
        assert_eq!(rows[1].rate_micros, 1_085_500);
        assert_eq!(rows[1].source, "frankfurter");

        sqlx::query("DROP TRIGGER ignore_rub")
            .execute(&mut db)
            .await
            .unwrap();
        assert_eq!(mock.refresh(&inv).await.unwrap(), 2);
        let rows = inv.list_currency_rates().await.unwrap();
        assert_eq!(rows[0].rate_micros, 89_500_000);
        assert_ne!(rows[0].fetched_at, cached.fetched_at);
    }

    #[tokio::test]
    async fn all_storage_failures_report_a_sanitized_error() {
        let (_dir, inv) = inventory().await;
        inv.clone().close().await;
        let mock = mock_providers(
            (StatusCode::OK, FRANKFURTER_OK),
            (StatusCode::OK, OPEN_ER_OK),
        )
        .await;
        let error = mock
            .refresh(&inv)
            .await
            .expect_err("closed inventory cannot save rates");
        assert_eq!(
            format!("{error:#}"),
            "no exchange rates were stored from frankfurter"
        );
    }

    #[tokio::test]
    async fn empty_or_failed_refresh_reports_error_and_preserves_cache() {
        let (_dir, inv) = inventory().await;
        let mock = mock_providers(
            (StatusCode::OK, FRANKFURTER_OK),
            (StatusCode::OK, OPEN_ER_OK),
        )
        .await;
        mock.refresh(&inv).await.unwrap();
        let cached = inv.list_currency_rates().await.unwrap();
        drop(mock);

        for (primary, fallback) in [
            // Provider contract violations, not silently "zero rates".
            (
                (StatusCode::OK, r#"{"message":"unsupported base"}"#),
                (
                    StatusCode::OK,
                    r#"{"result":"error","base_code":"EUR","rates":{"USD":2.0}}"#,
                ),
            ),
            (
                (StatusCode::OK, "[]"),
                (
                    StatusCode::OK,
                    r#"{"result":"success","base_code":"USD","rates":{"GBP":2.0}}"#,
                ),
            ),
            (
                (StatusCode::OK, "[]"),
                (
                    StatusCode::OK,
                    r#"{"result":"success","rates":{"GBP":2.0}}"#,
                ),
            ),
            (
                (StatusCode::OK, "[]"),
                (StatusCode::OK, r#"["success","EUR",{"GBP":2.0}]"#),
            ),
            (
                (StatusCode::OK, "[]"),
                (
                    StatusCode::OK,
                    r#"{"result":"success","base_code":"EUR","rates":{"GBP":2.0,"US1":1.0}}"#,
                ),
            ),
            (
                (StatusCode::OK, "[]"),
                (
                    StatusCode::OK,
                    r#"{"result":"success","base_code":"EUR","rates":{"GBP":2.0,"GBP":3.0}}"#,
                ),
            ),
            (
                (
                    StatusCode::OK,
                    r#"[{"base":"EUR","quote":"USD","rate":"private-primary"}]"#,
                ),
                (
                    StatusCode::OK,
                    r#"{"result":"success","base_code":"EUR","rates":{"GBP":"private-fallback"}}"#,
                ),
            ),
            (
                (
                    StatusCode::OK,
                    r#"[{"base":"EUR","quote":"USD","rate":0.0}]"#,
                ),
                (
                    StatusCode::OK,
                    r#"{"result":"success","base_code":"EUR","rates":{"EUR":1.0}}"#,
                ),
            ),
            (
                (StatusCode::INTERNAL_SERVER_ERROR, "oops"),
                (StatusCode::TOO_MANY_REQUESTS, "slow down"),
            ),
        ] {
            let mock = mock_providers(primary, fallback).await;
            let err = mock
                .refresh(&inv)
                .await
                .expect_err("a refresh that stores nothing must not report success");
            let msg = format!("{err:#}");
            assert!(
                msg.contains("frankfurter") && msg.contains("open-er-api"),
                "error must name both providers: {msg}"
            );
            for marker in ["private-", "oops", "slow down", "127.0.0.1", "http://"] {
                assert!(!msg.contains(marker), "raw provider data in error: {msg}");
            }
            assert_eq!(
                inv.list_currency_rates().await.unwrap(),
                cached,
                "cached rates must survive a failed refresh"
            );
        }
    }
}
