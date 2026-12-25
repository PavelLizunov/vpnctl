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
    let client = reqwest::Client::builder()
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
