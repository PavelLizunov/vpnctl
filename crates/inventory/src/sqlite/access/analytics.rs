use crate::sqlite::base::{ip_slash16, network_key, real_client_ip_predicate};
use crate::sqlite::models::{
    SharingSignals, SubDeviceFp, SubFetchStallUser, SubOriginAsn, SubOriginCountry, SubOriginIp,
    UaCluster,
};
use crate::sqlite::{Result, SqliteInventory};
use sqlx::{Row, Sqlite, query::Query, sqlite::SqliteArguments};
use std::collections::{HashMap, HashSet};
use vpnctl_core::UserId;

fn blank_sharing_signals(user_id: &str) -> SharingSignals {
    SharingSignals {
        user_id: UserId(user_id.to_string()),
        distinct_ips: 0,
        distinct_asns: 0,
        distinct_countries: 0,
        distinct_device_classes: 0,
        typical_concurrent_nets: 0,
        max_daily_nets: 0,
        impossible_travel_hops: 0,
    }
}

fn sharing_query<'a>(
    sql: &'a str,
    ts_cut: &'a str,
    now: &'a str,
    user_id: Option<&'a UserId>,
) -> Query<'a, Sqlite, SqliteArguments<'a>> {
    let query = sqlx::query(sql).bind(ts_cut).bind(now);
    match user_id {
        Some(id) => query.bind(&id.0),
        None => query,
    }
}

impl SqliteInventory {
    pub async fn ua_clusters_for_user(
        &self,
        user_id: &UserId,
        since_hours: u32,
    ) -> Result<Vec<UaCluster>> {
        let rows = sqlx::query(
            "SELECT ua, ip FROM sub_access_log
             WHERE user_id = ?1
               AND ts > strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?2)
               AND ts <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now')",
        )
        .bind(&user_id.0)
        .bind(format!("-{since_hours} hours"))
        .fetch_all(&self.pool)
        .await?;

        let mut by_ua: HashMap<Option<String>, (HashSet<String>, HashSet<String>, u64)> =
            HashMap::new();
        for r in rows {
            let ua: Option<String> = r.try_get("ua")?;
            let ip: String = r.try_get("ip")?;
            let s16 = ip_slash16(&ip);
            let entry = by_ua.entry(ua).or_default();
            entry.0.insert(ip);
            if let Some(net) = s16 {
                entry.1.insert(net);
            }
            entry.2 += 1;
        }
        let mut out: Vec<UaCluster> = by_ua
            .into_iter()
            .map(|(ua, (ips, s16s, hits))| UaCluster {
                ua,
                distinct_ips: ips.len() as u64,
                distinct_slash16: s16s.len() as u64,
                hits,
            })
            .collect();
        out.sort_by_key(|c| std::cmp::Reverse(c.hits));
        Ok(out)
    }

    pub async fn likely_shared_summary(
        &self,
        min_asns: u32,
    ) -> Result<Vec<(UserId, u64, u64, u64)>> {
        let sql = format!(
            "SELECT user_id,
                    COUNT(DISTINCT ip) AS distinct_ips,
                    COUNT(DISTINCT CASE WHEN geo_asn IS NOT NULL THEN geo_asn END)
                        AS distinct_asns,
                    COUNT(DISTINCT CASE WHEN geo_country IS NOT NULL THEN geo_country END)
                        AS distinct_countries
             FROM sub_access_log
             WHERE is_vpn_egress = 0
               AND {pred}
               AND user_id IS NOT NULL
               AND user_id != ''
             GROUP BY user_id
             HAVING distinct_asns >= ?1
             ORDER BY distinct_asns DESC, distinct_ips DESC",
            pred = real_client_ip_predicate("ip")
        );
        let rows = sqlx::query(&sql)
            .bind(i64::from(min_asns))
            .fetch_all(&self.pool)
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let uid: String = r.try_get("user_id")?;
            let ips: i64 = r.try_get("distinct_ips")?;
            let asns: i64 = r.try_get("distinct_asns")?;
            let countries: i64 = r.try_get("distinct_countries")?;
            out.push((
                UserId(uid),
                ips.max(0) as u64,
                asns.max(0) as u64,
                countries.max(0) as u64,
            ));
        }
        Ok(out)
    }

    pub async fn sharing_signals_all_users(
        &self,
        days: u32,
        impossible_travel_hours: f64,
    ) -> Result<Vec<SharingSignals>> {
        self.sharing_signals(None, days, impossible_travel_hours)
            .await
    }

    /// Read the same sharing signals as the fleet query for one account.
    pub async fn sharing_signals_for_user(
        &self,
        user_id: &UserId,
        days: u32,
        impossible_travel_hours: f64,
    ) -> Result<Option<SharingSignals>> {
        let mut signals = self
            .sharing_signals(Some(user_id), days, impossible_travel_hours)
            .await?;
        Ok(signals.pop())
    }

    async fn sharing_signals(
        &self,
        user_id: Option<&UserId>,
        days: u32,
        impossible_travel_hours: f64,
    ) -> Result<Vec<SharingSignals>> {
        let (account_filter, travel_parameter) = if user_id.is_some() {
            ("AND user_id = ?3", "?4")
        } else {
            ("", "?3")
        };
        // Keep all four windows anchored to the same UTC millisecond, even at midnight.
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let ts_cut = format!("-{days} days");
        let pred_ip = real_client_ip_predicate("ip");
        let pred_src = real_client_ip_predicate("source_ip");

        let mut acc: HashMap<String, SharingSignals> = HashMap::new();

        let q1 = format!(
            "SELECT user_id,
                    COUNT(DISTINCT ip)            AS d_ips,
                    COUNT(DISTINCT geo_asn)       AS d_asns,
                    COUNT(DISTINCT geo_country)   AS d_countries,
                    COUNT(DISTINCT device_class)  AS d_devcls
             FROM sub_access_log
             WHERE is_vpn_egress = 0 AND {pred_ip}
               AND user_id IS NOT NULL AND user_id != ''
               AND ts > strftime('%Y-%m-%dT%H:%M:%fZ', ?2, ?1) AND ts <= ?2
               {account_filter}
             GROUP BY user_id"
        );
        for r in sharing_query(&q1, &ts_cut, &now, user_id)
            .fetch_all(&self.pool)
            .await?
        {
            let uid: String = r.try_get("user_id")?;
            let s = acc
                .entry(uid.clone())
                .or_insert_with(|| blank_sharing_signals(&uid));
            s.distinct_ips = r.try_get::<i64, _>("d_ips")?.max(0) as u64;
            s.distinct_asns = r.try_get::<i64, _>("d_asns")?.max(0) as u64;
            s.distinct_countries = r.try_get::<i64, _>("d_countries")?.max(0) as u64;
            s.distinct_device_classes = r.try_get::<i64, _>("d_devcls")?.max(0) as u64;
        }

        // Compare the whole-millisecond boundary in the caller's units. For
        // example, 1.1 hours multiplies to slightly more than 3,960,000 ms.
        // Advance the exclusive limit only for a genuine fractional millisecond.
        const MS_PER_HOUR: f64 = 3_600_000.0;
        let whole_ms = (impossible_travel_hours * MS_PER_HOUR) as i64;
        let travel_ms = if whole_ms as f64 / MS_PER_HOUR < impossible_travel_hours {
            whole_ms.saturating_add(1)
        } else {
            whole_ms
        };
        let q2 = format!(
            "WITH observations AS (
                SELECT user_id, geo_country AS c, ts, id,
                       unixepoch(ts) * 1000 + CAST(substr(ts, 21, 3) AS INTEGER) AS ts_ms
                FROM sub_access_log
                WHERE is_vpn_egress = 0 AND {pred_ip}
                  AND geo_country IS NOT NULL AND geo_country != ''
                  AND user_id IS NOT NULL AND user_id != ''
                  AND ts > strftime('%Y-%m-%dT%H:%M:%fZ', ?2, ?1) AND ts <= ?2
                  {account_filter}
             ),
             ordered AS (
                SELECT user_id, c, ts_ms,
                       LAG(c) OVER w AS pc, LAG(ts_ms) OVER w AS prev_ms
                FROM observations
                WINDOW w AS (PARTITION BY user_id ORDER BY ts, id)
             )
             SELECT user_id, COUNT(*) AS hops
             FROM ordered
             WHERE pc IS NOT NULL AND c <> pc
               AND ts_ms - prev_ms < {travel_parameter}
             GROUP BY user_id"
        );
        for r in sharing_query(&q2, &ts_cut, &now, user_id)
            .bind(travel_ms)
            .fetch_all(&self.pool)
            .await?
        {
            let uid: String = r.try_get("user_id")?;
            acc.entry(uid.clone())
                .or_insert_with(|| blank_sharing_signals(&uid))
                .impossible_travel_hops = r.try_get::<i64, _>("hops")?.max(0) as u64;
        }

        let q3 = format!(
            "WITH ranked AS (
                 SELECT user_id, peak_concurrent_ips,
                        ROW_NUMBER() OVER (
                            PARTITION BY user_id ORDER BY peak_concurrent_ips
                        ) AS rn,
                        COUNT(*) OVER (PARTITION BY user_id) AS samples
                 FROM vpn_user_ip_concurrency
                 WHERE date BETWEEN date(?2, ?1) AND date(?2)
                   AND updated_at <= ?2
                   {account_filter}
             )
             SELECT user_id, peak_concurrent_ips AS typical
             FROM ranked
             WHERE rn = (3 * samples + 3) / 4"
        );
        for r in sharing_query(&q3, &ts_cut, &now, user_id)
            .fetch_all(&self.pool)
            .await?
        {
            let uid: String = r.try_get("user_id")?;
            acc.entry(uid.clone())
                .or_insert_with(|| blank_sharing_signals(&uid))
                .typical_concurrent_nets = r.try_get::<i64, _>("typical")?.max(0) as u32;
        }

        let q4 = format!(
            "SELECT user_id, date, source_ip
             FROM vpn_user_source_ips
             WHERE date BETWEEN date(?2, ?1) AND date(?2)
               AND last_seen <= ?2 AND {pred_src}
               {account_filter}"
        );
        let mut per_day_nets: HashMap<(String, String), HashSet<String>> = HashMap::new();
        for r in sharing_query(&q4, &ts_cut, &now, user_id)
            .fetch_all(&self.pool)
            .await?
        {
            let uid: String = r.try_get("user_id")?;
            let date: String = r.try_get("date")?;
            let ip: String = r.try_get("source_ip")?;
            per_day_nets
                .entry((uid, date))
                .or_default()
                .insert(network_key(&ip));
        }
        let mut max_nets: HashMap<String, u32> = HashMap::new();
        for ((uid, _date), nets) in per_day_nets {
            let n = nets.len() as u32;
            let e = max_nets.entry(uid).or_insert(0);
            *e = (*e).max(n);
        }
        for (uid, n) in max_nets {
            acc.entry(uid.clone())
                .or_insert_with(|| blank_sharing_signals(&uid))
                .max_daily_nets = n;
        }

        Ok(acc.into_values().collect())
    }

    pub async fn sub_access_by_country(
        &self,
        user: &UserId,
        days: u32,
    ) -> Result<Vec<SubOriginCountry>> {
        let sql = format!(
            "SELECT geo_country AS country,
                    COUNT(*)                                                AS fetches,
                    COUNT(DISTINCT ip)                                      AS ips,
                    COUNT(DISTINCT CASE WHEN geo_asn IS NOT NULL THEN geo_asn END) AS asns
             FROM sub_access_log
             WHERE user_id = ?1
               AND is_vpn_egress = 0
               AND {pred}
               AND ts > strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?2)
               AND ts <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
             GROUP BY geo_country
             ORDER BY fetches DESC",
            pred = real_client_ip_predicate("ip")
        );
        let rows = sqlx::query(&sql)
            .bind(&user.0)
            .bind(format!("-{days} days"))
            .fetch_all(&self.pool)
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let country: Option<String> = r.try_get("country")?;
            let fetches: i64 = r.try_get("fetches")?;
            let ips: i64 = r.try_get("ips")?;
            let asns: i64 = r.try_get("asns")?;
            out.push(SubOriginCountry {
                country,
                fetches: fetches.max(0) as u64,
                ips: ips.max(0) as u64,
                asns: asns.max(0) as u64,
            });
        }
        Ok(out)
    }

    pub async fn sub_access_by_asn(
        &self,
        user: &UserId,
        days: u32,
        limit: u32,
    ) -> Result<Vec<SubOriginAsn>> {
        let sql = format!(
            "SELECT geo_asn AS asn,
                    MAX(geo_country)   AS country,
                    COUNT(*)           AS fetches,
                    COUNT(DISTINCT ip) AS ips
             FROM sub_access_log
             WHERE user_id = ?1
               AND is_vpn_egress = 0
               AND {pred}
               AND ts > strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?2)
               AND ts <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
             GROUP BY geo_asn
             ORDER BY fetches DESC
             LIMIT ?3",
            pred = real_client_ip_predicate("ip")
        );
        let rows = sqlx::query(&sql)
            .bind(&user.0)
            .bind(format!("-{days} days"))
            .bind(i64::from(limit))
            .fetch_all(&self.pool)
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let asn: Option<String> = r.try_get("asn")?;
            let country: Option<String> = r.try_get("country")?;
            let fetches: i64 = r.try_get("fetches")?;
            let ips: i64 = r.try_get("ips")?;
            out.push(SubOriginAsn {
                asn,
                country,
                fetches: fetches.max(0) as u64,
                ips: ips.max(0) as u64,
            });
        }
        Ok(out)
    }

    pub async fn sub_access_by_ip(
        &self,
        user: &UserId,
        days: u32,
        limit: u32,
    ) -> Result<Vec<SubOriginIp>> {
        let sql = format!(
            "SELECT ip,
                    MAX(geo_country) AS country,
                    MAX(geo_asn)     AS asn,
                    COUNT(*)         AS fetches,
                    MIN(ts)          AS first_seen,
                    MAX(ts)          AS last_seen
             FROM sub_access_log
             WHERE user_id = ?1
               AND is_vpn_egress = 0
               AND {pred}
               AND ts > strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?2)
               AND ts <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
             GROUP BY ip
             ORDER BY last_seen DESC
             LIMIT ?3",
            pred = real_client_ip_predicate("ip")
        );
        let rows = sqlx::query(&sql)
            .bind(&user.0)
            .bind(format!("-{days} days"))
            .bind(i64::from(limit))
            .fetch_all(&self.pool)
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let ip: String = r.try_get("ip")?;
            let country: Option<String> = r.try_get("country")?;
            let asn: Option<String> = r.try_get("asn")?;
            let fetches: i64 = r.try_get("fetches")?;
            let first_seen: String = r.try_get("first_seen")?;
            let last_seen: String = r.try_get("last_seen")?;
            out.push(SubOriginIp {
                ip,
                country,
                asn,
                fetches: fetches.max(0) as u64,
                first_seen,
                last_seen,
            });
        }
        Ok(out)
    }

    pub async fn sub_access_device_fingerprint(
        &self,
        user: &UserId,
        days: u32,
    ) -> Result<SubDeviceFp> {
        let row = sqlx::query(
            "SELECT
                COUNT(DISTINCT device_class) AS distinct_device_classes,
                COUNT(DISTINCT tls_ja4)      AS distinct_ja4,
                COUNT(DISTINCT ua)           AS distinct_uas
             FROM sub_access_log
             WHERE user_id = ?1
               AND is_vpn_egress = 0
               AND ts > strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?2)
               AND ts <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now')",
        )
        .bind(&user.0)
        .bind(format!("-{days} days"))
        .fetch_one(&self.pool)
        .await?;
        let distinct_device_classes: i64 = row.try_get("distinct_device_classes")?;
        let distinct_ja4: i64 = row.try_get("distinct_ja4")?;
        let distinct_uas: i64 = row.try_get("distinct_uas")?;
        Ok(SubDeviceFp {
            distinct_device_classes: distinct_device_classes.max(0) as u64,
            distinct_ja4: distinct_ja4.max(0) as u64,
            distinct_uas: distinct_uas.max(0) as u64,
        })
    }

    pub async fn sub_fetch_without_traffic_users(
        &self,
        grace_minutes: u32,
        lookback_minutes: u32,
        active_days: u32,
    ) -> Result<Vec<SubFetchStallUser>> {
        let sql = format!(
            "WITH matured_fetch AS (
                 SELECT user_id, MAX(ts) AS t
                 FROM sub_access_log
                 WHERE user_id IS NOT NULL AND is_vpn_egress = 0 AND status = 200
                   AND {pred}
                   AND ts <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?1)
                   AND ts >= strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?2)
                 GROUP BY user_id
             )
             SELECT lf.user_id AS user_id,
                    lf.t        AS last_fetch,
                    (SELECT MAX(c.ts) FROM vpn_connection_stats c
                       WHERE c.user_id = lf.user_id
                         AND (c.upload_bytes > 0 OR c.download_bytes > 0)) AS last_traffic,
                    CAST((julianday('now') - julianday(replace(lf.t, 'Z', ''))) * 24 * 60
                         AS INTEGER) AS age_min
             FROM matured_fetch lf
             WHERE NOT EXISTS (
                   SELECT 1 FROM vpn_connection_stats c
                   WHERE c.user_id = lf.user_id AND c.ts >= lf.t
                     AND (c.upload_bytes > 0 OR c.download_bytes > 0))
               AND EXISTS (
                   SELECT 1 FROM vpn_connection_stats c2
                   WHERE c2.user_id = lf.user_id
                     AND c2.ts >= strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?3)
                     AND c2.ts < lf.t
                     AND (c2.upload_bytes > 0 OR c2.download_bytes > 0))
             ORDER BY lf.t ASC",
            pred = real_client_ip_predicate("ip")
        );
        let rows = sqlx::query(&sql)
            .bind(format!("-{grace_minutes} minutes"))
            .bind(format!("-{lookback_minutes} minutes"))
            .bind(format!("-{active_days} days"))
            .fetch_all(&self.pool)
            .await?;
        let mut result = Vec::with_capacity(rows.len());
        for r in rows {
            result.push(SubFetchStallUser {
                user_id: UserId(r.try_get("user_id")?),
                last_fetch: r.try_get("last_fetch")?,
                last_traffic: r.try_get("last_traffic")?,
                fetch_age_minutes: r.try_get("age_min")?,
            });
        }
        Ok(result)
    }
}
