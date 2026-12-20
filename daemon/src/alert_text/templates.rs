use crate::i18n::Locale;
use serde_json::Value;

use super::formatting::{RenderedAlert, code, esc, icon_for, pick};

fn u(p: &Value, k: &str) -> Option<u64> {
    p.get(k).and_then(Value::as_u64)
}
fn pf(p: &Value, k: &str) -> Option<f64> {
    p.get(k).and_then(Value::as_f64)
}
fn ps<'a>(p: &'a Value, k: &str) -> Option<&'a str> {
    p.get(k).and_then(Value::as_str)
}

pub fn render_alert(
    kind: &str,
    severity: &str,
    subject: &str,
    payload: &Value,
    loc: Locale,
) -> RenderedAlert {
    let subj = esc(subject);
    let icon = icon_for(kind, severity);
    let base = kind.split(':').next().unwrap_or(kind);
    let replacement_provider = match ps(payload, "provider") {
        Some("Clouding") => "Clouding",
        Some("Serverspace") => "Serverspace",
        _ => "ServersCamp",
    };

    let (title, body, action): (String, String, Option<String>) = match base {
        "server.serverscamp.auto_started" => {
            let rounds = u(payload, "rounds").unwrap_or(0);
            let traffic = match (ps(payload, "traffic"), u(payload, "traffic_bytes")) {
                (Some("within_limit"), Some(bytes)) => pick(
                    loc,
                    format!("VPN traffic in six minutes was {bytes} bytes, within the 256 KiB limit. No active connections were observed."),
                    format!("За шесть минут учтено {bytes} байт при лимите 256 КиБ. Активных соединений не обнаружено."),
                ),
                (Some("zero"), _) => pick(
                    loc,
                    "Recent traffic samples show zero.".into(),
                    "Последние замеры трафика показывают ноль.".into(),
                ),
                _ => pick(
                    loc,
                    "Recent traffic measurements are missing.".into(),
                    "Свежих замеров трафика нет.".into(),
                ),
            };
            let mode = if payload.get("delete_first").and_then(Value::as_bool) == Some(true) {
                pick(
                    loc,
                    "The approved one-slot mode releases the old VPS before ordering.".into(),
                    "По разрешению на один слот прежний VPS будет удалён до заказа.".into(),
                )
            } else {
                pick(
                    loc,
                    "The worker will order alongside the original VPS.".into(),
                    "Новый VPS будет заказан параллельно с прежним.".into(),
                )
            };
            (
                pick(
                    loc,
                    format!("{replacement_provider} replacement started — {subj}"),
                    format!("Запущена автозамена {replacement_provider} — {subj}"),
                ),
                pick(
                    loc,
                    format!(
                        "SSH and VPN ports timed out in {rounds} consecutive client-route checks. The route control passed. {traffic} {mode}"
                    ),
                    format!(
                        "SSH и порты VPN не ответили в {rounds} проверках подряд с клиентского маршрута. Контроль маршрута прошёл. {traffic} {mode}"
                    ),
                ),
                Some(pick(
                    loc,
                    "See the VPS replacement status in Admin.".into(),
                    "Ход замены виден в настройках сервера в админке.".into(),
                )),
            )
        }
        "server.serverscamp.auto_rate_limited" => (
            pick(loc, format!("{replacement_provider} replacement limit reached — {subj}"),
                format!("Достигнут лимит автозамены {replacement_provider} — {subj}")),
            pick(loc, "The client route is still timing out. The node already started three automatic replacements within 24 hours.".into(),
                "Клиентский маршрут по-прежнему не отвечает. За последние 24 часа узел уже запустил три автозамены.".into()),
            None,
        ),
        "server.serverscamp.auto_paused" => (
            pick(loc, format!("Automatic {replacement_provider} replacement stopped — {subj}"),
                format!("Автозамена {replacement_provider} остановилась — {subj}")),
            pick(loc, "See the VPS replacement status in Admin.".into(),
                "Проверьте статус замены VPS в админке.".into()),
            None,
        ),
        "server.singbox.down" => {
            let ip = ps(payload, "ip").map(code).unwrap_or_default();
            (
                pick(loc, format!("sing-box down — {subj}"), format!("sing-box упал — {subj}")),
                pick(loc,
                    format!("sing-box on {subj} {ip} is not active — this server's VPN protocols (REALITY, hysteria2, …) are not being served."),
                    format!("На ноде {subj} {ip} демон sing-box не активен — VPN-протоколы (REALITY, hysteria2…) на этом сервере не обслуживаются.")),
                Some(pick(loc,
                    "Open the server page and click Deploy (restarts + reapplies the config). If it crash-loops, check the node logs.".into(),
                    "Открой страницу сервера и нажми «Деплой» (перезапустит и применит конфиг). Если crash-loop — смотри логи ноды.".into())),
            )
        }
        "server.singbox.up" => {
            let dur = ps(payload, "downtime_human");
            let auto = payload
                .get("auto_remediated")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            (
                if auto {
                    pick(
                        loc,
                        format!("Fixed automatically — {subj}"),
                        format!("Исправлено автоматически — {subj}"),
                    )
                } else {
                    pick(
                        loc,
                        format!("sing-box recovered — {subj}"),
                        format!("sing-box поднялся — {subj}"),
                    )
                },
                if auto {
                    pick(
                        loc,
                        format!(
                            "vpnctl restarted sing-box on {subj} and verified that it is active."
                        ),
                        format!(
                            "vpnctl перезапустил sing-box на {subj} и проверил, что он активен."
                        ),
                    )
                } else {
                    match dur {
                        Some(d) => pick(
                            loc,
                            format!("sing-box is active again on {subj}. Was down for {d}."),
                            format!("sing-box снова активен на {subj}. Был недоступен {d}."),
                        ),
                        None => pick(
                            loc,
                            format!("sing-box is active again on {subj}."),
                            format!("sing-box снова активен на {subj}."),
                        ),
                    }
                },
                None,
            )
        }
        "server.fail2ban.banned_self" => {
            let ip = ps(payload, "our_ip").map(code).unwrap_or_default();
            (
                pick(loc, format!("fail2ban banned our own IP — {subj}"), format!("fail2ban забанил наш IP — {subj}")),
                pick(loc,
                    format!("fail2ban on {subj} banned the daemon's own outbound IP {ip} in sshd — the control daemon can no longer manage this node over SSH."),
                    format!("fail2ban на ноде {subj} внёс исходящий IP управляющего демона {ip} в бан sshd — демон больше не управляет этой нодой по SSH.")),
                Some(pick(loc,
                    "The daemon can't self-unban — use the hoster's serial console / KVM to clear the ban (or wait out the ban window).".into(),
                    "Сам разбанить не может — зайди через консоль/KVM хостера и сними бан (или подожди срок).".into())),
            )
        }

        "server.unreachable" if severity == "info" => (
            pick(
                loc,
                format!("SSH monitoring restored — {subj}"),
                format!("Проверки по SSH восстановлены — {subj}"),
            ),
            pick(
                loc,
                format!("The panel can check {subj} over SSH again."),
                format!("Панель снова получает данные с {subj} по SSH."),
            ),
            None,
        ),
        "server.unreachable" => {
            let n = u(payload, "consecutive_failures").unwrap_or(3);
            let target = ps(payload, "ip")
                .map(code)
                .unwrap_or_else(|| pick(loc, "the server".into(), "сервер".into()));
            let route = match ps(payload, "ssh_jump").filter(|hop| !hop.is_empty()) {
                Some(hop) => {
                    let via = code(hop);
                    pick(loc, format!("{target} via {via}"), format!("{target} через {via}"))
                }
                None => target,
            };
            let secondary = payload.get("secondary_vantage");
            let secondary_reachable = secondary
                .and_then(|v| v.get("reachable"))
                .and_then(Value::as_bool);
            let secondary_via = secondary
                .and_then(|v| v.get("via_label"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(code);
            let secondary_hops = secondary
                .and_then(|v| v.get("checked_hops"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            match secondary_reachable {
                Some(true) => {
                    let via = secondary_via.unwrap_or_else(|| {
                        pick(loc, "a backup server".into(), "резервный узел".into())
                    });
                    (
                        pick(loc, format!("SSH route failed — {subj}"), format!("Сбой маршрута SSH — {subj}")),
                        pick(
                            loc,
                            format!("The panel could not reach {route} over SSH ({n} failed checks in a row), but the server is alive and reachable via {via}."),
                            format!("Панель не смогла подключиться к {route} по SSH (сбоев подряд — {n}), но сервер жив и доступен через {via}."),
                        ),
                        Some(pick(
                            loc,
                            "No restart needed — switch the SSH jump route on the server page.".into(),
                            "Перезагружать сервер не нужно — переключи маршрут управления (jump-хост) в карточке сервера.".into(),
                        )),
                    )
                }
                Some(false) if secondary_hops > 0 => (
                    pick(loc, format!("SSH monitoring failed — {subj}"), format!("Сбой проверки по SSH — {subj}")),
                    pick(
                        loc,
                        format!("The panel could not reach {route} over SSH ({n} failed checks in a row), and a backup vantage node could not reach it either. This looks like a VPS or hoster network outage."),
                        format!("Панель не смогла проверить {route} по SSH (сбоев подряд — {n}), и резервный узел тоже не достучался. Похоже на реальный сбой VPS или сети хостера."),
                    ),
                    Some(pick(
                        loc,
                        "Check the server status in the hoster console.".into(),
                        "Проверь состояние сервера в панели хостера.".into(),
                    )),
                ),
                _ => (
                    pick(loc, format!("SSH monitoring failed — {subj}"), format!("Сбой проверки по SSH — {subj}")),
                    pick(
                        loc,
                        format!("The panel could not reach {route} over SSH. Failed checks in a row — {n}. VPN traffic may still be flowing."),
                        format!("Панель не смогла проверить {route} по SSH. Сбоев подряд — {n}. VPN может продолжать работать."),
                    ),
                    Some(pick(
                        loc,
                        "Check the SSH route and recent VPN traffic on the server page.".into(),
                        "В карточке сервера проверь маршрут управления и свежие данные о трафике VPN.".into(),
                    )),
                ),
            }
        }
        "server.fail2ban.down" => (
            pick(
                loc,
                format!("fail2ban down — {subj}"),
                format!("fail2ban не работает — {subj}"),
            ),
            pick(
                loc,
                format!(
                    "The fail2ban service on {subj} is not active — SSH brute-force protection is temporarily off."
                ),
                format!(
                    "Служба fail2ban на ноде {subj} не активна — защита от перебора SSH временно отключена."
                ),
            ),
            Some(pick(
                loc,
                "Redeploy the node or check the fail2ban service.".into(),
                "Передеплой ноду или проверь службу fail2ban.".into(),
            )),
        ),
        "server.fail2ban.up" => {
            let auto = payload
                .get("auto_remediated")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            (
                if auto {
                    pick(
                        loc,
                        format!("Fixed automatically — {subj}"),
                        format!("Исправлено автоматически — {subj}"),
                    )
                } else {
                    pick(
                        loc,
                        format!("fail2ban recovered — {subj}"),
                        format!("fail2ban снова работает — {subj}"),
                    )
                },
                if auto {
                    pick(
                        loc,
                        format!(
                            "vpnctl started fail2ban on {subj} and verified that it is active."
                        ),
                        format!("vpnctl запустил fail2ban на {subj} и проверил, что он активен."),
                    )
                } else {
                    pick(
                        loc,
                        format!("fail2ban is active again on {subj}."),
                        format!("fail2ban снова активен на {subj}."),
                    )
                },
                None,
            )
        }
        "server.disk.pressure" => {
            let pct = u(payload, "current_pct")
                .map(|p| code(&format!("{p}%")))
                .unwrap_or_default();
            (
                pick(
                    loc,
                    format!("Low disk space — {subj}"),
                    format!("Мало места на диске — {subj}"),
                ),
                pick(
                    loc,
                    format!(
                        "Disk on {subj} is {pct} full (threshold 90%). Risk: overflow → services crash, log writes fail. Usual culprit: a bloated sing-box log."
                    ),
                    format!(
                        "Диск ноды {subj} заполнен на {pct} (порог 90%). Риск: переполнение → падение сервисов, отказ записи логов. Чаще всего виноват разросшийся лог sing-box."
                    ),
                ),
                Some(pick(
                    loc,
                    "Clear logs/cache on the node or grow the disk.".into(),
                    "Почисти логи/кэш на ноде или расширь диск.".into(),
                )),
            )
        }
        "server.disk.recovered" => {
            let pct = u(payload, "current_pct")
                .map(|p| code(&format!("{p}%")))
                .unwrap_or_default();
            let auto = payload
                .get("auto_remediated")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            (
                if auto {
                    pick(
                        loc,
                        format!("Fixed automatically — {subj}"),
                        format!("Исправлено автоматически — {subj}"),
                    )
                } else {
                    pick(
                        loc,
                        format!("Disk recovered — {subj}"),
                        format!("Диск разгрузился — {subj}"),
                    )
                },
                if auto {
                    pick(
                        loc,
                        format!(
                            "vpnctl rotated the sing-box log, kept 14 days of system journal, cleaned the package cache, and verified disk usage at {pct}."
                        ),
                        format!(
                            "vpnctl ротировал лог sing-box, оставил 14 дней system journal, очистил кэш пакетов и проверил заполнение диска: {pct}."
                        ),
                    )
                } else {
                    pick(
                        loc,
                        format!("Disk on {subj} is back down to {pct}."),
                        format!("Диск ноды {subj} разгрузился, сейчас {pct}."),
                    )
                },
                None,
            )
        }
        "server.mem.pressure" => {
            let pct = u(payload, "current_pct")
                .map(|p| code(&format!("{p}%")))
                .unwrap_or_default();
            (
                pick(
                    loc,
                    format!("Low memory — {subj}"),
                    format!("Мало памяти — {subj}"),
                ),
                pick(
                    loc,
                    format!(
                        "Memory on {subj} is {pct} used (threshold 95%). Risk: the OOM-killer may take services down."
                    ),
                    format!(
                        "Память ноды {subj} занята на {pct} (порог 95%). Риск OOM-killer → сервисы могут упасть."
                    ),
                ),
                Some(pick(
                    loc,
                    "See what's eating memory; on repeats, grow the RAM.".into(),
                    "Глянь, что ест память; при повторах — расширь RAM.".into(),
                )),
            )
        }
        "server.mem.recovered" => {
            let pct = u(payload, "current_pct")
                .map(|p| code(&format!("{p}%")))
                .unwrap_or_default();
            (
                pick(
                    loc,
                    format!("Memory recovered — {subj}"),
                    format!("Память разгрузилась — {subj}"),
                ),
                pick(
                    loc,
                    format!("Memory on {subj} is back down to {pct}."),
                    format!("Память ноды {subj} разгрузилась, сейчас {pct}."),
                ),
                None,
            )
        }
        "server.singbox.log.too_big" => {
            let mib = u(payload, "current_bytes")
                .map(|b| b / 1_048_576)
                .unwrap_or(500);
            (
                pick(
                    loc,
                    format!("sing-box log bloated — {subj}"),
                    format!("Лог sing-box разросся — {subj}"),
                ),
                pick(
                    loc,
                    format!(
                        "The sing-box log on {subj} crossed {} (≈{mib} MiB) — it will fill the disk soon.",
                        code(&format!("{mib} MiB"))
                    ),
                    format!(
                        "Лог sing-box на ноде {subj} превысил {} — скоро забьёт диск.",
                        code(&format!("{mib} МиБ"))
                    ),
                ),
                Some(pick(
                    loc,
                    "Redeploy the node (rotates the log).".into(),
                    "Передеплой ноду (ротация лога).".into(),
                )),
            )
        }
        "server.singbox.log.recovered" => {
            let mib = u(payload, "current_bytes")
                .map(|b| b / 1_048_576)
                .unwrap_or(0);
            let auto = payload
                .get("auto_remediated")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            (
                if auto {
                    pick(
                        loc,
                        format!("Fixed automatically — {subj}"),
                        format!("Исправлено автоматически — {subj}"),
                    )
                } else {
                    pick(
                        loc,
                        format!("sing-box log recovered — {subj}"),
                        format!("Лог sing-box снова в норме — {subj}"),
                    )
                },
                if auto {
                    pick(
                        loc,
                        format!(
                            "vpnctl rotated the sing-box log on {subj} and verified it at ≈{mib} MiB."
                        ),
                        format!(
                            "vpnctl ротировал лог sing-box на {subj} и проверил его размер: ≈{mib} МиБ."
                        ),
                    )
                } else {
                    pick(
                        loc,
                        format!("The sing-box log on {subj} is back under 500 MiB (≈{mib} MiB)."),
                        format!("Лог sing-box на ноде {subj} снова меньше 500 МиБ (≈{mib} МиБ)."),
                    )
                },
                None,
            )
        }
        "server.singbox.restarted" => {
            let delta = u(payload, "delta").unwrap_or(1);
            let counter = u(payload, "current")
                .map(|c| code(&format!("NRestarts={c}")))
                .unwrap_or_default();
            let running = payload.get("active").and_then(|v| v.as_bool()) == Some(true);
            let (running_en, running_ru) = if running {
                (
                    " It is running again; clients on this node lost their connection for a few seconds.",
                    " Сервис снова работает; клиенты этой ноды на несколько секунд потеряли соединение.",
                )
            } else {
                ("", "")
            };
            (
                pick(
                    loc,
                    format!("sing-box restarted — {subj}"),
                    format!("sing-box перезапустился — {subj}"),
                ),
                pick(
                    loc,
                    format!(
                        "sing-box on {subj} crashed {delta} time(s) between health probes {counter} and systemd restarted it automatically.{running_en}"
                    ),
                    format!(
                        "sing-box на ноде {subj} аварийно завершился {delta} раз(а) между проверками {counter}, и systemd сам его перезапустил.{running_ru}"
                    ),
                ),
                Some(pick(
                    loc,
                    "Nothing to do for a single crash. If it repeats, open the server page: frequent restarts with high memory point to RAM; with normal memory they point to a sing-box bug.".into(),
                    "Разовый сбой — делать ничего не нужно. Если повторяется — открой страницу сервера: частые перезапуски при высокой памяти указывают на нехватку RAM, при нормальной — на баг sing-box.".into())),
            )
        }
        "server.fingerprint.drift" => {
            (
                pick(loc, format!("Verify server identity — {subj}"), format!("Проверь ключ сервера — {subj}")),
                pick(loc,
                    "The panel could not verify the saved SSH key after several checks. A partial response or a key change is possible. The saved key is unchanged.".into(),
                    "После нескольких проверок панель не смогла подтвердить сохранённый ключ SSH. Возможно, сервер ответил не полностью или ключ изменился. Панель сохранила прежний ключ.".into()),
                Some(pick(loc,
                    "Compare the key in the provider console with the server page. Only approve a change you verified.".into(),
                    "Сверь ключ в консоли хостера с ключом в карточке сервера. До сверки не подтверждай замену.".into())),
            )
        }
        kind if kind.starts_with("protocol.assurance.failed.") && severity == "info" => {
            let protocol = ps(payload, "protocol").map(code).unwrap_or_default();
            let client = ps(payload, "client_kind").map(code).unwrap_or_default();
            let stage = ps(payload, "stage").map(code).unwrap_or_default();
            (
                pick(
                    loc,
                    format!("Protocol recovered — {subj}"),
                    format!("Протокол восстановлен — {subj}"),
                ),
                pick(
                    loc,
                    format!("{protocol} passed assurance at stage {stage} using {client}."),
                    format!("{protocol} снова прошёл проверку на этапе {stage}, клиент {client}."),
                ),
                None,
            )
        }
        kind if kind.starts_with("protocol.assurance.failed.") => {
            let protocol = ps(payload, "protocol").map(code).unwrap_or_default();
            let client = ps(payload, "client_kind").map(code).unwrap_or_default();
            let stage = ps(payload, "stage").map(code).unwrap_or_default();
            let failure = ps(payload, "failure_code").map(code).unwrap_or_default();
            (
                pick(loc, format!("Protocol assurance failed — {subj}"), format!("Проверка протокола не пройдена — {subj}")),
                pick(loc,
                    format!("{protocol} failed at stage {stage} using {client}. Failure: {failure}."),
                    format!("{protocol} не прошёл этап {stage}, клиент {client}. Причина: {failure}.")),
                Some(pick(loc,
                    "Open the server page and check the protocol assurance matrix; config generation alone does not prove external reachability.".into(),
                    "Открой страницу сервера и проверь матрицу протоколов: генерация конфига сама по себе не доказывает внешнюю доступность.".into())),
            )
        }
        kind if kind.starts_with("server.path.unavailable.")
            || kind.starts_with("server.path.recovered.") =>
        {
            let recovered = kind.starts_with("server.path.recovered.");
            let vantage = ps(payload, "vantage").map(code).unwrap_or_default();
            let checked = ps(payload, "checked_at").map(code).unwrap_or_default();
            (
                if recovered {
                    pick(
                        loc,
                        format!("TCP path recovered — {subj}"),
                        format!("TCP-доступ восстановился — {subj}"),
                    )
                } else {
                    pick(
                        loc,
                        format!("TCP path unavailable — {subj}"),
                        format!("TCP-доступ пропал — {subj}"),
                    )
                },
                pick(
                    loc,
                    format!(
                        "TCP VPN ports from {vantage}: two {} rounds. Checked {checked}. Host state, UDP and VPN authentication are separate checks.",
                        if recovered { "successful" } else { "failed" }
                    ),
                    format!(
                        "TCP-порты VPN из сети {vantage}: два {} раунда. Проверено {checked}. Состояние узла, UDP и вход в VPN проверяются отдельно.",
                        if recovered {
                            "успешных"
                        } else {
                            "неудачных"
                        }
                    ),
                ),
                Some(pick(
                    loc,
                    "Open the server page for the incident bounds and saved activity snapshot."
                        .into(),
                    "Открой страницу сервера: там границы эпизода и сохранённый срез активности."
                        .into(),
                )),
            )
        }
        "server.quality.degraded" if severity == "info" => {
            let score = u(payload, "score")
                .map(|s| code(&format!("{s}/100")))
                .unwrap_or_else(|| code("—"));
            let loss = pf(payload, "packet_loss_pct")
                .map(|l| code(&format!("{l:.1}%")))
                .unwrap_or_default();
            let p95 = u(payload, "p95_rtt_ms")
                .map(|ms| code(&pick(loc, format!("{ms} ms"), format!("{ms} мс"))))
                .unwrap_or_default();
            (
                pick(
                    loc,
                    format!("Service quality recovered — {subj}"),
                    format!("Качество связи восстановилось — {subj}"),
                ),
                pick(
                    loc,
                    format!(
                        "Service-path quality to {subj} is back to {score} (above recovery threshold). Loss {loss}, p95 latency {p95}."
                    ),
                    format!(
                        "Качество service-path до ноды {subj} восстановилось до {score} (выше порога восстановления). Потери {loss}, p95-задержка {p95}."
                    ),
                ),
                None,
            )
        }
        "server.quality.degraded" => {
            let score = u(payload, "score")
                .map(|s| code(&format!("{s}/100")))
                .unwrap_or_else(|| code("—"));
            let thresh = u(payload, "low_threshold").unwrap_or(60);
            let thresh_str = code(&format!("{thresh}/100"));
            let avail = pf(payload, "availability_pct")
                .map(|a| code(&format!("{a:.1}%")))
                .unwrap_or_else(|| code("—"));
            let loss = pf(payload, "packet_loss_pct")
                .map(|l| code(&format!("{l:.1}%")))
                .unwrap_or_else(|| code("—"));
            let p95 = u(payload, "p95_rtt_ms")
                .map(|ms| code(&pick(loc, format!("{ms} ms"), format!("{ms} мс"))))
                .unwrap_or_else(|| code("—"));
            let vantage = ps(payload, "vantage");
            let vantage_en = vantage
                .map(|v| format!(" from {}", code(v)))
                .unwrap_or_default();
            let vantage_ru = vantage
                .map(|v| format!(" (источник: {})", code(v)))
                .unwrap_or_default();
            (
                pick(
                    loc,
                    format!("Service quality degraded — {subj}"),
                    format!("Качество связи деградировало — {subj}"),
                ),
                pick(
                    loc,
                    format!(
                        "Service-path quality to {subj} dropped to {score}{vantage_en} (threshold {thresh_str}). Metrics: availability {avail}, loss {loss}, p95 latency {p95}."
                    ),
                    format!(
                        "Качество service-path до ноды {subj} упало до {score}{vantage_ru} (порог {thresh_str}). Метрики: доступность {avail}, потери {loss}, p95-задержка {p95}."
                    ),
                ),
                Some(pick(
                    loc,
                    "Check network connectivity or hoster route quality.".into(),
                    "Проверь сетевую связность ноды или маршруты хостера.".into(),
                )),
            )
        }
        "server.traffic_limit" | "server.traffic_exhausted" => {
            let used = u(payload, "used_bytes")
                .map(|n| n.to_string())
                .unwrap_or_else(|| "?".into());
            let limit = u(payload, "limit_bytes")
                .map(|n| n.to_string())
                .unwrap_or_else(|| "?".into());
            let direction = ps(payload, "direction")
                .map(esc)
                .unwrap_or_else(|| "RX+TX".into());
            (
                pick(loc, format!("Hoster traffic limit — {subj}"), format!("Лимит трафика хостера — {subj}")),
                pick(loc,
                    format!("Observed traffic: at least {used} of {limit} bytes ({direction}). Missing history can increase the actual usage."),
                    format!("Измеренный расход: не менее {used} из {limit} байт ({direction}). При неполной истории фактический расход может быть больше.")),
                Some(pick(loc,
                    "Open the server's Activity → Hoster traffic to review usage and the quota settings.".into(),
                    "Открой «Активность → Трафик хостера» сервера: проверь расход и настройки лимита.".into())),
            )
        }
        "user.traffic_limit" => {
            let pct = u(payload, "used_pct").or_else(|| u(payload, "pct"));
            let pcts = pct
                .map(|p| code(&format!("{p}%")))
                .unwrap_or_else(|| pick(loc, "its".into(), "своего".into()));
            (
                pick(
                    loc,
                    format!("User near traffic limit — {subj}"),
                    format!("Юзер у лимита трафика — {subj}"),
                ),
                pick(
                    loc,
                    format!("User <b>{subj}</b> has used {pcts} of the monthly traffic limit."),
                    format!("Юзер <b>{subj}</b> использовал {pcts} месячного лимита трафика."),
                ),
                Some(pick(
                    loc,
                    "Check the user detail — could be a shared subscription URL or a heavy client."
                        .into(),
                    "Глянь деталь юзера — возможен шаринг подписки или тяжёлый клиент.".into(),
                )),
            )
        }

        "server.attribution.stalled" => (
            pick(
                loc,
                format!("Per-user attribution stalled — {subj}"),
                format!("Clash не определяет пользователей — {subj}"),
            ),
            pick(
                loc,
                format!(
                    "Clash reported active sing-box flows without known usernames on {subj}. A fresh flow with a known username is required to clear the warning."
                ),
                format!(
                    "Clash видит активные потоки sing-box на {subj} без известных имён пользователей. Тревога снимется после свежего замера с известным именем."
                ),
            ),
            Some(pick(
                loc,
                "Open the server Activity tab to check the latest Clash observation.".into(),
                "Последний замер Clash доступен на вкладке «Активность» сервера.".into(),
            )),
        ),
        "user.sub_no_traffic" => {
            let fetch_age = u(payload, "fetch_age_minutes")
                .or_else(|| u(payload, "minutes_since_fetch"))
                .or_else(|| u(payload, "minutes"));
            let when = fetch_age
                .map(|m| pick(loc, format!("{m} min ago"), format!("{m} мин назад")))
                .unwrap_or_else(|| pick(loc, "recently".into(), "недавно".into()));
            let coverage = match (
                u(payload, "stats_nodes_fresh"),
                u(payload, "stats_nodes_eligible"),
            ) {
                (Some(0), Some(0)) => pick(
                    loc,
                    " No granted nodes use the sing-box Stats collector.".into(),
                    " У выданных узлов нет сборщика Stats sing-box.".into(),
                ),
                (Some(fresh), Some(total)) => pick(
                    loc,
                    format!(
                        " At the time of the alert, {fresh}/{total} granted sing-box nodes had fresh Stats readings."
                    ),
                    format!(
                        " На момент уведомления свежие замеры Stats были у {fresh}/{total} узлов sing-box с выданным доступом."
                    ),
                ),
                _ => pick(
                    loc,
                    " Stats coverage was unavailable.".into(),
                    " Покрытие Stats неизвестно.".into(),
                ),
            };
            (
                pick(
                    loc,
                    format!("No recorded traffic after subscription fetch — {subj}"),
                    format!("После запроса подписки трафик не зафиксирован — {subj}"),
                ),
                pick(
                    loc,
                    format!(
                        "This check used a subscription request for <b>{subj}</b> made {when}. No VPN traffic was recorded for this user after that request. The check uses stored per-user byte counters, whose coverage depends on the protocol and the collector.{coverage}"
                    ),
                    format!(
                        "Для этой проверки выбран запрос подписки пользователя <b>{subj}</b>, сделанный {when}. После этого запроса VPN-трафик пользователя не зафиксирован. Проверка использует сохранённые байты пользователя. Покрытие зависит от протокола и работы сборщика.{coverage}"
                    ),
                ),
                None,
            )
        }
        "sub_access.suspicious_local_ip" => {
            let ip = ps(payload, "ip").map(code).unwrap_or_default();
            (
                pick(loc, format!("Suspicious sub-fetch IP — {subj}"), format!("Подозрительный IP фетча подписки — {subj}")),
                pick(loc,
                    format!("User <b>{subj}</b>'s subscription was fetched from local or loopback IP {ip}. This address is not configured as a trusted reverse proxy."),
                    format!("Подписка <b>{subj}</b> запрошена с локального или loopback-IP {ip}. Этот адрес не настроен как доверенный reverse proxy.")),
                Some(pick(loc, "Check whether this fetch was expected. Only if it should have passed through a reverse proxy, verify that proxy is in VPNCTLD_TRUSTED_PROXIES and forwards the client IP.".into(), "Проверь, ожидаем ли этот фетч. Только если он должен был идти через reverse proxy, проверь IP прокси в VPNCTLD_TRUSTED_PROXIES и передачу IP клиента.".into())),
            )
        }

        "boosty.sync.failed" => {
            let auth = payload
                .get("auth")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let impact = pick(
                loc,
                "New and returning subscribers may still be waiting for VPN access. Users whose subscriptions expired may still have access.".into(),
                "Новые подписчики и те, кто возобновил подписку, могут пока оставаться без доступа к VPN. У тех, чья подписка истекла, доступ может сохраниться.".into(),
            );
            let (title, action) = if auth {
                (
                    pick(
                        loc,
                        "Check the Boosty account connection".into(),
                        "Проверьте подключение к Boosty".into(),
                    ),
                    pick(
                        loc,
                        "Open /admin/boosty?view=sync in Admin and follow the Quick Connect steps. Check the blog name, then select “Connect and sync” to confirm.".into(),
                        "В панели управления откройте /admin/boosty?view=sync и следуйте инструкции в разделе «Быстрое подключение в 1 клик». Проверьте название блога и подтвердите подключение кнопкой «Подключить и синхронизировать».".into(),
                    ),
                )
            } else {
                (
                    pick(
                        loc,
                        "Boosty subscription sync did not finish".into(),
                        "Не удалось завершить синхронизацию подписок Boosty".into(),
                    ),
                    pick(
                        loc,
                        "Open /admin/boosty?view=sync in Admin. Check that the blog name is correct, the Boosty account is connected and sync is enabled. Then select “Sync now”.".into(),
                        "В панели управления откройте /admin/boosty?view=sync. Убедитесь, что название блога указано верно, аккаунт Boosty подключён и синхронизация включена. Затем нажмите «Синхронизировать».".into(),
                    ),
                )
            };
            (title, impact, Some(action))
        }

        other => {
            let okind = esc(other);
            (
                pick(loc, format!("Alert — {subj}"), format!("Событие — {subj}")),
                pick(
                    loc,
                    format!("{okind} ({subj})"),
                    format!("{okind} ({subj})"),
                ),
                None,
            )
        }
    };

    RenderedAlert {
        icon,
        title,
        body,
        action,
    }
}
