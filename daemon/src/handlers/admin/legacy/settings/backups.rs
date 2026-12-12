use maud::{Markup, html};

use crate::handlers::admin::helpers::format_msk_iso;
use crate::handlers::admin::icons::icon;
use crate::i18n::{Locale, tr};

pub(super) fn snapshot_check_form(lang: Locale) -> Markup {
    html! {
        form method="post" action="/admin/backup/self-test" style="min-inline-size: 0; max-inline-size: 100%;" {
            button.ed-abtn.ed-abtn--recovery.ed-abtn--lg type="submit" aria-describedby="snapshot-check-scope" {
                (icon("shield-check"))
                span style="min-inline-size: 0; overflow-wrap: anywhere;" {
                    (tr(lang, "run restore self-test", "Проверить снимок"))
                }
            }
        }
    }
}

fn snapshot_check_result(
    lang: Locale,
    last_self_test: Option<&vpnctl_inventory::AuditEntry>,
) -> Markup {
    html! {
        h2.ed-art-eyebrow style="margin-top: 20px;" {
            (tr(lang, "Last manual snapshot check", "Последняя ручная проверка снимка"))
        }
        @if let Some(entry) = last_self_test {
            @let payload = entry.payload.as_ref();
            @let overall = payload.and_then(|p| p.get("overall")?.as_str());
            @let duration_ms = payload.and_then(|p| p.get("duration_ms")?.as_i64());
            @let (color, label, advice) = match overall {
                Some("ok") => ("var(--green)", tr(lang, "Passed", "Проверка пройдена"), None),
                Some("warn") => (
                    "var(--warm)",
                    tr(lang, "Passed with warnings", "Проверка пройдена с предупреждениями"),
                    Some(tr(lang, "Check the report against the data you expect. An empty list of users, servers or grants can trigger a warning.", "Сверьте результат с ожидаемыми данными. Предупреждение возможно, например, если нет пользователей, серверов или выданных доступов.")),
                ),
                Some("fail") => (
                    "var(--red)",
                    tr(lang, "Failed", "Снимок не прошёл проверку"),
                    Some(tr(lang, "Do not rely on this snapshot for recovery. After fixing the problem, create a new snapshot and check it.", "Не используйте этот снимок для восстановления. Устраните причину, создайте новый снимок и проверьте его.")),
                ),
                Some("error") => (
                    "var(--red)",
                    tr(lang, "Check could not finish", "Не удалось завершить проверку"),
                    Some(tr(lang, "Check that vpnctld can read the latest snapshot, then run the check again.", "Убедитесь, что vpnctld может прочитать последний снимок, и повторите проверку.")),
                ),
                _ => ("var(--mute)", tr(lang, "Result unavailable", "Результат недоступен"), None),
            };
            div.ed-form-actions id="snapshot-check-result" style="margin: 8px 0; padding: 10px 14px; border: 1px solid var(--rule); overflow-wrap: anywhere;" {
                strong style=(format!("min-inline-size: 0; color: {color};")) { (label) }
                span.ed-mono style="min-inline-size: 0; color: var(--soft); font-size: 12px;" {
                    (format_msk_iso(entry.ts)) " · "
                    @match duration_ms {
                        Some(ms) => { (ms) (tr(lang, " ms", " мс")) }
                        None => { (tr(lang, "duration unavailable", "время выполнения неизвестно")) }
                    }
                }
            }
            @if let Some(advice) = advice {
                p.ed-form-hint { (advice) }
            }
            p.ed-form-hint {
                (tr(lang, "A newer snapshot may have been created since this check.", "После этой проверки мог появиться новый снимок."))
            }
        } @else {
            p.ed-form-hint {
                (tr(lang, "No manual check result is available.", "Нет данных о ручной проверке."))
            }
        }
        p.ed-form-hint {
            (tr(lang,
                "vpnctld checks SQLite integrity and foreign keys before applying database migrations to the copy. It then checks the schema version, counts users, servers, grants and subscription tokens, and checks the snapshot age when the filename includes a timestamp.",
                "Сначала vpnctld проверяет целостность SQLite и связи между таблицами. Затем обновляет схему копии, сверяет её версию и подсчитывает пользователей, серверы, разрешения доступа и токены подписок. Если в имени файла есть дата и время, vpnctld проверяет и возраст снимка.",
            ))
        }
        div.ed-form-actions id="snapshot-check-actions" style="margin: 10px 0 18px;" {
            (snapshot_check_form(lang))
            a.ed-btn-quiet href="/admin/audit?action=backup." style="min-inline-size: 0; overflow-wrap: anywhere;" {
                (icon("history")) (tr(lang, "Backup history", "Журнал резервных копий"))
            }
        }
    }
}

pub(crate) fn settings_disaster_recovery_section(
    lang: Locale,
    last_self_test: Option<&vpnctl_inventory::AuditEntry>,
) -> Markup {
    let backup_dir = vpnctl_inventory::backup_dir_from_env();
    let deploy_key = crate::app::deploy_key_path();
    let deploy_key_pub = crate::ssh_subprocess::public_key_path(&deploy_key);
    let env_value = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    let destination = |host: Option<String>, dir: &str| match (host, env_value(dir)) {
        (Some(host), Some(dir)) => format!("{host}:{dir}/"),
        (Some(host), None) => format!(
            "{host} · {}",
            tr(lang, "default directory", "каталог по умолчанию")
        ),
        (None, Some(dir)) => format!(
            "{} · {dir}",
            tr(lang, "default host", "сервер по умолчанию")
        ),
        (None, None) => tr(lang, "Service default", "По умолчанию для службы").to_string(),
    };
    let lan_target = destination(env_value("TARGET_HOST"), "TARGET_DIR");
    // The backup script treats an explicitly empty OFFSITE_HOST differently from an unset one.
    let offsite_target = match std::env::var("OFFSITE_HOST").ok() {
        Some(host) if host.is_empty() => tr(
            lang,
            "Disabled (OFFSITE_HOST is empty)",
            "Отправка отключена (OFFSITE_HOST пуст)",
        )
        .to_string(),
        host => destination(host, "OFFSITE_DIR"),
    };
    let lan_days = env_value("RETENTION_DAYS").unwrap_or_else(|| "14".into());
    let offsite_days = env_value("OFFSITE_RETENTION_DAYS").unwrap_or_else(|| "30".into());

    html! {
        (snapshot_check_result(lang, last_self_test))
        div.ed-rule {}
        h2 #disaster-recovery.ed-art-eyebrow {
            (tr(lang, "Disaster recovery — if this host is lost", "Аварийное восстановление при потере сервера панели"))
        }
        p.ed-form-hint {
            (tr(lang,
                "A local snapshot contains only the database. To rebuild the panel on a new host, use an encrypted recovery archive and the matching private age key. Keep that key safe, separate from this host. Without it, you cannot decrypt the archives.",
                "В локальном снимке есть только база данных. Для восстановления панели на новом сервере нужны зашифрованный архив и соответствующий закрытый ключ age. Храните ключ в защищённом месте отдельно от сервера панели. Без ключа архивы не расшифровать.",
            ))
        }
        h3.ed-art-eyebrow style="margin-top: 18px;" {
            (tr(lang, "Backup locations and retention", "Где и сколько хранятся копии"))
        }
        p.ed-form-hint {
            (tr(lang,
                "These settings come from vpnctld and the backup service defaults. The installed service may use different settings. This page does not verify delivery or the age of remote copies. Checking a snapshot does not resend an archive.",
                "Здесь указаны настройки, доступные vpnctld, и стандартные значения службы резервного копирования. Установленная служба может использовать другие настройки. Панель не проверяет доставку и давность удалённых копий. Проверка снимка не запускает повторную отправку архива.",
            ))
        }
        table.ed-table tabindex="0" aria-label=(tr(lang, "Backup locations", "Расположение резервных копий"))
              style="margin: 8px 0;" {
            thead {
                tr {
                    th scope="col" { (tr(lang, "Copy", "Копия")) }
                    th scope="col" { (tr(lang, "Location", "Расположение")) }
                    th scope="col" { (tr(lang, "Encryption", "Шифрование")) }
                    th scope="col" { (tr(lang, "Retention policy", "Хранение")) }
                }
            }
            tbody {
                tr {
                    th scope="row" { (tr(lang, "1. Local snapshot", "1. Локальный снимок")) }
                    td.ed-mono { (backup_dir.display()) }
                    td { (tr(lang, "None (file 0600, directory 0700)", "Нет (файл 0600, каталог 0700)")) }
                    td { (tr(lang, "24 latest, 30 daily, 12 monthly", "24 последних, 30 дневных, 12 месячных")) }
                }
                tr {
                    th scope="row" { (tr(lang, "2. Encrypted archive", "2. Зашифрованный архив")) }
                    td {
                        (tr(lang, "Local and on the LAN", "На сервере панели и в локальной сети"))
                        br;
                        span.ed-mono { (lan_target) }
                    }
                    td { "age" }
                    td.ed-mono { (lan_days) (tr(lang, " days", " дн.")) }
                }
                tr {
                    th scope="row" { (tr(lang, "3. Off-site archive", "3. Внешний архив")) }
                    td.ed-mono { (offsite_target) }
                    td { "age" }
                    td.ed-mono { (offsite_days) (tr(lang, " days if enabled", " дн. при включённой отправке")) }
                }
            }
        }
        p.ed-form-hint {
            (tr(lang,
                "Snapshot limits count copies, not their age. The scheduler keeps one per day and one per month for the dates represented, and protects the last verified snapshot.",
                "Для снимков ограничено количество копий. Из имеющихся снимков планировщик выбирает по одному за день и за месяц. Последний проверенный снимок он защищает от удаления.",
            ))
        }
        p.ed-form-hint {
            (tr(lang,
                "The supplied timer schedules encrypted archives daily at 00:00 UTC with a random delay of up to 300 seconds. Check the actual schedule and last run separately.",
                "В комплектном таймере создание зашифрованных архивов запланировано ежедневно на 00:00 UTC со случайной задержкой до 300 секунд. Фактическое расписание и последний запуск проверьте отдельно.",
            ))
        }
        h3.ed-art-eyebrow style="margin-top: 18px;" {
            (tr(lang, "What the encrypted archive contains", "Что входит в зашифрованный архив"))
        }
        ul style="font-family: var(--serif); font-size: 14px; line-height: 1.5; margin: 8px 0 0 22px; padding: 0; overflow-wrap: anywhere;" {
            li {
                span.ed-mono { "inv.db" }
                (tr(lang,
                    " contains users, servers, grants, subscription tokens, VPN keys and passwords, the audit log and usage history.",
                    " содержит данные пользователей и серверов, разрешения доступа, токены подписок, ключи и пароли VPN, журнал действий и статистику.",
                ))
            }
            li {
                (tr(lang, "The panel’s private SSH key ", "Закрытый SSH-ключ панели "))
                span.ed-mono { (deploy_key.display()) }
                (tr(lang, " is required for server access. The public key ", " нужен для доступа к серверам. Открытый ключ "))
                span.ed-mono { (deploy_key_pub.display()) }
                (tr(lang, " and trusted server keys in ", " и доверенные ключи серверов из "))
                span.ed-mono { "/var/lib/vpnctl/.ssh/known_hosts" }
                (tr(lang, " are included when present.", " сохраняются при наличии."))
            }
            li {
                (tr(lang, "Panel assets, service settings and secrets in ", "Файлы интерфейса, настройки и секреты службы из "))
                span.ed-mono { "/etc/vpnctl/vpnctld.env" }
                (tr(lang, ", configured provider credentials and the public age recipient in ", ", настроенные данные доступа к провайдерам и открытый ключ получателя age из "))
                span.ed-mono { "/etc/vpnctl/backup-recipient.txt" }
                "."
            }
            li {
                (tr(lang, "GeoIP databases, if present, from ", "Базы GeoIP из "))
                span.ed-mono { "/var/lib/vpnctl/geoip/*.mmdb" }
                (tr(lang, ". You can download them again in ", " сохраняются при наличии. Их можно заново загрузить на вкладке "))
                a href="/admin/settings/system#geoip" { (tr(lang, "System → GeoIP", "«Система» → GeoIP")) }
                "."
            }
            li {
                (tr(lang, "If present, systemd units in ", "При наличии сохраняются файлы служб systemd из "))
                span.ed-mono { "/etc/systemd/system/vpnctld.{service,…}" }
                (tr(lang, " and firewall rules in ", " и правила межсетевого экрана из "))
                span.ed-mono { "/etc/iptables/rules.v4" }
                "."
            }
        }

        h3.ed-art-eyebrow style="margin-top: 18px;" {
            (tr(lang, "Restore procedure · 3 steps", "Восстановление в три шага"))
        }
        p.ed-form-hint {
            (tr(lang,
                "Use these commands only for disaster recovery on a new host. Replace the example paths with your own. Return to the restored web panel for step 3.",
                "Эти команды нужны только для аварийного восстановления на новом сервере. Подставьте свои пути вместо примеров. Шаг 3 выполните в восстановленной веб-панели.",
            ))
        }
        ol style="font-family: var(--serif); font-size: 14px; line-height: 1.5; margin: 8px 0 0 22px; padding: 0; overflow-wrap: anywhere;" {
            li {
                strong { (tr(lang, "Decrypt and check the archive. ", "Расшифруйте и проверьте архив. ")) }
                (tr(lang, "Use the latest trusted archive and its private age key.", "Возьмите последний архив из доверенного источника и закрытый ключ age."))
                code.ed-mono style="display: block; margin: 6px 0;" { "scripts/vpnctl-restore.sh /path/to/archive.tar.zst.age /path/to/vpnctl-backup-key.age" }
                (tr(lang, "The script extracts the files into a private temporary directory and checks ", "Скрипт распакует файлы в закрытый временный каталог и проверит "))
                span.ed-mono { "vpnctl-snap/inv.db" }
                (tr(lang, ". It does not install the files. Continue only if the check passes.", ". Файлы останутся в этом каталоге. Продолжайте только после успешной проверки."))
            }
            li style="margin-top: 10px;" {
                strong { (tr(lang, "Restore the database and files. ", "Восстановите базу и файлы. ")) }
                (tr(lang,
                    "Install vpnctl and vpnctld and keep the daemon stopped until recovery is complete. Set the destination to the service database path. Use the extracted inv.db as the source, never the encrypted archive.",
                    "Установите vpnctl и vpnctld и оставьте демон остановленным до конца восстановления. Укажите путь к рабочей базе службы. В качестве источника используйте распакованный inv.db. Зашифрованный архив для этой команды не подходит.",
                ))
                code.ed-mono style="display: block; margin: 6px 0;" { "vpnctl --db /var/lib/vpnctl/inv.db restore /path/to/inv.db" }
                (tr(lang,
                    "After a successful restore, put the settings, assets, original deploy key, known_hosts, GeoIP, systemd units and firewall rules back in their configured locations. Preserve ownership and permissions. Restore provider credentials at the paths in the recovered settings with mode 0600. Check the service account’s access to the database and files before starting vpnctld.",
                    "После успешного восстановления базы верните на свои места настройки, файлы интерфейса, исходный ключ панели, known_hosts, базы GeoIP, службы systemd и правила межсетевого экрана. Сохраните владельцев и права. Файлы доступа к провайдерам восстановите по путям из настроек с правами 0600. Перед запуском убедитесь, что учётная запись службы имеет доступ к базе и файлам.",
                ))
                code.ed-mono style="display: block; margin: 6px 0;" { "systemctl restart vpnctld" }
            }
            li style="margin-top: 10px;" {
                strong { (tr(lang, "Check the restored panel. ", "Проверьте восстановленную панель. ")) }
                (tr(lang,
                    "We recommend creating a fresh local snapshot on the restored host and checking it here.",
                    "Рекомендуем создать новый локальный снимок на восстановленном сервере и проверить его здесь.",
                ))
                div style="margin: 8px 0;" { (snapshot_check_form(lang)) }
                (tr(lang, "In ", "Откройте раздел "))
                a href="/admin/servers" { (tr(lang, "Servers", "«Серверы»")) }
                (tr(lang,
                    ", open Setup for each server. If a server fingerprint is missing, verify it in the hosting provider’s console before saving it. If it differs, stop and investigate. Confirm the username and select “Check key and save”.",
                    ". Для каждого сервера перейдите на вкладку «Настройка». Если отпечатка ключа сервера нет, сверьте его в консоли хостера перед сохранением. При несовпадении остановитесь и выясните причину. Сверьте имя пользователя и нажмите «Проверить ключ и сохранить».",
                ))
                p {
                    (tr(lang,
                        "If access works, leave the key in place. Only if the panel’s public key is missing on that server, install it using the form on the same tab and check access again.",
                        "Если доступ работает, оставьте ключ без изменений. Только если на этом сервере нет открытого ключа панели, установите его через форму на той же вкладке и повторите проверку доступа.",
                    ))
                }
            }
        }
    }
}
