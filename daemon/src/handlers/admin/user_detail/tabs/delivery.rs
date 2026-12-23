use crate::handlers::admin::icons::icon;
use maud::{Markup, html};
use std::collections::HashSet;
use vpnctl_core::{ProtocolId, Server, ServerId, User};

use super::super::delivery_readiness::{
    PrimaryArtifact, PrimaryArtifactKind, primary_artifact, recipient_scope,
};
use super::super::render::DEPLOY_SERVER_LIST_STYLE;
use crate::AppState;
use crate::handlers::admin::legacy::{qr_svg, share_link_card};
use crate::handlers::admin::users::mask_secret;
use crate::http_util::path_segment_encode;
use crate::i18n::Locale;

#[allow(clippy::too_many_arguments)]
pub(crate) fn render_delivery_tab(
    _state: &AppState,
    user: &User,
    servers: &[Server],
    pending_deploy_servers: &[ServerId],
    delivery_history_known: bool,
    deploy_evidence: &HashSet<ServerId>,
    public_base_configured: bool,
    has_renderable_applied_grants: bool,
    device_url: Option<&str>,
    app_config_url_str: Option<&str>,
    sub_url_str: Option<&str>,
    sub_token: Option<&str>,
    mihomo_sub_url_str: Option<&str>,
    chain_route_summary: &str,
    chain_sub_url_str: Option<&str>,
    amnezia_links: &[(ServerId, String)],
    awg_links: &[(ServerId, String)],
    amnezia_files: &[(ServerId, u8, bool)],
    share_links: &[(ServerId, ProtocolId, String)],
    wg_capable_granted: &[&ServerId],
    wg_capable_inventory: &[&ServerId],
    names: &crate::handlers::admin::helpers::ServerNames,
    lang: Locale,
) -> Markup {
    let primary = if has_renderable_applied_grants {
        primary_artifact(app_config_url_str, sub_url_str)
    } else {
        device_url.map(|url| PrimaryArtifact {
            kind: PrimaryArtifactKind::SingBoxTun,
            url,
        })
    };
    let user_path = format!("/admin/users/{}", path_segment_encode(&user.id.0));
    let access_href = format!("{user_path}/access#server-access");
    let has_applied = servers.iter().any(|server| {
        deploy_evidence.contains(&server.id) && !pending_deploy_servers.contains(&server.id)
    });
    let unconfirmed: Vec<&ServerId> = servers
        .iter()
        .map(|server| &server.id)
        .filter(|sid| !deploy_evidence.contains(*sid) && !pending_deploy_servers.contains(*sid))
        .collect();
    let pending_links = html! {
        ul.ed-mono style=(DEPLOY_SERVER_LIST_STYLE) {
            @for sid in pending_deploy_servers {
                li style="min-width: 0;" {
                    a href=(format!("/admin/servers/{}#deploy-button", path_segment_encode(&sid.0)))
                      style="display: flex; overflow-wrap: anywhere;" {
                        (crate::handlers::admin::helpers::named_server(sid, names))
                    }
                }
            }
        }
    };
    html! {
        section #recommended-delivery style="margin: 0 0 18px; padding: 14px 16px; border: 1px solid var(--rule); background: var(--paper-2);" {
            div.ed-art-eyebrow {
                (crate::i18n::tr(lang, "Recommended share", "Ссылка для пользователя")) " "
                span.ed-tip title=(crate::i18n::tr(
                    lang,
                    "Share one link or QR code when the subscription is ready. It needs at least one usable protocol on a server where this user’s access has been applied.",
                    "Когда подписка готова, передайте пользователю ссылку или QR-код. Нужен хотя бы один доступный протокол на сервере, где уже применены настройки доступа для этого пользователя.",
                )) { (icon("info")) }
            }
            @if user.disabled {
                div style="margin-top: 8px; font-family: var(--serif); font-size: 13px; line-height: 1.6; color: var(--ink);" {
                    b { (crate::i18n::tr(lang, "This user is disabled.", "Пользователь отключён.")) }
                    " "
                    (crate::i18n::tr(
                        lang,
                        "The subscription and app-config endpoints return an empty config, so a ready link would not work. Enable the user first; keys and grants are preserved.",
                        "Включите пользователя, чтобы подписка снова содержала настройки. Его ключи и доступы сохранены.",
                    ))
                    div style="margin-top: 10px;" {
                        form method="post" action=(format!("/admin/users/{}/enable", path_segment_encode(&user.id.0))) style="display: inline;" {
                            button type="submit" class="ed-abtn ed-abtn--primary ed-abtn--sm" {
                                (icon("power")) (crate::i18n::tr(lang, "enable user", "включить пользователя"))
                            }
                        }
                    }
                }
            } @else if servers.is_empty() {
                div style="margin-top: 8px; font-family: var(--serif); font-size: 13px; line-height: 1.6; color: var(--ink);" {
                    b { (crate::i18n::tr(lang, "No deliverable server grants yet.", "Подписка пока не готова.")) }
                    " "
                    (crate::i18n::tr(
                        lang,
                        "Give the user access to at least one ready server before sharing a subscription.",
                        "Выдайте пользователю доступ хотя бы к одному готовому серверу, чтобы в подписке появились настройки для подключения.",
                    ))
                    div style="margin-top: 10px;" {
                        a class="ed-abtn ed-abtn--primary ed-abtn--sm"
                          href=(&access_href) {
                            (icon("plus")) (crate::i18n::tr(lang, "grant server access", "выдать доступ к серверу")) " " (icon("arrow-right"))
                        }
                    }
                }
            } @else if !delivery_history_known {
                div style="margin-top: 8px; font-family: var(--serif); font-size: 13px; line-height: 1.6; color: var(--ink);" {
                    b { (crate::i18n::tr(lang, "Application is not confirmed.", "Применение не подтверждено.")) }
                    " "
                    (crate::i18n::tr(
                        lang,
                        "The deployment history could not be read. Reload this page to check again before sharing the link.",
                        "Не удалось прочитать журнал применения настроек. Повторите проверку перед отправкой ссылки.",
                    ))
                    div style="margin-top: 10px;" {
                        a class="ed-abtn ed-abtn--secondary ed-abtn--sm"
                          href=(format!("{user_path}/delivery")) {
                            (crate::i18n::tr(lang, "Check again", "Проверить ещё раз"))
                        }
                    }
                }
            } @else if pending_deploy_servers.len() >= servers.len() {
                div style="margin-top: 8px; font-family: var(--serif); font-size: 13px; line-height: 1.6; color: var(--ink);" {
                    b {
                        (crate::i18n::tr(lang, "Access on ", ""))
                        (pending_deploy_servers.len()) " "
                        (crate::i18n::noun_for(
                            lang,
                            pending_deploy_servers.len() as u64,
                            "server is not applied yet.",
                            "servers is not applied yet.",
                            "сервер ожидает применения настроек.",
                            "сервера ожидают применения настроек.",
                            "серверов ожидают применения настроек.",
                        ))
                    }
                    " "
                    (crate::i18n::tr(
                        lang,
                        "The panel has saved this user’s access. Before sharing the subscription, use the deploy-pending action above or apply settings on an individual server below.",
                        "Доступ сохранён в панели. Перед отправкой подписки нажмите «Применить настройки» вверху страницы или на странице нужного сервера.",
                    ))
                    (pending_links)
                }
            } @else if !has_applied {
                b { (crate::i18n::tr(lang, "Deployment is not confirmed.", "Готовность подписки не подтверждена.")) }
            } @else if !has_renderable_applied_grants && device_url.is_none() {
                div style="margin-top: 8px; font-family: var(--serif); font-size: 13px; line-height: 1.6; color: var(--ink);" {
                    b { (crate::i18n::tr(lang, "No renderable protocol is delivered on an applied node yet.", "Подписка пока пуста.")) }
                    " "
                    (crate::i18n::tr(
                        lang,
                        "Before sharing, check that the user has at least one allowed protocol on an available server and that the protocol is visible in subscriptions.",
                        "Перед отправкой проверьте, что на доступном сервере пользователю разрешён хотя бы один протокол и его показ в подписках включён.",
                    ))
                    div style="margin-top: 10px; display: flex; gap: 8px; flex-wrap: wrap;" {
                        a class="ed-abtn ed-abtn--secondary ed-abtn--sm"
                          href=(&access_href) {
                            (icon("users")) (crate::i18n::tr(lang, "review user access", "проверить доступ пользователя"))
                        }
                    }
                }
            } @else {
                @match primary {
                    Some(artifact) => {
                        @let scope = recipient_scope(artifact.url);
                        @if scope.blocks_copy() {
                            div style="margin-top: 8px; font-family: var(--serif); font-size: 13px; line-height: 1.6; color: var(--ink);" {
                                b { (scope.headline(lang)) }
                                " "
                                (scope.detail(lang, public_base_configured))
                                div style="margin-top: 8px; font-family: var(--mono); font-size: 10px; color: var(--warm); word-break: break-all;" {
                                    (artifact.url)
                                }
                                div style="margin-top: 10px;" {
                                    a class="ed-abtn ed-abtn--primary ed-abtn--sm" href="/admin/settings/system#public-address" {
                                        (icon("settings-2")) (crate::i18n::tr(lang, "set public address", "указать публичный адрес")) " " (icon("arrow-right"))
                                    }
                                }
                            }
                        } @else {
                            p style="margin: 8px 0 0; font-family: var(--serif);" {
                                b { (crate::i18n::tr(lang, "Ready to share", "Подписка готова к отправке")) }
                            }
                            div style="display: flex; gap: 16px; align-items: flex-start; flex-wrap: wrap; margin-top: 8px;" {
                                (qr_svg(artifact.url))
                                div style="flex: 1 1 200px; min-width: 0; display: flex; flex-direction: column; gap: 8px;" {
                                    label for="recommended-share-url" style="font-family: var(--mono); font-size: 10px; letter-spacing: 0.12em; text-transform: uppercase; color: var(--mute);" {
                                        (artifact.kind.label(lang))
                                    }
                                    textarea #recommended-share-url readonly="readonly" rows="3"
                                              data-select-on-click
                                              title=(crate::i18n::tr(lang, "Click to select, then copy — or use the copy button.", "Нажмите, чтобы выделить ссылку, или воспользуйтесь кнопкой копирования."))
                                              style="width: 100%; box-sizing: border-box; padding: 8px 10px; font-family: var(--mono); font-size: 10px; line-height: 1.45; color: var(--ink); background: var(--paper); border: 1px solid var(--rule); resize: vertical; word-break: break-all;" {
                                        (artifact.url)
                                    }
                                    div style="display: flex; align-items: center; gap: 10px; flex-wrap: wrap;" {
                                        button type="button"
                                               data-copy-recommended="recommended-share-url"
                                               data-copy-status="recommended-share-status"
                                               class="ed-abtn ed-abtn--primary ed-abtn--sm" {
                                            (icon("link")) (crate::i18n::tr(lang, "copy link", "скопировать ссылку"))
                                        }
                                        span #recommended-share-status role="status" aria-live="polite"
                                             style="font-family: var(--mono); font-size: 10px; color: var(--green);" {}
                                    }
                                    div style="font-family: var(--serif); font-style: italic; color: var(--mute); font-size: 12px; line-height: 1.5;" {
                                        (artifact.kind.note(lang))
                                    }
                                    @if let Some(hint) = scope.hint(lang, public_base_configured) {
                                        div style="font-family: var(--mono); font-size: 10px; line-height: 1.55; color: var(--warm);" {
                                            (icon("info")) " " (hint)
                                        }
                                    }
                                }
                            }
                        }
                    },
                    None => {
                        div style="margin-top: 8px; font-family: var(--serif); font-size: 13px; line-height: 1.6; color: var(--ink);" {
                            b { (crate::i18n::tr(lang, "No ready share link yet.", "Готовой ссылки пока нет.")) }
                            " "
                            (crate::i18n::tr(
                                lang,
                                "This user has no subscription token and no app-config device ID. Mint a sub-token to create the universal import URL.",
                                "Создайте ключ подписки, чтобы получить ссылку для импорта в приложение.",
                            ))
                            div style="margin-top: 10px;" {
                                form method="post"
                                     action=(format!("/admin/users/{}/sub-token/regenerate", path_segment_encode(&user.id.0))) {
                                    button type="submit" class="ed-abtn ed-abtn--primary ed-abtn--sm" {
                                        (icon("key-round")) (crate::i18n::tr(lang, "mint sub-token", "создать ключ подписки"))
                                    }
                                }
                            }
                        }
                    },
                }
                @if !pending_deploy_servers.is_empty() {
                    div style="margin-top: 10px; border-top: 1px dotted var(--rule); padding-top: 8px; font-family: var(--serif); font-size: 12px; line-height: 1.55; color: var(--warm);" {
                        (icon("triangle-alert")) " "
                        b {
                            (pending_deploy_servers.len()) " "
                            (crate::i18n::noun_for(
                                lang,
                                pending_deploy_servers.len() as u64,
                                "server is still pending.",
                                "servers are still pending.",
                                "сервер ожидает применения настроек.",
                                "сервера ожидают применения настроек.",
                                "серверов ожидают применения настроек.",
                            ))
                        }
                        " "
                        (crate::i18n::tr(
                            lang,
                            "Use the deploy-pending action above. Access for this user is still pending on these servers:",
                            "Нажмите «Применить настройки» вверху страницы.",
                        ))
                        (pending_links)
                    }
                }
            }
            @if !user.disabled && delivery_history_known && !unconfirmed.is_empty() {
                div style="margin-top: 10px;" {
                    (icon("triangle-alert")) " "
                    (crate::i18n::tr(lang, "Deployment is not confirmed on:", "В журнале нет подтверждения применения настроек на серверах:"))
                    ul.ed-mono style=(DEPLOY_SERVER_LIST_STYLE) {
                        @for sid in unconfirmed {
                            li style="min-width: 0;" {
                                a href=(format!("/admin/servers/{}#deploy-button", path_segment_encode(&sid.0)))
                                  style="display: flex; overflow-wrap: anywhere;" {
                                    (crate::handlers::admin::helpers::named_server(sid, names))
                                }
                            }
                        }
                    }
                    (crate::i18n::tr(
                        lang,
                        "Open a server and deploy its settings to apply this user’s access.",
                        "Откройте сервер и нажмите «Применить настройки».",
                    ))
                }
            }
        }
        details.ed-delivery-alternatives style="min-width: 0; overflow-wrap: anywhere;" {
        summary { (crate::i18n::tr(lang, "Other clients, formats and keys", "Другие клиенты, форматы и ключи")) }
        div.ed-inbar style="flex-wrap: wrap;" {
            span.ed-inbar__label { (crate::i18n::tr(lang, "subscription", "подписка")) }
            @match (app_config_url_str, sub_url_str) {
                (Some(u), _) | (None, Some(u)) => {
                    span style="font-family: var(--mono); font-size: 10px; color: var(--ink); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; max-width: min(420px, 100%);" { (u) }
                },
                (None, None) => {
                    em.ed-grid__mut { (crate::i18n::tr(lang, "No subscription link yet", "Ссылки на подписку пока нет")) }
                },
            }
            a.ed-grid__open href=(&user_path)
              aria-label=(crate::i18n::tr(lang, "QR on Overview", "QR-код на вкладке «Обзор»")) {
                (crate::i18n::tr(lang, "QR on Overview", "QR-код на вкладке «Обзор»")) (icon("arrow-right"))
            }
            span.ed-tip title=(crate::i18n::tr(
                lang,
                "The mobile app polls this URL on a fixed schedule. Rotating the sub-token immediately invalidates links that use it; app-config links use device_id and remain unchanged.",
                "Приложение обновляет настройки по расписанию. Если заменить ключ подписки, старые ссылки с этим ключом перестанут работать. Ссылки на настройки приложения сохранятся.",
            )) { (icon("info")) }
            @if let Some(t) = sub_token {
                span.ed-grid__mut style="margin-left: auto; font-family: var(--mono); font-size: 10px;" {
                    (crate::i18n::tr(lang, "legacy /sub/", "резервная ссылка /sub/"))
                    (mask_secret(t))
                    " · " (crate::i18n::tr(lang, "LAN-only fallback", "только для локальной сети"))
                }
            }
        }
        @if has_renderable_applied_grants && let Some(url) = device_url && !recipient_scope(url).blocks_copy() {
            div.ed-art-eyebrow { (PrimaryArtifactKind::SingBoxTun.label(lang)) }
            (share_link_card(url, &html! {
                (PrimaryArtifactKind::SingBoxTun.note(lang))
                @if let Some(hint) = recipient_scope(url).hint(lang, public_base_configured) {
                    " " (hint)
                }
            }, lang))
        }
        @if let Some(url) = mihomo_sub_url_str {
            div style="margin: 20px 0; padding: 16px; border: 1px solid var(--rule); background: var(--paper-2);" {
                div.ed-art-eyebrow {
                    (crate::i18n::tr(lang, "Mihomo / Omarchy subscription", "Mihomo / Omarchy подписка"))
                }
                (share_link_card(url, &html! {
                    (crate::i18n::tr(
                        lang,
                        "Import this URL into Mihomo, Omarchy, Clash Meta, or compatible clients. It delivers a ready YAML config and uses dialer-proxy only when a direct entry node is available.",
                        "Импортируй этот URL в Mihomo, Omarchy, Clash Meta или совместимые клиенты. Он отдаёт готовый YAML и использует dialer-proxy только при доступном прямом входном узле.",
                    ))
                }, lang))
            }
            @if chain_sub_url_str.is_none() && servers.iter().any(|server| server.enabled_protocols.iter().any(|protocol| matches!(protocol.0.as_str(), "hysteria2" | "tuic-v5"))) {
                (share_link_card(&format!("{url}?format=sing-box"), &html! {
                    (crate::i18n::tr(
                        lang,
                        "Import in sing-box 1.13 or later. Available Hysteria2 and TUIC routes require a verified TLS pin. Mihomo 1.19.20 or later also supports these routes.",
                        "Импортируй в sing-box 1.13 или новее. Доступные маршруты Hysteria2 и TUIC требуют проверенного отпечатка TLS. Эти маршруты также поддерживает Mihomo 1.19.20 или новее.",
                    ))
                }, lang))
            }
        }
        @if let Some(url) = chain_sub_url_str {
            div style="margin: 20px 0; padding: 16px; border: 1px solid var(--rule); background: var(--paper-2);" {
                div.ed-art-eyebrow {
                    (crate::i18n::tr(lang, "Sing-box chain subscription", "Sing-box подписка с цепочкой"))
                }
                div style="font-family: var(--mono); font-size: 11px; color: var(--mute); margin: 8px 0;" {
                    (chain_route_summary)
                }
                (share_link_card(url, &html! {
                    (crate::i18n::tr(
                        lang,
                        "Import this URL when the chained exit is needed. The target disappears automatically if its entry server is unavailable; standalone links remain direct-only.",
                        "Импортируй этот URL, когда нужен выход через цепочку. Целевой сервер автоматически исчезнет, если входной сервер недоступен; отдельные ссылки остаются только прямыми.",
                    ))
                }, lang))
            }
        }
            @if !amnezia_files.is_empty() {
                div.ed-rule {}
                div.ed-art-eyebrow { (crate::i18n::tr(lang, "AmneziaWG native files", "Нативные файлы AmneziaWG")) }
                p.ed-grid__mut {
                    (crate::i18n::tr(lang,
                        "Import one file into a client supporting the stated AmneziaWG version, not stock WireGuard. Downloads never generate or rotate keys.",
                        "Импортируй файл в клиент с поддержкой указанной версии AmneziaWG, не обычный WireGuard. Скачивание не создаёт и не меняет ключи."))
                }
                @for (sid, version, ready) in amnezia_files {
                    div style="margin: 8px 0;" {
                        span.ed-mono { (crate::handlers::admin::helpers::named_server(sid, names)) " · AmneziaWG " (if *version == 2 { "2.0" } else { "3.1" }) " " }
                        @if *ready {
                            a.ed-abtn.ed-abtn--secondary href=(format!("/admin/users/{}/amneziawg/{version}/conf/{}",
                                path_segment_encode(&user.id.0), path_segment_encode(&sid.0))) {
                                (icon("download")) (crate::i18n::tr(lang, "download .conf", "скачать .conf"))
                            }
                        } @else {
                            span.ed-grid__mut {
                                (crate::i18n::tr(lang,
                                    "File not ready. Review the user keypair below and server Settings, then deploy the server.",
                                    "Файл пока не готов. Проверьте ключи ниже и настройки сервера, затем примените настройки."))
                            }
                            " " a href=(format!("/admin/servers/{}/setup", path_segment_encode(&sid.0))) {
                                (icon("settings-2")) (crate::i18n::tr(lang, "Server Settings", "Настройки сервера"))
                            }
                        }
                    }
                }
            }
            div.ed-rule {}
            div.ed-art-eyebrow { (crate::i18n::tr(lang, "WireGuard keypair", "Ключи WireGuard")) }
            @match (&user.wireguard_pubkey, &user.wireguard_private) {
                (Some(pub_b64), Some(_priv_marker)) => {
                    div style="padding: 12px 0;" {
                        div style="font-family: var(--mono); font-size: 12px; line-height: 1.7; overflow-wrap: anywhere;" {
                            div { span style="color: var(--mute);" { (crate::i18n::tr(lang, "Public key ", "Публичный ключ ")) } (pub_b64) }
                            div {
                                span style="color: var(--mute);" { (crate::i18n::tr(lang, "private ", "Закрытый ключ ")) }
                                span.ed-mono style="color: var(--acc);" { (icon("check")) (crate::i18n::tr(lang, "stored", "сохранён")) }
                            }
                        }
                        p style="font-family: var(--serif); font-style: italic; color: var(--soft); font-size: 12px; margin-top: 8px;" {
                            (crate::i18n::tr(lang, "Choose the link or file for the user’s VPN app below.", "Выберите ниже ссылку или файл для VPN-приложения пользователя."))
                        }
                        form method="post"
                             action=(format!("/admin/users/{}/wireguard/regenerate", path_segment_encode(&user.id.0)))
                             data-confirm=(crate::i18n::tr(lang, "Generate a new WireGuard key pair? Configs already handed to the user stop working after the next deploy.", "Сгенерировать новую пару ключей WireGuard? Выданные пользователю настройки перестанут работать после применения новых ключей."))
                             style="margin-top: 12px;" {
                            button type="submit"
                                   title=(crate::i18n::tr(lang, "Devices using the old keys will need to import new settings.", "Устройствам со старыми ключами потребуется заново импортировать настройки."))
                                   class="ed-abtn ed-abtn--warning" {
                                (icon("rotate-cw")) (crate::i18n::tr(lang, "rotate WG keypair", "сменить ключи WireGuard"))
                            }
                        }

                        div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 340px), 1fr)); gap: 20px; margin-top: 24px; padding-top: 16px; border-top: 1px dotted var(--rule);" {
                            div {
                                div style="font-family: var(--mono); font-size: 11px; color: var(--mute); letter-spacing: 0.14em; text-transform: uppercase; margin-bottom: 8px;" {
                                    (crate::i18n::tr(lang, "Flow A — Hiddify / Sing-box", "Поток A — Hiddify / Sing-box"))
                                }
                                @match (&sub_token, &sub_url_str) {
                                    (Some(_), Some(url)) => {
                                        div style="font-family: var(--mono); font-size: 11px; color: var(--mute); margin-bottom: 6px;" {
                                            (crate::i18n::tr(
                                                lang,
                                                "granted servers · visible protocols only · refreshes on its own",
                                                "доступные серверы · видимые протоколы · автоматическое обновление",
                                            ))
                                        }
                                        (share_link_card(url, &html! {
                                            (crate::i18n::tr(
                                                lang,
                                                "Sing-box / Hiddify pulls the full config (visible protocols on granted servers, including WireGuard with the private key embedded when delivered) and refreshes on its own schedule. ",
                                                "Sing-box и Hiddify автоматически обновляют настройки для доступных серверов и протоколов. ",
                                            ))
                                            b { (crate::i18n::tr(
                                                lang,
                                                "Recommended default — one URL for the visible client config.",
                                                "Передайте одну ссылку для импорта настроек.",
                                            )) }
                                        }, lang))
                                    }
                                    _ => {
                                        p style="font-family: var(--serif); font-style: italic; color: var(--mute); font-size: 12px; margin: 0;" {
                                            (crate::i18n::tr(lang, "Create a subscription token on the ", "Создайте ключ подписки на вкладке "))
                                            a href=(&user_path) { (crate::i18n::tr(lang, "Overview tab", "«Обзор»")) }
                                            "."
                                        }
                                    }
                                }
                            }
                            div {
                                div style="font-family: var(--mono); font-size: 11px; color: var(--mute); letter-spacing: 0.14em; text-transform: uppercase; margin-bottom: 8px;" {
                                    (crate::i18n::tr(lang, "Flow B — official WireGuard app / Hiddify", "Поток B — официальное WireGuard / Hiddify"))
                                }
                                @let wg_links: Vec<_> = share_links
                                    .iter()
                                    .filter(|(_, pid, _)| pid.0 == "wireguard")
                                    .collect();
                                @if wg_links.is_empty() {
                                    @if servers.is_empty() {
                                        p style="font-family: var(--serif); font-style: italic; color: var(--mute); font-size: 12px; margin: 0;" {
                                            (crate::i18n::tr(
                                                lang,
                                                "No servers granted to this user yet. Grant a server in the ",
                                                "У пользователя пока нет доступа к серверам. Откройте вкладку ",
                                            ))
                                            a href=(&access_href) { (crate::i18n::tr(lang, "Server access", "Доступ к серверам")) }
                                            (crate::i18n::tr(
                                                lang,
                                                " to grant access to a WireGuard server and generate the QR code.",
                                                " и выдайте доступ к серверу с WireGuard, чтобы получить QR-код.",
                                            ))
                                        }
                                    } @else if wg_capable_granted.is_empty() {
                                        p style="font-family: var(--serif); font-size: 12px; line-height: 1.55; color: var(--ink); margin: 0 0 8px;" {
                                            b { (crate::i18n::tr(
                                                lang,
                                                "Keys exist, but no granted server runs WireGuard.",
                                                "Ключи есть, но на доступных пользователю серверах WireGuard пока не включён.",
                                            )) }
                                        }
                                        p style="font-family: var(--serif); font-style: italic; font-size: 12px; color: var(--mute); margin: 0 0 6px;" {
                                            (crate::i18n::tr(lang, "Currently granted: ", "Доступные пользователю серверы: "))
                                            @for (i, s) in servers.iter().enumerate() {
                                                @if i > 0 { ", " }
                                                a.ed-mono href=(format!("/admin/servers/{}/protocols", path_segment_encode(&s.id.0))) {
                                                    (crate::handlers::admin::helpers::named_server(&s.id, names))
                                                }
                                            }
                                            "."
                                        }
                                        @if !wg_capable_inventory.is_empty() {
                                            p style="font-family: var(--serif); font-style: italic; font-size: 12px; color: var(--mute); margin: 0;" {
                                                (crate::i18n::tr(
                                                    lang,
                                                    "WG-capable servers in the inventory you could grant: ",
                                                    "Серверы с WireGuard, к которым можно выдать доступ: ",
                                                ))
                                                @for (i, sid) in wg_capable_inventory.iter().enumerate() {
                                                    @if i > 0 { ", " }
                                                    span.ed-mono { (crate::handlers::admin::helpers::named_server(sid, names)) }
                                                }
                                                "."
                                            }
                                        } @else {
                                            p style="font-family: var(--serif); font-style: italic; font-size: 12px; color: var(--mute); margin: 0;" {
                                                (crate::i18n::tr(
                                                    lang,
                                                    "Open a server’s Protocols page to enable the AmneziaWG kernel and WireGuard protocol, then apply the settings.",
                                                    "Откройте протоколы сервера, включите WireGuard и ядро AmneziaWG, затем примените настройки.",
                                                ))
                                            }
                                        }
                                    } @else {
                                        p style="font-family: var(--serif); font-style: italic; color: var(--mute); font-size: 12px; margin: 0;" {
                                            (crate::i18n::tr(lang, "Granted servers ", "Доступные серверы "))
                                            @for (i, sid) in wg_capable_granted.iter().enumerate() {
                                                @if i > 0 { ", " }
                                                a.ed-mono href=(format!("/admin/servers/{}/protocols", path_segment_encode(&sid.0))) {
                                                    (crate::handlers::admin::helpers::named_server(sid, names))
                                                }
                                            }
                                            (crate::i18n::tr(
                                                lang,
                                                " have WireGuard enabled. Open a server to check WireGuard settings and keys.",
                                                " поддерживают WireGuard. Откройте сервер, чтобы проверить настройки и ключи WireGuard.",
                                            ))
                                        }
                                    }
                                } @else {
                                    p style="font-family: var(--serif); font-style: italic; font-size: 12px; color: var(--mute); margin: 0 0 8px;" {
                                        (crate::i18n::tr(
                                            lang,
                                            "Opens in the official WireGuard app (mobile + desktop) and Hiddify; the private key is base64-embedded inside. Expand a server for its QR.",
                                            "Открывается в официальном WireGuard (mobile + desktop) и Hiddify; приватный ключ закодирован внутри. Разверни сервер, чтобы показать QR.",
                                        ))
                                    }
                                    @for (sid, _pid, link) in &wg_links {
                                        details style="margin-bottom: 4px; border-bottom: 1px dotted var(--rule);" {
                                            summary style="cursor: pointer; font-family: var(--mono); font-size: 11px; color: var(--ink); padding: 5px 0;" {
                                                (icon("server")) (crate::i18n::tr(lang, "server ", "сервер ")) b { (crate::handlers::admin::helpers::named_server(sid, names)) }
                                                span style="color: var(--mute);" {
                                                    " · " (link.len()) (crate::i18n::tr(lang, " chars", " символов")) " · QR"
                                                }
                                            }
                                            div style="margin: 8px 0 12px;" {
                                                div style="font-family: var(--mono); font-size: 11px; color: var(--mute); margin-bottom: 6px;" {
                                                    a href=(format!("/admin/users/{}/wireguard/conf/{}",
                                                                    path_segment_encode(&user.id.0),
                                                                    path_segment_encode(&sid.0)))
                                                      download=(format!("{}-{}.conf", user.id.0, sid.0))
                                                      style="color: var(--mute); text-decoration: underline;" {
                                                        (icon("download")) (crate::i18n::tr(lang, "download .conf", "скачать .conf"))
                                                    }
                                                }
                                                (share_link_card(link, &html! {
                                                    (crate::i18n::tr(
                                                        lang,
                                                        "Click the box above to select-all + copy.",
                                                        "Кликни на блок выше, чтобы выделить и скопировать.",
                                                    ))
                                                }, lang))
                                            }
                                        }
                                    }
                                }
                            }
                            div {
                                div style="font-family: var(--mono); font-size: 11px; color: var(--mute); letter-spacing: 0.14em; text-transform: uppercase; margin-bottom: 8px;" {
                                    (crate::i18n::tr(lang, "Flow C — AmneziaVPN", "Поток C — AmneziaVPN"))
                                }
                                @let amnezia_links: Vec<_> = amnezia_links
                                    .iter()
                                    .collect();
                                @if amnezia_links.is_empty() {
                                    @if servers.is_empty() {
                                        p style="font-family: var(--serif); font-style: italic; color: var(--mute); font-size: 12px; margin: 0;" {
                                            (crate::i18n::tr(
                                                lang,
                                                "Grant a WireGuard-capable server to populate this card.",
                                                "Выдай сервер с WireGuard, чтобы заполнить эту карточку.",
                                            ))
                                        }
                                    } @else if wg_capable_granted.is_empty() {
                                        p style="font-family: var(--serif); font-style: italic; color: var(--mute); font-size: 12px; margin: 0;" {
                                            (crate::i18n::tr(
                                                lang,
                                                "No granted server runs WireGuard yet — add ",
                                                "Ни на одном выданном сервере не крутится WireGuard — добавь ",
                                            ))
                                            span.ed-mono { "wireguard" }
                                            (crate::i18n::tr(
                                                lang,
                                                " to an existing server's protocols on its detail page.",
                                                " в протоколы существующего сервера на странице деталей.",
                                            ))
                                        }
                                    } @else {
                                        p style="font-family: var(--serif); font-style: italic; color: var(--mute); font-size: 12px; margin: 0;" {
                                            (crate::i18n::tr(lang, "Granted WG servers ", "Выданные WG-серверы "))
                                            @for (i, sid) in wg_capable_granted.iter().enumerate() {
                                                @if i > 0 { ", " }
                                                span.ed-mono { (crate::handlers::admin::helpers::named_server(sid, names)) }
                                            }
                                            (crate::i18n::tr(
                                                lang,
                                                " — but AmneziaVPN link rendering failed (open the server's Settings page to review its secrets).",
                                                " — но рендер AmneziaVPN-ссылки провалился (открой страницу настроек сервера и проверь секреты).",
                                            ))
                                        }
                                    }
                                } @else {
                                    p style="font-family: var(--serif); font-style: italic; font-size: 12px; color: var(--mute); margin: 0 0 8px;" {
                                        (crate::i18n::tr(
                                            lang,
                                            "QR / paste opens in AmneziaVPN (zlib-compressed JSON-container inside); the ",
                                            "QR или вставка открывается в AmneziaVPN (внутри zlib-сжатый JSON-контейнер); ",
                                        ))
                                        span.ed-mono { ".conf" }
                                        (crate::i18n::tr(
                                            lang,
                                            " download is the fallback for AmneziaVPN's ",
                                            " — резерв через ",
                                        ))
                                        em { (crate::i18n::tr(lang, "File with settings", "Файл с настройками")) }
                                        (crate::i18n::tr(lang, " import path. Expand a server for its QR.", ". Разверни сервер, чтобы показать QR."))
                                    }
                                    @for (sid, link) in amnezia_links {
                                        details style="margin-bottom: 4px; border-bottom: 1px dotted var(--rule);" {
                                            summary style="cursor: pointer; font-family: var(--mono); font-size: 11px; color: var(--ink); padding: 5px 0;" {
                                                (icon("server")) (crate::i18n::tr(lang, "server ", "сервер ")) b { (crate::handlers::admin::helpers::named_server(sid, names)) }
                                                span style="color: var(--mute);" {
                                                    " · " (link.len()) (crate::i18n::tr(lang, " chars", " символов")) " · QR"
                                                }
                                            }
                                            div style="margin: 8px 0 12px;" {
                                                div style="font-family: var(--mono); font-size: 11px; color: var(--mute); margin-bottom: 6px;" {
                                                    a href=(format!("/admin/users/{}/wireguard/conf/{}",
                                                                    path_segment_encode(&user.id.0),
                                                                    path_segment_encode(&sid.0)))
                                                      download=(format!("{}-{}.conf", user.id.0, sid.0))
                                                      style="color: var(--mute); text-decoration: underline;" {
                                                        (icon("download")) (crate::i18n::tr(lang, "download .conf", "скачать .conf"))
                                                    }
                                                }
                                                (share_link_card(link, &html! {
                                                    (crate::i18n::tr(
                                                        lang,
                                                        "Click the box above to select-all + copy.",
                                                        "Кликни на блок выше, чтобы выделить и скопировать.",
                                                    ))
                                                }, lang))
                                            }
                                        }
                                    }
                                }
                            }
                            @if !awg_links.is_empty() {
                                div {
                                    div style="font-family: var(--mono); font-size: 11px; color: var(--mute); letter-spacing: 0.14em; text-transform: uppercase; margin-bottom: 8px;" {
                                        (crate::i18n::tr(lang, "Flow F — AmneziaWG (awg://)", "Поток F — AmneziaWG (awg://)"))
                                    }
                                    p style="font-family: var(--serif); font-style: italic; font-size: 12px; color: var(--mute); margin: 0 0 8px;" {
                                        (crate::i18n::tr(
                                            lang,
                                            "Opens in the sing-box-lx-based app — per-server AmneziaWG obfuscation (s1/s2/h1-h4) baked in; one-tap, no on-device key-gen. Expand a server for its QR.",
                                            "Открывается в приложении на sing-box-lx — per-server AmneziaWG-обфускация (s1/s2/h1-h4) уже внутри; один тап, без генерации ключей. Разверни сервер, чтобы показать QR.",
                                        ))
                                    }
                                    @for (sid, link) in awg_links {
                                        details style="margin-bottom: 4px; border-bottom: 1px dotted var(--rule);" {
                                            summary style="cursor: pointer; font-family: var(--mono); font-size: 11px; color: var(--ink); padding: 5px 0;" {
                                                (icon("server")) (crate::i18n::tr(lang, "server ", "сервер ")) b { (crate::handlers::admin::helpers::named_server(sid, names)) }
                                                span style="color: var(--mute);" {
                                                    " · " (link.len()) (crate::i18n::tr(lang, " chars", " символов")) " · QR"
                                                }
                                            }
                                            div style="margin: 8px 0 12px;" {
                                                (share_link_card(link, &html! {
                                                    (crate::i18n::tr(
                                                        lang,
                                                        "Click the box above to select-all + copy.",
                                                        "Кликни на блок выше, чтобы выделить и скопировать.",
                                                    ))
                                                }, lang))
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                (Some(pub_b64), None) => {
                    div style="padding: 12px 0;" {
                        div style="font-family: var(--mono); font-size: 12px; line-height: 1.7; overflow-wrap: anywhere;" {
                            div { span style="color: var(--mute);" { (crate::i18n::tr(lang, "Public key ", "Публичный ключ ")) } (pub_b64) }
                            div {
                                span style="color: var(--mute);" { (crate::i18n::tr(lang, "private ", "Закрытый ключ ")) }
                                span.ed-mono style="color: var(--mute);" { (crate::i18n::tr(lang, "not stored in the panel", "не хранится в панели")) }
                            }
                        }
                        p.ed-grid__mut {
                            (crate::i18n::tr(lang,
                                "Ready files require a stored private key. Rotating replaces the existing pair; devices using it must re-import after deployment.",
                                "Для готового файла нужен сохранённый приватный ключ. Ротация заменит текущую пару; после применения настроек устройствам потребуется повторный импорт."))
                        }
                        form method="post" action=(format!("/admin/users/{}/wireguard/regenerate", path_segment_encode(&user.id.0)))
                             data-confirm=(crate::i18n::tr(lang, "Generate a new WireGuard key pair? Configs already handed to the user stop working after the next deploy.", "Сгенерировать новую пару ключей WireGuard? Выданные пользователю настройки перестанут работать после применения новых ключей.")) {
                            button type="submit" class="ed-abtn ed-abtn--warning" {
                                (icon("rotate-cw")) (crate::i18n::tr(lang, "rotate WG keypair", "сменить WG-пару ключей"))
                            }
                        }
                    }
                }
                (None, _) => {
                    div style="padding: 12px 0;" {
                        p style="font-family: var(--serif); font-style: italic; color: var(--mute);" {
                            (crate::i18n::tr(
                                lang,
                                "This user has no WireGuard keys. Generate a pair to prepare a link or file for import.",
                                "У пользователя нет ключей WireGuard. Создайте пару, чтобы подготовить ссылку или файл для импорта.",
                            ))
                        }
                        form method="post"
                             action=(format!("/admin/users/{}/wireguard/regenerate", path_segment_encode(&user.id.0)))
                             style="margin-top: 8px;" {
                            button type="submit"
                                   title=(crate::i18n::tr(lang, "Create a WireGuard key pair for this user.", "Создать пару ключей WireGuard для пользователя."))
                                   style="padding: 4px 10px; border: 1px solid var(--ink); background: transparent; font-family: var(--mono); font-size: 11px; color: var(--ink); cursor: pointer;" {
                                (icon("key-round")) (crate::i18n::tr(lang, "generate WG keypair", "создать ключи WireGuard"))
                            }
                        }
                    }
                }
            }



            @if !servers.is_empty() {
                details style="margin-top: 24px;" {
                    summary style="cursor: pointer;" {
                        span.ed-art-eyebrow {
                            (icon("link")) (crate::i18n::tr(lang, "Per-protocol share links", "Ссылки на отдельные протоколы"))
                        }
                    }
                    @if share_links.is_empty() {
                        p style="font-family: var(--serif); font-style: italic; color: var(--mute); margin-top: 8px;" {
                            (crate::i18n::tr(
                                lang,
                                "No share-links could be rendered (missing secrets or unregistered protocols). Open each server's Settings page to review its secrets.",
                                "Не удалось создать ссылки. Проверьте настройки и ключи протоколов на серверах.",
                            ))
                        }
                    } @else {
                        ul style="list-style: none; padding: 0; margin-top: 8px; font-family: var(--mono); font-size: 11px; line-height: 1.7; color: var(--soft);" {
                            @for (sid, pid, link) in share_links {
                                li data-share-server=(sid.0) data-share-protocol=(pid.0)
                                   style="padding: 4px 0; border-bottom: 1px dotted var(--rule); overflow-wrap: anywhere;" {
                                    span style="color: var(--mute);" { (crate::handlers::admin::helpers::named_server(sid, names)) " · " (pid.0) " · " }
                                    (link)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
