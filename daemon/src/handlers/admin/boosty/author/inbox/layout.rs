use maud::{Markup, html};
use serde::Deserialize;

use super::super::views::{PAGE_SIZE, Query, pager};
use super::super::{DASHBOARD_PATH, date};
use super::{AuthorClient, AuthorIssue, Reply, valid_blog, valid_inbox_id, valid_request_id};
use crate::handlers::admin::helpers::versioned_asset;
use crate::i18n::{Locale, n_of, noun_for, tr};

#[derive(Deserialize)]
struct Directory {
    blog: Option<String>,
    items: Vec<Dialog>,
    total: usize,
    #[serde(default)]
    summary: Summary,
    #[serde(default)]
    support: Support,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Summary {
    unread_messages: Option<usize>,
    last_synced_at: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Support {
    enabled: Option<bool>,
    handoff_count: Option<usize>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Dialog {
    id: String,
    name: Option<String>,
    last_message_at: Option<String>,
    preview: Option<String>,
    unread_count: Option<usize>,
    can_write: Option<bool>,
    blocked: Option<bool>,
    #[serde(default)]
    needs_owner: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Conversation {
    blog: Option<String>,
    dialog: Dialog,
    messages: Vec<Message>,
    before_cursor: Option<String>,
    next_cursor: Option<String>,
    history_generation: Option<u64>,
    pending_reply: Option<Pending>,
}

#[derive(Deserialize)]
struct Pending {
    #[serde(flatten)]
    reply: Reply,
    text: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Message {
    id: Option<String>,
    direction: String,
    text: String,
    created_at: Option<String>,
    is_deleted: Option<bool>,
    pay_wall: Option<bool>,
}

pub(in super::super) async fn page(
    client: &AuthorClient,
    query: &Query,
    lang: Locale,
) -> Result<Markup, AuthorIssue> {
    let offset = query.offset.to_string();
    let count = PAGE_SIZE.to_string();
    let params = [
        ("limit", count.as_str()),
        ("offset", offset.as_str()),
        ("search", query.search.as_str()),
        ("unread", query.unread.as_str()),
        ("handoffOnly", query.handoff.as_str()),
    ];
    let directory = client.get::<Directory>(&["inbox"], &params);
    let selected = async {
        let Some(id) = &query.dialog else {
            return Ok(None);
        };
        let mut params = vec![("limit", "30"), ("cached", "1")];
        if let Some(before) = &query.before {
            params.push(("before", before));
        }
        client
            .get::<Conversation>(&["inbox", "dialogs", id], &params)
            .await
            .map(Some)
    };
    let (directory, selected) = tokio::join!(directory, selected);
    let directory = directory?;
    let selected = selected.ok().flatten();
    Ok(render_inbox(&directory, selected.as_ref(), query, lang))
}

fn render_inbox(
    directory: &Directory,
    selected: Option<&Conversation>,
    query: &Query,
    lang: Locale,
) -> Markup {
    let blog = directory
        .blog
        .as_deref()
        .filter(|blog| valid_blog(blog))
        .unwrap_or("");
    let stale_blog = query
        .blog
        .as_deref()
        .is_some_and(|requested| requested != blog);
    let selected = selected.filter(|thread| {
        !stale_blog
            && thread.blog.as_deref() == Some(blog)
            && query.dialog.as_deref() == Some(thread.dialog.id.as_str())
    });
    let status = html! {
        p.ed-boosty-inbox__status id="boosty-inbox-status" role="status" aria-live="polite" {}
    };
    html! {
        script src=(versioned_asset("boosty-inbox.js")) defer {}
        section.ed-boosty-inbox id="boosty-inbox" data-blog=(blog)
            data-dialog=[selected.map(|thread| thread.dialog.id.as_str())] {
            div.ed-headrow {
                h2 { (tr(lang, "Conversations", "Переписки")) }
                div.ed-headrow__actions {
                    button.ed-abtn type="button" data-inbox-operation="refresh" disabled[blog.is_empty()] {
                        (tr(lang, "Refresh inbox", "Обновить переписки"))
                    }
                }
            }
            @if !blog.is_empty() {
                p.ed-art-deck {
                    (conversation_count(directory.total, lang)) " · "
                    @if let Some(count) = directory.summary.unread_messages {
                        (unread_count(count, lang))
                    } @else {
                        (tr(lang, "Unread count unknown", "Число непрочитанных сообщений неизвестно"))
                    }
                    " · "
                    (tr(lang, "Updated", "Обновлено")) " " (date(directory.summary.last_synced_at.as_deref()))
                }
                @if directory.support.enabled == Some(true) || directory.support.handoff_count.is_some_and(|n| n > 0) {
                    p.ed-detail-meta {
                        @if directory.support.enabled == Some(true) { (tr(lang, "Auto replies enabled", "Автоответы включены")) " · " }
                        @match directory.support.handoff_count {
                            Some(0) => {
                                (tr(lang, "No conversations need your reply", "Ваш ответ пока не требуется"))
                            }
                            Some(count) => {
                                (conversation_count(count, lang)) " "
                                (noun_for(
                                    lang,
                                    count as u64,
                                    "needs your reply", "need your reply",
                                    "ждёт вашего ответа", "ждут вашего ответа", "ждут вашего ответа",
                                ))
                            }
                            None => {
                                (tr(lang, "Reply queue count unknown", "Число переписок, ожидающих вашего ответа, неизвестно"))
                            }
                        }
                    }
                }
            }
            @if selected.is_none() && (stale_blog || query.dialog.is_some()) {
                p.ed-art-deck {
                    @if stale_blog {
                        (tr(lang, "This link points to a different Boosty account.", "Ссылка ведёт к другому аккаунту Boosty."))
                    } @else {
                        (tr(lang, "The conversation is unavailable. Refresh the inbox and try again.", "Переписка недоступна. Обновите список и попробуйте снова."))
                    }
                }
                @if !stale_blog && query.before.is_some() && let Some(id) = &query.dialog {
                    a.ed-abtn href=(format!("{}&blog={blog}&dialog={id}", query.at(query.offset))) {
                        (tr(lang, "Latest messages", "Последние сообщения"))
                    }
                }
            }
            @if selected.is_none() {
                (&status)
            }
            div class=(if selected.is_some() { "ed-boosty-inbox__layout ed-boosty-inbox--selected" } else { "ed-boosty-inbox__layout" }) {
                aside.ed-boosty-inbox__directory {
                    (filters(query, lang))
                    ul.ed-boosty-inbox__list {
                        @for dialog in directory.items.iter().filter(|dialog| valid_inbox_id(&dialog.id)) {
                            li {
                                a href=(format!("{}&blog={blog}&dialog={}", query.at(query.offset), dialog.id))
                                    aria-current=[selected.is_some_and(|thread| thread.dialog.id == dialog.id).then_some("page")] {
                                    span.ed-boosty-inbox__row {
                                        strong { (name(dialog)) }
                                        time { (date(dialog.last_message_at.as_deref())) }
                                    }
                                    @if let Some(preview) = &dialog.preview {
                                        span.ed-boosty-inbox__preview { (preview) }
                                    }
                                    @let unread = dialog.unread_count.filter(|count| *count > 0);
                                    @if dialog.needs_owner || unread.is_some() {
                                        small {
                                            @if dialog.needs_owner { (tr(lang, "Needs your reply", "Ждёт вашего ответа")) }
                                            @if let Some(count) = unread {
                                                @if dialog.needs_owner { " · " }
                                                (unread_count(count, lang))
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    @if blog.is_empty() {
                        p.ed-art-deck { (tr(lang, "Connect the Boosty account to load conversations.", "Подключите аккаунт Boosty, чтобы загрузить переписки.")) }
                    } @else if directory.items.is_empty() {
                        p.ed-art-deck { (tr(lang, "No conversations match the filters.", "По этим фильтрам переписок нет.")) }
                    }
                    (pager(query, directory.total, lang))
                }
                section.ed-boosty-inbox__thread {
                    @if let Some(thread) = selected {
                        (thread_panel(thread, query, lang))
                        (&status)
                    } @else if !stale_blog && query.dialog.is_none() {
                        p.ed-art-deck {
                            (tr(lang, "Select a conversation to read or reply.", "Выберите переписку, чтобы прочитать её или ответить."))
                        }
                    }
                }
            }
        }
    }
}

fn conversation_count(count: usize, lang: Locale) -> String {
    n_of(
        lang,
        count as u64,
        "conversation",
        "conversations",
        "переписка",
        "переписки",
        "переписок",
    )
}

fn unread_count(count: usize, lang: Locale) -> String {
    n_of(
        lang,
        count as u64,
        "unread message",
        "unread messages",
        "непрочитанное сообщение",
        "непрочитанных сообщения",
        "непрочитанных сообщений",
    )
}

fn filters(query: &Query, lang: Locale) -> Markup {
    html! {
        form.ed-boosty-inbox__filters method="get" action=(DASHBOARD_PATH) {
            input type="hidden" name="view" value="messages";
            div.ed-form-row style="width: 100%;" {
                label for="inbox-search" { (tr(lang, "Search conversations", "Найти переписку")) }
                input id="inbox-search" type="search" name="search" maxlength="200" value=(query.search)
                      aria-describedby="inbox-search-help";
                span.ed-form-hint id="inbox-search-help" {
                    (tr(lang, "Name, ID, or latest message", "Имя, ID или последнее сообщение"))
                }
            }
            label.ed-boosty-inbox__check {
                input type="checkbox" name="unread" value="1" checked[query.unread == "1"];
                (tr(lang, "With unread messages", "С непрочитанными сообщениями"))
            }
            label.ed-boosty-inbox__check {
                input type="checkbox" name="handoff" value="1" checked[query.handoff == "1"];
                (tr(lang, "Waiting for my reply", "Ждут моего ответа"))
            }
            button.ed-abtn type="submit" { (tr(lang, "Search", "Найти")) }
        }
    }
}

fn thread_panel(thread: &Conversation, query: &Query, lang: Locale) -> Markup {
    let id = &thread.dialog.id;
    let blog = thread.blog.as_deref().unwrap_or("");
    let pending = thread.pending_reply.as_ref().filter(|pending| {
        pending.reply.dialog_id == *id && valid_request_id(&pending.reply.request_id)
    });
    let writable = thread.dialog.can_write == Some(true) && thread.dialog.blocked != Some(true);
    html! {
        div.ed-headrow {
            h3 { (name(&thread.dialog)) }
            div.ed-headrow__actions {
                a.ed-abtn.ed-boosty-inbox__back href=(query.at(query.offset)) {
                    (tr(lang, "Conversations", "К перепискам"))
                }
                button.ed-abtn type="button" data-inbox-operation="refresh" data-dialog=(id) {
                    (tr(lang, "Refresh", "Обновить"))
                }
            }
        }
        @if query.before.is_some() {
            a.ed-abtn href=(format!("{}&blog={blog}&dialog={id}", query.at(query.offset))) {
                (tr(lang, "Latest messages", "Последние сообщения"))
            }
        }
        @if let Some(before) = thread.before_cursor.as_deref().filter(|id| valid_inbox_id(id)) {
            a.ed-abtn href=(format!("{}&blog={blog}&dialog={id}&before={before}", query.at(query.offset))) {
                (tr(lang, "Older messages", "Более ранние сообщения"))
            }
        } @else if let (Some(cursor), Some(generation)) = (&thread.next_cursor, thread.history_generation) {
            button.ed-abtn type="button" data-inbox-operation="refresh"
                data-dialog=(id) data-offset=(cursor) data-generation=(generation)
                data-before=[thread.messages.first().and_then(|m| m.id.as_deref()).filter(|id| valid_inbox_id(id))] {
                (tr(lang, "Load older history", "Загрузить более раннюю историю"))
            }
        }
        @if thread.messages.is_empty() {
            p.ed-art-deck { (tr(lang, "No messages in this part of the conversation.", "В этой части переписки сообщений нет.")) }
        } @else {
            ol.ed-boosty-inbox__messages {
                @for message in &thread.messages {
                    li data-outgoing=[(message.direction == "outgoing").then_some("1")] {
                        span.ed-boosty-inbox__row {
                            strong {
                                @match message.direction.as_str() {
                                    "outgoing" => { (tr(lang, "Author", "Автор")) }
                                    "incoming" => { (name(&thread.dialog)) }
                                    _ => { "—" }
                                }
                            }
                            time { (date(message.created_at.as_deref())) }
                        }
                        p.ed-boosty-message {
                            @if message.is_deleted == Some(true) {
                                (tr(lang, "Message deleted", "Сообщение удалено"))
                            } @else if message.pay_wall == Some(true) && message.text.is_empty() {
                                (tr(lang, "Paid message", "Платное сообщение"))
                            } @else { (message.text) }
                        }
                    }
                }
            }
        }
        form.ed-boosty-inbox__composer id="boosty-inbox-compose"
            data-writable=(if writable { "1" } else { "0" })
            data-request-id=[pending.map(|entry| entry.reply.request_id.as_str())] {
            label for="boosty-inbox-reply" { (tr(lang, "Your reply", "Ваш ответ")) }
            textarea id="boosty-inbox-reply" maxlength="8000" rows="4"
                readonly[pending.is_some() || !writable] { (pending.map_or("", |entry| entry.text.as_str())) }
            div.ed-boosty-inbox__controls {
                button.ed-abtn.ed-abtn--primary type="submit" disabled {
                    (tr(lang, "Send", "Отправить"))
                }
                select id="boosty-inbox-topic" aria-label=(tr(lang, "Draft topic", "Тема черновика")) {
                    option value="" { (tr(lang, "Draft on the conversation", "Черновик по переписке")) }
                    option value="ios_ru" { (tr(lang, "iPhone with Russian Apple ID", "iPhone с российским Apple ID")) }
                    option value="ios" { "iPhone" }
                    option value="android" { "Android" }
                    option value="desktop" { (tr(lang, "Computer", "Компьютер")) }
                    option value="connection" { (tr(lang, "First connection", "Первое подключение")) }
                }
                button.ed-abtn type="button" data-inbox-operation="draft" disabled {
                    (tr(lang, "Prepare draft", "Подготовить черновик"))
                }
            }
            div.ed-boosty-inbox__controls id="boosty-inbox-pending" hidden[pending.is_none()] {
                button.ed-abtn type="button" data-inbox-operation="reconcile" {
                    (tr(lang, "Check delivery", "Проверить отправку"))
                }
                button.ed-abtn type="button" data-inbox-operation="abandon" {
                    (tr(lang, "Close the check", "Закрыть проверку"))
                }
            }
        }
    }
}

fn name(dialog: &Dialog) -> &str {
    dialog
        .name
        .as_deref()
        .filter(|name| !name.is_empty())
        .unwrap_or(&dialog.id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Context as _;
    use serde_json::json;

    fn directory() -> serde_json::Result<Directory> {
        serde_json::from_value(json!({
            "blog": "current",
            "items": [{"id": "12", "needsOwner": true}],
            "total": 1,
            "support": {"enabled": true}
        }))
    }

    #[test]
    fn inbox_search_hint_stays_visible_with_a_query_in_both_languages() -> anyhow::Result<()> {
        let query = Query::from_uri(&"/admin/boosty?view=messages&search=alice".parse()?);
        for (lang, help) in [
            (Locale::En, "Name, ID, or latest message"),
            (Locale::Ru, "Имя, ID или последнее сообщение"),
        ] {
            let html = filters(&query, lang).into_string();
            assert!(html.contains(r#"for="inbox-search""#));
            assert!(html.contains(r#"name="search" maxlength="200" value="alice" aria-describedby="inbox-search-help""#));
            assert!(html.contains(&format!(r#"id="inbox-search-help">{help}</span>"#)));
        }
        Ok(())
    }

    #[test]
    fn inbox_counts_agree_with_their_nouns_in_both_languages() -> serde_json::Result<()> {
        let mut directory = directory()?;
        for (count, conversation, unread, waiting) in [
            (1, "переписка", "непрочитанное сообщение", "ждёт"),
            (2, "переписки", "непрочитанных сообщения", "ждут"),
            (4, "переписки", "непрочитанных сообщения", "ждут"),
            (5, "переписок", "непрочитанных сообщений", "ждут"),
            (11, "переписок", "непрочитанных сообщений", "ждут"),
            (12, "переписок", "непрочитанных сообщений", "ждут"),
            (13, "переписок", "непрочитанных сообщений", "ждут"),
            (14, "переписок", "непрочитанных сообщений", "ждут"),
            (21, "переписка", "непрочитанное сообщение", "ждёт"),
        ] {
            directory.total = count;
            directory.summary.unread_messages = Some(count);
            directory.support.handoff_count = Some(count);
            directory.items[0].unread_count = Some(count);
            let ru = render_inbox(&directory, None, &Query::default(), Locale::Ru).into_string();
            assert!(ru.contains(&format!(
                "{count} {conversation} · {count} {unread} · Обновлено"
            )));
            assert!(ru.contains(&format!("{count} {conversation} {waiting} вашего ответа")));
            assert!(ru.contains(&format!(
                "<small>Ждёт вашего ответа · {count} {unread}</small>"
            )));
        }

        for (count, conversations, unread, replies) in [
            (1, "1 conversation", "1 unread message", "needs your reply"),
            (2, "2 conversations", "2 unread messages", "need your reply"),
        ] {
            directory.total = count;
            directory.summary.unread_messages = Some(count);
            directory.support.handoff_count = Some(count);
            directory.items[0].unread_count = Some(count);
            let en = render_inbox(&directory, None, &Query::default(), Locale::En).into_string();
            assert!(en.contains(&format!("{conversations} · {unread} · Updated")));
            assert!(en.contains(&format!("{conversations} {replies}")));
            assert!(en.contains(&format!("<small>Needs your reply · {unread}</small>")));
        }
        Ok(())
    }

    #[test]
    fn inbox_distinguishes_empty_counts_from_unknown_counts() -> serde_json::Result<()> {
        let mut directory = directory()?;
        let unknown = render_inbox(&directory, None, &Query::default(), Locale::Ru).into_string();
        assert!(unknown.contains("Число непрочитанных сообщений неизвестно"));
        assert!(unknown.contains("Число переписок, ожидающих вашего ответа, неизвестно"));

        directory.total = 0;
        directory.summary.unread_messages = Some(0);
        directory.support.handoff_count = Some(0);
        directory.items.clear();
        let empty = render_inbox(&directory, None, &Query::default(), Locale::Ru).into_string();
        assert!(empty.contains("0 переписок · 0 непрочитанных сообщений"));
        assert!(empty.contains("Ваш ответ пока не требуется"));
        assert!(empty.contains("По этим фильтрам переписок нет."));
        Ok(())
    }

    #[test]
    fn unavailable_thread_message_and_history_recovery_are_outside_mobile_panes()
    -> anyhow::Result<()> {
        let directory = directory()?;
        let query =
            Query::from_uri(&"/admin/boosty?view=messages&dialog=12&before=5&unread=1".parse()?);
        let render = render_inbox(&directory, None, &query, Locale::En).into_string();
        let (notice, panes) = render
            .split_once(r#"<div class="ed-boosty-inbox__layout">"#)
            .context("missing inbox layout")?;
        assert!(notice.contains("The conversation is unavailable."));
        assert!(notice.contains(r#"href="/admin/boosty?view=messages&amp;offset=0&amp;unread=1&amp;blog=current&amp;dialog=12">Latest messages</a>"#));
        assert!(notice.contains(r#"id="boosty-inbox-status" role="status" aria-live="polite""#));
        assert!(!panes.contains(r#"aria-current="page""#));
        assert!(!panes.contains(r#"id="boosty-inbox-status""#));
        assert!(!render.contains(r#"data-dialog="12""#));
        assert!(!render.contains("boosty-inbox-compose"));
        Ok(())
    }

    #[test]
    fn stale_inbox_link_shows_the_account_notice_without_opening_a_thread() -> anyhow::Result<()> {
        let directory = directory()?;
        let thread = serde_json::from_value(json!({
            "blog": "current",
            "dialog": {"id": "12", "canWrite": true},
            "messages": []
        }))?;
        for blog in ["previous", "current"] {
            let query = Query::from_uri(
                &format!("/admin/boosty?view=messages&dialog=12&before=5&blog={blog}").parse()?,
            );
            let html = render_inbox(&directory, Some(&thread), &query, Locale::En).into_string();
            if blog == "previous" {
                let (notice, _) = html
                    .split_once(r#"<div class="ed-boosty-inbox__layout">"#)
                    .context("missing inbox layout")?;
                assert!(notice.contains("This link points to a different Boosty account."));
                assert!(!notice.contains("Latest messages"));
                assert!(!html.contains("boosty-inbox-compose"));
            } else {
                assert!(
                    html.contains(r#"class="ed-boosty-inbox__layout ed-boosty-inbox--selected""#)
                );
                assert!(html.contains(r#"data-dialog="12""#));
                assert!(html.contains(r#"aria-current="page""#));
                assert!(html.contains(r#"id="boosty-inbox-compose""#));
            }
        }
        Ok(())
    }
}
