# Spec: Boosty Income, P&L Overview & 1-Click Quick Connect

## 1. Intent & Invariants
- What: Добавить финансовый учёт доходов с Boosty (MRR активных плательщиков, накопленные платежи подписчиков из последнего отчёта), блок P&L с коэффициентом покрытия расходов на странице биллинга серверов, и надёжный 1-клик букмарклет для подключения Boosty без консоли разработчика (F12).
- Invariants:
  - Нулевое влияние на работу VPN-нод и трафик клиентов (чистый контур управления, Класс A).
  - Безопасность токенов: токены передаются через client-side hash fragment (`#quick_connect=...`), исключая утечку через URL в access-логи прокси или веб-сервера.
  - Защита от DOM-CSRF: скрипт-приёмник заполняет форму и выводит баннер предпросмотра с кнопкой «🔑 Подключить и синхронизировать»; сохранение и синк требуют явного подтверждения оператором.
  - Строгая валидация домена: букмарклет срабатывает только на `boosty.to` и `*.boosty.to`.
  - LocalStorage-First: букмарклет считывает активные токены (`auth`, `_clientId`) в первую очередь из `localStorage`, используя куки только как резерв.
  - Bearer-First аутентификация: при наличии `access_token` клиент обращается к API напрямую через Bearer-токен, избегая гонок и ошибок `invalid_grant` на эндпоинте `/oauth/token/`. Ротация через `refresh_token` вызывается только при необходимости продления (по 401).
  - Sync persists both session tokens immediately after OAuth succeeds,
    before requesting subscribers, including during bearer recovery and dry-run.
    Persistence errors abort the pass. The roster uses the resulting bearer
    token so pagination cannot silently rotate credentials. Subsequent passes
    reuse the saved access token until HTTP 401. HTTP 403 does not refresh.
    A token rejected
    during that pass is retried by a subsequent sync.
  - Web/CLI settings saves preserve the stored refresh token unless the operator
    supplies a replacement. `set_boosty_settings` treats `refresh_token: None`
    as unchanged. Settings changes and successful refresh rotations are audited
    atomically without credential values; no-op writes add no audit entry.
  - Manual sync and Quick Connect keep sync, report handling, alert acknowledgement,
    and redeploy queuing in one task that survives cancellation of the HTTP request.
  - Inventory-backed sync renews its 600-second cross-process lease every 200
    seconds and before the first poll of sync work. Renewal requires the current
    owner and an unexpired lease; loss or renewal failure aborts sync. Acquire, renewal and
    release changes are audited atomically; no-op renewal/release adds no audit.
  - Reconcile checks the subscriber link, opposite access state and observed
    lapse in the same update. The change and its audit row commit together.
    Stale decisions leave the audit log, report flips and deploy queue unchanged.
    See [the lapse contract](boosty-session-reliability.md#5-lapse-observations-reconciliation-and-manual-confirmation).
  - An empty roster suppresses all disables. When a non-empty roster has no
    VPN-eligible subscribers, absent linked subscribers remain protected by the
    anomaly guard. A linked subscriber explicitly present as unpaid/free or
    inactive is a confirmed lapse and follows the normal apply mode and grace
    period, even when the last payer downgrades. Reports distinguish these
    suppressed, unconfirmed lapses from confirmed disables.
  - Резервный спойлер: ручная форма настройки токенов скрыта под спойлером (`details.ed-spoiler`), основным интерфейсом остаётся 1-Click подключение.
  - Financial amounts use integer hundredths (`i64` minor units); conversion and
    rounding follow the owning [currency-exchange.md §2.2](currency-exchange.md#22-financial-precision)
    contract. No floating-point arithmetic in balances.

## 2. Interface / Data Contract
- Bridge API (`vpnctl-boosty-bridge`):
  ```rust
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
  pub struct BoostyIncomeSummary {
      pub active_payers: usize,
      pub mrr_rub_cents: i64,
      pub total_revenue_rub_cents: i64,
  }

  impl SyncReport {
      pub fn income_summary(&self) -> BoostyIncomeSummary;
  }

  pub async fn build_client(settings: &BoostySettings, base_url: &str) -> Result<ApiClient, BridgeError>;
  pub async fn build_bearer_client(access_token: &str, base_url: &str) -> Result<ApiClient, BridgeError>;
  pub async fn build_refresh_client(refresh_token: &str, device_id: &str, base_url: &str) -> Result<ApiClient, BridgeError>;
  ```
- `income_summary` reads the snapshot's decimal strings exactly, including
  whitespace around a number, an optional leading plus and decimal exponents.
  Round each amount to kopecks, nearest with ties up, before adding. Skip
  malformed, negative, nonfinite and out-of-range amounts. Skip a contribution
  that would overflow its running `i64` total without saturating the balance.
  Present active subscribers with a valid positive price contribute to MRR
  and the payer count. Cumulative payments include every subscriber retained
  in the saved report, including inactive and missing subscribers. The report
  covers a limited snapshot of subscribers and cannot establish lifetime revenue.
- The bridge uses `apply_boosty_subscription_state` after evaluating grace.
  The legacy `set_boosty_user_disabled(&self, user: &UserId, subscriber_id: i64,
  disabled: bool) -> Result<bool>` still checks the link and opposite access
  state independently of the stored lapse.
- Inventory API: `renew_boosty_sync_lease(&self, owner: &str, ttl_secs: i64)
  -> Result<bool>` extends only the named owner's unexpired lease; `false` means
  ownership was lost or the lease expired. An unchanged expiry returns `true`
  without writing an audit row.
- Web Surfaces:
  - `/admin/boosty`:
    - Статус-полоса доходов показывает MRR, накопленные платежи подписчиков из последнего отчёта и количество плательщиков. Суммы выводятся из целых копеек с двумя знаками после точки.
    - Карточка «1-Click Quick Connect»: перетаскиваемая ссылка-букмарклет (`javascript:...`) и кнопка копирования скрипта в буфер.
    - Баннер приёма `#quick_connect` с кнопкой «🔑 Подключить и синхронизировать» (`quick_sync_now=1`), сохраняющей настройки, включающей опрос и запускающей немедленный синк.
    - Спойлер «Резервный способ — ручная настройка и параметры» (`details.ed-spoiler`) с техническими полями.
  - `/admin/servers/billing`:
    - Секция «Финансовый баланс и окупаемость (P&L)»:
      - Карточка 1: Доход Boosty (MRR в валюте сводки с числом плательщиков).
      - Карточка 2: Расходы на серверы (месячные затраты парка).
      - Карточка 3: Чистая прибыль (Net Margin P&L) и коэффициент покрытия расходов (`покрытие расходов: X% (Y×)`).

## 3. Verification Checklist (Definition of Done)
- [ ] The last payer's confirmed free downgrade disables after grace, with one
  audit row and no duplicate on retry. Absent subscribers in a zero-paid roster
  and all linked users in an empty roster remain enabled without a disable audit.
- [ ] Injected-time lease tests cover renewal beyond the original expiry,
  takeover at expiry, stale owners and audit rollback. Sync tests cover renewal
  before work and cancellation before stale results can be applied.
- [ ] Cancelling a manual sync after a user flip still acknowledges sync-failure
  alerts and queues redeploy for that user.
- [ ] Unlinking/relinking between reconcile and apply skips the stale status change
  without an audit or report entry; audit insertion failure rolls back the update.
- [ ] `SyncReport::income_summary()` rounds `1.005` plus `10.00` to `11.01`,
  covers ordinary decimals and exponent notation, and rejects invalid or
  overflowing contributions. Inactive and missing subscribers contribute
  only to cumulative payments. The sync page preserves both decimal places
  even above the exact integer range of a binary floating-point number.
- [ ] Букмарклет считывает токены из `localStorage` (с fallback на cookies) и не требует консоли разработчика (F12).
- [ ] При наличии `access_token` клиент авторизуется без ошибки `invalid_grant`, а при 401 восстанавливает сессию через `refresh_token`.
- [ ] Ручная форма ввода скрыта под закрытым спойлером, не загромождая основной интерфейс.
- [ ] Нажатие «Подключить и синхронизировать» активирует мост и сразу запускает первоначальный синк.
- [ ] На `/admin/servers/billing` доход Boosty конвертируется по курсам ЦБ в валюту сводки и корректно рассчитывается ежемесячная чистая прибыль и коэффициент покрытия.
- [ ] Пройдены smoke-тесты (`settings_integrations.rs`, `servers.rs`) и проверки GitHub Actions CI.
