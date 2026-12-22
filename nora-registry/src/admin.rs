// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Admin control-plane API (operator-triggered, admin-role gated).
//!
//! Routes here live under `/api/v1/admin/` and are enforced as admin-only by the
//! auth middleware (`auth::is_admin_path`): an `Admin`-role token is required,
//! anonymous and Basic-auth requests are denied fail-closed. Keep this module
//! to operational actions an operator triggers by hand — not per-artifact CRUD.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    extract::{rejection::JsonRejection, Path, Query, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Extension, Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::audit::AuditEntry;
use crate::auth::{AuthenticatedUser, MintLifetimeCeiling, NamespaceAuthority};
use crate::registry_type::RegistryType;
use crate::settings::{self, SettingsError};
use crate::tokens::{MintLifetime, Role};
use crate::AppState;

/// Minimum seconds between two accepted reindex calls. A reindex flips dirty
/// flags cheaply, but each subsequent read triggers a full storage scan, so a
/// tight `reindex + read` loop is a cheap-request → expensive-work amplifier.
/// This debounce caps that even when HTTP rate limiting is disabled in config.
const REINDEX_MIN_INTERVAL_SECS: u64 = 10;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/admin/reindex", post(reindex))
        .route("/api/v1/admin/restart", post(admin_restart))
        .route("/api/v1/admin/tokens", post(admin_create_token))
        .route(
            "/api/v1/admin/settings",
            get(admin_get_settings).put(admin_put_settings),
        )
        .route(
            "/api/v1/admin/upstreams/{format}",
            get(admin_get_upstreams).post(admin_add_upstream),
        )
        .route(
            "/api/v1/admin/upstreams/{format}/order",
            put(admin_reorder_upstreams),
        )
        .route(
            "/api/v1/admin/upstreams/{format}/sources/order",
            put(admin_reorder_sources),
        )
        .route(
            "/api/v1/admin/upstreams/{format}/rules",
            post(admin_add_package_rule),
        )
        .route(
            "/api/v1/admin/upstreams/{format}/rules/{index}",
            put(admin_update_package_rule).delete(admin_remove_package_rule),
        )
        .route(
            "/api/v1/admin/upstreams/{format}/{index}",
            put(admin_update_upstream).delete(admin_delete_upstream),
        )
}

#[derive(Debug, Default, Deserialize)]
struct ReindexQuery {
    /// Optional single registry to reindex (e.g. `?registry=cargo`). When absent,
    /// every registry is reindexed.
    registry: Option<String>,
}

#[derive(Serialize)]
struct ReindexResponse {
    status: &'static str,
    /// Registry name being reindexed, or `"all"`.
    scope: String,
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Trigger an in-memory index rebuild from storage so the UI reflects artifacts
/// copied in out-of-band (rsync, BTRFS send/receive, S3 sync) without a restart
/// or dummy client pull. Marks the target index(es) dirty and warms them in the
/// background, returning `202 Accepted` immediately.
///
/// Admin-only (enforced in middleware). Debounced; returns `429` with
/// `Retry-After` if called again within `REINDEX_MIN_INTERVAL_SECS`.
///
/// Operator note: on a large S3-backed store prefer scoping to the synced
/// registry (`?registry=<name>`). An unscoped reindex rebuilds all registries,
/// and each rebuild currently issues one HEAD per object on S3 (see #738);
/// local FS pays only a cheap `stat` syscall per key.
async fn reindex(
    State(state): State<AppState>,
    Extension(user): Extension<AuthenticatedUser>,
    Query(query): Query<ReindexQuery>,
) -> Response {
    // Resolve the optional scope up front so a typo fails loudly (400) instead of
    // silently no-op'ing — `invalidate("crago")` would otherwise return success.
    let target = match query.registry.as_deref() {
        Some(name) => match RegistryType::from_str_opt(name) {
            Some(rt) => Some(rt),
            None => {
                return (StatusCode::BAD_REQUEST, format!("unknown registry: {name}"))
                    .into_response()
            }
        },
        None => None,
    };

    // Debounce: cap the amplification of repeated reindex → full-storage scans.
    if let Err(retry_after) = state
        .repo_index
        .try_accept_reindex(now_epoch_secs(), REINDEX_MIN_INTERVAL_SECS)
    {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, retry_after.to_string())],
            "reindex debounced; retry later",
        )
            .into_response();
    }

    let scope = target.map(|rt| rt.as_str().to_string());

    // Mark dirty: cheap flag flip, the actual rebuild reads disk lazily.
    match target {
        Some(rt) => state.repo_index.invalidate(rt.as_str()),
        None => state.repo_index.invalidate_all(),
    }

    state.audit.log(AuditEntry::new(
        "reindex",
        &user.0,
        "",
        scope.as_deref().unwrap_or("all"),
        "",
    ));
    tracing::info!(
        actor = %user.0,
        scope = scope.as_deref().unwrap_or("all"),
        "admin reindex triggered"
    );

    // Eager warm-up so the full-storage scan happens off the critical path of the
    // next GUI reader (key for DR, where the operator validates the restore). The
    // index is rebuildable from disk, so losing this task on shutdown is safe —
    // it just rebuilds lazily on the next read after restart.
    let repo_index = state.repo_index.clone();
    let storage = state.storage.clone();
    // `state` is unused past this point, so move the token instead of cloning.
    let cancel = state.cancel_token;
    let targets: Vec<RegistryType> = match target {
        Some(rt) => vec![rt],
        None => RegistryType::all().to_vec(),
    };
    tokio::spawn(async move {
        // CANCEL-SAFETY: both arms are cancel-safe. On shutdown we drop the
        // in-progress rebuild; the index stays dirty and rebuilds on next read.
        tokio::select! {
            _ = cancel.cancelled() => {}
            _ = async {
                for rt in targets {
                    let _ = repo_index.get(rt.as_str(), &storage).await;
                }
            } => {}
        }
    });

    (
        StatusCode::ACCEPTED,
        Json(ReindexResponse {
            status: "reindexing",
            scope: scope.unwrap_or_else(|| "all".to_string()),
        }),
    )
        .into_response()
}

#[derive(Serialize)]
struct RestartResponse {
    status: &'static str,
}

/// Restart NORA in place, so saved configuration changes take effect.
///
/// Admin-only (enforced in middleware). The handler only sets the restart flag and
/// answers; the serve loop drains in-flight requests — this response included — and
/// then `run_server` re-execs the binary. Tests that call the router directly never
/// run that loop, so the process stays alive.
async fn admin_restart(
    State(state): State<AppState>,
    Extension(user): Extension<AuthenticatedUser>,
) -> Response {
    state
        .audit
        .log(AuditEntry::new("restart", &user.0, "", "server", ""));
    tracing::info!(actor = %user.0, "admin restart requested");
    crate::restart::request_restart(&state);
    (
        StatusCode::OK,
        Json(RestartResponse {
            status: "restarting",
        }),
    )
        .into_response()
}

#[derive(Deserialize)]
struct AdminCreateTokenRequest {
    /// Subject the token is minted for (a service/user identity, not necessarily
    /// an htpasswd account — this route does not check a password).
    username: String,
    #[serde(default = "default_admin_token_ttl")]
    ttl_days: u64,
    description: Option<String>,
    #[serde(default = "default_admin_token_role")]
    role: String,
}

fn default_admin_token_ttl() -> u64 {
    30
}

fn default_admin_token_role() -> String {
    "read".to_string()
}

/// Mint an API token of any role — including `admin` — WITHOUT the
/// `auth.admin_users` self-service check.
///
/// The admin gate (`auth::is_admin_path`) proves the caller holds the `Admin`
/// ROLE — anonymous and Basic-auth are denied fail-closed, and a Read/Write
/// token gets 403 before reaching this handler — so `auth.admin_users` is only a
/// bootstrap fallback on the public `POST /api/tokens` route (#746, follow-up to
/// GHSA-78cx-cfhm-rgmx).
///
/// But admin ROLE is not admin AUTHORITY: an OIDC identity can be assigned
/// `admin` with a restricted `namespace_scope`. The opaque token minted here is
/// always namespace-unrestricted, so a namespace-scoped caller must be refused
/// (below) — otherwise a `ci-transport/**` admin could mint a token that writes
/// to `prod/`, escalating past its own scope.
async fn admin_create_token(
    State(state): State<AppState>,
    Extension(caller): Extension<AuthenticatedUser>,
    Extension(caller_authority): Extension<NamespaceAuthority>,
    caller_mint_ceiling: Option<Extension<MintLifetimeCeiling>>,
    Json(req): Json<AdminCreateTokenRequest>,
) -> Response {
    // Role is proven by the gate, but role is not authority: a minted opaque
    // token is always namespace-unrestricted, so a scoped identity must not mint
    // one. Refuse fail-closed, before parsing role/ttl — a scoped admin cannot
    // mint ANY token here (same decision as the UI mint, `decide_ui_token_mint`).
    if caller_authority.is_scoped() {
        return (
            StatusCode::FORBIDDEN,
            "A namespace-scoped identity cannot mint an unrestricted token",
        )
            .into_response();
    }

    let role = match req.role.as_str() {
        "read" => Role::Read,
        "write" => Role::Write,
        "admin" => Role::Admin,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                "Invalid role. Use: read, write, admin",
            )
                .into_response()
        }
    };

    if req.ttl_days == 0 {
        return (StatusCode::BAD_REQUEST, "ttl_days must be > 0").into_response();
    }

    let Some(token_store) = &state.tokens else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "Token storage not configured",
        )
            .into_response();
    };

    // An OIDC admin is held to its credential as on the UI: the token lives no
    // longer than the provider ceiling and what is left of the JWT, and a JWT
    // with nothing left mints nothing.
    let lifetime = MintLifetime::days(
        req.ttl_days,
        caller_mint_ceiling.map(|Extension(MintLifetimeCeiling(secs))| secs),
    );
    if lifetime.secs() == 0 {
        return (
            StatusCode::FORBIDDEN,
            "The credential has expired; a token minted from it would outlive it",
        )
            .into_response();
    }
    match token_store.mint_token(&req.username, lifetime, req.description, role) {
        Ok(minted) => {
            state.audit.log(AuditEntry::token_mint(
                &caller.0,
                "admin",
                &minted.owner,
                &minted.role,
                minted.ttl_secs,
            ));
            Json(crate::auth::MintedTokenResponse::from(minted)).into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

// ── Settings and upstream admin JSON API ─────────────────────────────────────

/// Admin gate (auth::is_admin_path) covers every `/api/v1/admin/` path.
fn parse_format(raw: &str) -> Result<RegistryType, SettingsError> {
    RegistryType::from_str_opt(raw)
        .ok_or_else(|| SettingsError::NotFound("unknown registry format".to_string()))
}

fn parse_index(raw: &str) -> Result<usize, SettingsError> {
    raw.parse::<usize>()
        .map_err(|_| SettingsError::NotFound("invalid upstream index".to_string()))
}

fn body_object(body: &Value) -> Result<&Map<String, Value>, SettingsError> {
    body.as_object().ok_or_else(|| {
        SettingsError::Invalid(vec!["request body must be a JSON object".to_string()])
    })
}

fn body_group(body: &Map<String, Value>) -> Result<Option<String>, SettingsError> {
    match body.get("group") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(group)) => Ok(Some(group.clone())),
        Some(_) => Err(SettingsError::Invalid(vec![
            "group must be a string".to_string()
        ])),
    }
}

fn body_order(body: &Map<String, Value>) -> Result<Vec<usize>, SettingsError> {
    let Some(value) = body.get("order") else {
        return Err(SettingsError::Invalid(
            vec!["order is required".to_string()],
        ));
    };
    let Some(items) = value.as_array() else {
        return Err(SettingsError::Invalid(vec![
            "order must be an array of upstream indexes".to_string(),
        ]));
    };
    let mut order = Vec::with_capacity(items.len());
    for item in items {
        let Some(index) = item.as_u64().and_then(|value| usize::try_from(value).ok()) else {
            return Err(SettingsError::Invalid(vec![
                "order must be an array of non-negative upstream indexes".to_string(),
            ]));
        };
        order.push(index);
    }
    Ok(order)
}

fn body_names(body: &Map<String, Value>) -> Result<Vec<String>, SettingsError> {
    let Some(value) = body.get("names") else {
        return Err(SettingsError::Invalid(
            vec!["names is required".to_string()],
        ));
    };
    let Some(items) = value.as_array() else {
        return Err(SettingsError::Invalid(vec![
            "names must be an array of source names".to_string(),
        ]));
    };
    let mut names = Vec::with_capacity(items.len());
    for item in items {
        let Some(name) = item.as_str() else {
            return Err(SettingsError::Invalid(vec![
                "names must be an array of source names".to_string(),
            ]));
        };
        names.push(name.to_string());
    }
    Ok(names)
}

fn body_rule(body: &Map<String, Value>) -> Result<(String, Vec<String>), SettingsError> {
    let Some(pattern) = body.get("pattern").and_then(Value::as_str) else {
        return Err(SettingsError::Invalid(vec![
            "pattern must be a string".to_string()
        ]));
    };
    let Some(items) = body.get("sources").and_then(Value::as_array) else {
        return Err(SettingsError::Invalid(vec![
            "sources must be an array of source names".to_string(),
        ]));
    };
    let mut sources = Vec::with_capacity(items.len());
    for item in items {
        let Some(name) = item.as_str() else {
            return Err(SettingsError::Invalid(vec![
                "sources must be an array of source names".to_string(),
            ]));
        };
        sources.push(name.to_string());
    }
    Ok((pattern.to_string(), sources))
}

async fn admin_get_settings(State(state): State<AppState>) -> Json<settings::SettingsView> {
    Json(settings::settings_view(&state))
}

fn json_body(body: Result<Json<Value>, JsonRejection>) -> Result<Value, SettingsError> {
    body.map(|Json(value)| value)
        .map_err(|_| SettingsError::Invalid(vec!["request body must be valid JSON".to_string()]))
}

async fn admin_put_settings(
    State(state): State<AppState>,
    Extension(user): Extension<AuthenticatedUser>,
    body: Result<Json<Value>, JsonRejection>,
) -> Result<Json<settings::Applied>, SettingsError> {
    let body = json_body(body)?;
    let object = body_object(&body)?;
    let patch = object
        .get("patch")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            SettingsError::Invalid(vec![
                "request body must be an object with a \"patch\" object".to_string(),
            ])
        })?;
    let applied = settings::apply_settings(&state, patch).await?;
    let keys: Vec<&str> = patch.keys().map(String::as_str).collect();
    state.audit.log(AuditEntry::new(
        "settings_update",
        &user.0,
        "",
        "settings",
        &format!("keys={}", keys.join(",")),
    ));
    tracing::info!(actor = %user.0, keys = ?keys, "admin settings updated");
    Ok(Json(applied))
}

async fn admin_get_upstreams(
    State(state): State<AppState>,
    Path(format_raw): Path<String>,
) -> Result<Json<settings::UpstreamsView>, SettingsError> {
    let format = parse_format(&format_raw)?;
    settings::upstreams_view(&state, format).map(Json)
}

async fn admin_add_upstream(
    State(state): State<AppState>,
    Extension(user): Extension<AuthenticatedUser>,
    Path(format_raw): Path<String>,
    body: Result<Json<Value>, JsonRejection>,
) -> Result<Json<settings::Applied>, SettingsError> {
    let format = parse_format(&format_raw)?;
    let body = json_body(body)?;
    let object = body_object(&body)?;
    let group = body_group(object)?;
    let applied = settings::add_upstream(&state, format, group.as_deref(), object).await?;
    state.audit.log(AuditEntry::new(
        "upstream_add",
        &user.0,
        "",
        format.as_str(),
        "upstream added",
    ));
    Ok(Json(applied))
}

#[derive(Deserialize, Default)]
struct GroupQuery {
    group: Option<String>,
}

async fn admin_delete_upstream(
    State(state): State<AppState>,
    Extension(user): Extension<AuthenticatedUser>,
    Path((format_raw, index_raw)): Path<(String, String)>,
    Query(query): Query<GroupQuery>,
) -> Result<Json<settings::Applied>, SettingsError> {
    let format = parse_format(&format_raw)?;
    let index = parse_index(&index_raw)?;
    let applied = settings::remove_upstream(&state, format, query.group.as_deref(), index).await?;
    state.audit.log(AuditEntry::new(
        "upstream_remove",
        &user.0,
        "",
        format.as_str(),
        &format!("index={index}"),
    ));
    Ok(Json(applied))
}

async fn admin_update_upstream(
    State(state): State<AppState>,
    Extension(user): Extension<AuthenticatedUser>,
    Path((format_raw, index_raw)): Path<(String, String)>,
    Query(query): Query<GroupQuery>,
    body: Result<Json<Value>, JsonRejection>,
) -> Result<Json<settings::Applied>, SettingsError> {
    let format = parse_format(&format_raw)?;
    let index = parse_index(&index_raw)?;
    let body = json_body(body)?;
    let object = body_object(&body)?;
    let applied =
        settings::update_upstream(&state, format, query.group.as_deref(), index, object).await?;
    state.audit.log(AuditEntry::new(
        "upstream_update",
        &user.0,
        "",
        format.as_str(),
        &format!("index={index}"),
    ));
    Ok(Json(applied))
}

async fn admin_reorder_upstreams(
    State(state): State<AppState>,
    Extension(user): Extension<AuthenticatedUser>,
    Path(format_raw): Path<String>,
    body: Result<Json<Value>, JsonRejection>,
) -> Result<Json<settings::Applied>, SettingsError> {
    let format = parse_format(&format_raw)?;
    let body = json_body(body)?;
    let object = body_object(&body)?;
    let group = body_group(object)?;
    let order = body_order(object)?;
    let applied = settings::reorder_upstreams(&state, format, group.as_deref(), &order).await?;
    state.audit.log(AuditEntry::new(
        "upstream_reorder",
        &user.0,
        "",
        format.as_str(),
        "upstreams reordered",
    ));
    Ok(Json(applied))
}

async fn admin_reorder_sources(
    State(state): State<AppState>,
    Extension(user): Extension<AuthenticatedUser>,
    Path(format_raw): Path<String>,
    body: Result<Json<Value>, JsonRejection>,
) -> Result<Json<settings::Applied>, SettingsError> {
    let format = parse_format(&format_raw)?;
    let body = json_body(body)?;
    let object = body_object(&body)?;
    let names = body_names(object)?;
    let applied = settings::reorder_sources(&state, format, &names).await?;
    state.audit.log(AuditEntry::new(
        "sources_reorder",
        &user.0,
        "",
        format.as_str(),
        "sources reordered",
    ));
    Ok(Json(applied))
}

async fn admin_add_package_rule(
    State(state): State<AppState>,
    Extension(user): Extension<AuthenticatedUser>,
    Path(format_raw): Path<String>,
    body: Result<Json<Value>, JsonRejection>,
) -> Result<Json<settings::Applied>, SettingsError> {
    let format = parse_format(&format_raw)?;
    let body = json_body(body)?;
    let object = body_object(&body)?;
    let (pattern, sources) = body_rule(object)?;
    let applied = settings::add_package_rule(&state, format, &pattern, &sources).await?;
    state.audit.log(AuditEntry::new(
        "package_rule_add",
        &user.0,
        "",
        format.as_str(),
        &format!("pattern={pattern}"),
    ));
    Ok(Json(applied))
}

async fn admin_remove_package_rule(
    State(state): State<AppState>,
    Extension(user): Extension<AuthenticatedUser>,
    Path((format_raw, index_raw)): Path<(String, String)>,
) -> Result<Json<settings::Applied>, SettingsError> {
    let format = parse_format(&format_raw)?;
    let index = parse_index(&index_raw)?;
    let applied = settings::remove_package_rule(&state, format, index).await?;
    state.audit.log(AuditEntry::new(
        "package_rule_remove",
        &user.0,
        "",
        format.as_str(),
        &format!("index={index}"),
    ));
    Ok(Json(applied))
}

async fn admin_update_package_rule(
    State(state): State<AppState>,
    Extension(user): Extension<AuthenticatedUser>,
    Path((format_raw, index_raw)): Path<(String, String)>,
    body: Result<Json<Value>, JsonRejection>,
) -> Result<Json<settings::Applied>, SettingsError> {
    let format = parse_format(&format_raw)?;
    let index = parse_index(&index_raw)?;
    let body = json_body(body)?;
    let object = body_object(&body)?;
    let (pattern, sources) = body_rule(object)?;
    let applied = settings::update_package_rule(&state, format, index, &pattern, &sources).await?;
    state.audit.log(AuditEntry::new(
        "package_rule_update",
        &user.0,
        "",
        format.as_str(),
        &format!("index={index}"),
    ));
    Ok(Json(applied))
}

#[cfg(test)]
#[allow(clippy::await_holding_lock)]
mod tests {
    use crate::test_helpers::{
        create_test_context_with_auth, send, send_with_headers, TestContext,
    };
    use crate::tokens::Role;
    use axum::http::{Method, StatusCode};
    use base64::{engine::general_purpose::STANDARD, Engine};

    const URI: &str = "/api/v1/admin/reindex";

    fn mint(ctx: &TestContext, role: Role) -> String {
        ctx.state
            .tokens
            .as_ref()
            .expect("token store enabled")
            .create_token("tester", 30, None, role)
            .expect("create token")
    }

    async fn post_bearer(ctx: &TestContext, uri: &str, token: &str) -> StatusCode {
        let auth = format!("Bearer {token}");
        send_with_headers(
            &ctx.app,
            Method::POST,
            uri,
            vec![("Authorization", &auth)],
            "",
        )
        .await
        .status()
    }

    async fn post_basic(ctx: &TestContext, uri: &str, cred: &str) -> StatusCode {
        let auth = format!("Basic {}", STANDARD.encode(cred));
        send_with_headers(
            &ctx.app,
            Method::POST,
            uri,
            vec![("Authorization", &auth)],
            "",
        )
        .await
        .status()
    }

    #[tokio::test]
    async fn admin_token_accepted() {
        let ctx = create_test_context_with_auth(&[]);
        let tok = mint(&ctx, Role::Admin);
        assert_eq!(post_bearer(&ctx, URI, &tok).await, StatusCode::ACCEPTED);
    }

    #[tokio::test]
    async fn write_token_forbidden() {
        let ctx = create_test_context_with_auth(&[]);
        let tok = mint(&ctx, Role::Write);
        assert_eq!(post_bearer(&ctx, URI, &tok).await, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn read_token_forbidden() {
        let ctx = create_test_context_with_auth(&[]);
        let tok = mint(&ctx, Role::Read);
        assert_eq!(post_bearer(&ctx, URI, &tok).await, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn no_auth_unauthorized() {
        let ctx = create_test_context_with_auth(&[]);
        let status = send(&ctx.app, Method::POST, URI, "").await.status();
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn basic_auth_forbidden_fail_closed() {
        // htpasswd Basic-auth carries no role -> can never be admin.
        let ctx = create_test_context_with_auth(&[("alice", "pw")]);
        let cred = STANDARD.encode("alice:pw");
        let auth = format!("Basic {cred}");
        let status = send_with_headers(
            &ctx.app,
            Method::POST,
            URI,
            vec![("Authorization", &auth)],
            "",
        )
        .await
        .status();
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn basic_password_write_token_forbidden() {
        // #737 lets an API token ride in as the Basic password; a write token via
        // Basic must still be blocked on admin paths, not just on Bearer.
        let ctx = create_test_context_with_auth(&[("alice", "pw")]);
        let tok = mint(&ctx, Role::Write);
        assert_eq!(
            post_basic(&ctx, URI, &format!("x:{tok}")).await,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn basic_password_admin_token_accepted() {
        // A genuine admin token via the Basic password (Docker/twine/Maven style)
        // must still reach the admin endpoint.
        let ctx = create_test_context_with_auth(&[("alice", "pw")]);
        let tok = mint(&ctx, Role::Admin);
        assert_eq!(
            post_basic(&ctx, URI, &format!("x:{tok}")).await,
            StatusCode::ACCEPTED
        );
    }

    #[tokio::test]
    async fn unknown_registry_bad_request() {
        let ctx = create_test_context_with_auth(&[]);
        let tok = mint(&ctx, Role::Admin);
        let status = post_bearer(&ctx, "/api/v1/admin/reindex?registry=crago", &tok).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn scoped_registry_accepted() {
        let ctx = create_test_context_with_auth(&[]);
        let tok = mint(&ctx, Role::Admin);
        let status = post_bearer(&ctx, "/api/v1/admin/reindex?registry=cargo", &tok).await;
        assert_eq!(status, StatusCode::ACCEPTED);
    }

    #[tokio::test]
    async fn second_call_debounced() {
        let ctx = create_test_context_with_auth(&[]);
        let tok = mint(&ctx, Role::Admin);
        assert_eq!(post_bearer(&ctx, URI, &tok).await, StatusCode::ACCEPTED);
        // Immediate second call lands inside the debounce window.
        assert_eq!(
            post_bearer(&ctx, URI, &tok).await,
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    #[tokio::test]
    async fn raw_reindex_stays_write_gated() {
        // Regression pin: the legacy /raw/-/reindex must NOT be swept into the
        // admin gate — a write token still works there.
        let ctx = create_test_context_with_auth(&[]);
        let tok = mint(&ctx, Role::Write);
        let status = post_bearer(&ctx, "/raw/-/reindex", &tok).await;
        assert_eq!(status, StatusCode::OK);
    }

    // ── #746: dedicated admin-gated token mint (POST /api/v1/admin/tokens) ──

    const TOK_URI: &str = "/api/v1/admin/tokens";

    async fn post_json_bearer(
        ctx: &TestContext,
        token: &str,
        body: &str,
    ) -> axum::http::StatusCode {
        let auth = format!("Bearer {token}");
        send_with_headers(
            &ctx.app,
            Method::POST,
            TOK_URI,
            vec![
                ("Authorization", &auth),
                ("Content-Type", "application/json"),
            ],
            body.to_string(),
        )
        .await
        .status()
    }

    /// An admin token mints an admin token here WITHOUT auth.admin_users, and the
    /// minted token is a genuine admin (works on an admin path).
    #[tokio::test]
    async fn admin_mint_admin_token_end_to_end() {
        use crate::test_helpers::body_bytes;
        let ctx = create_test_context_with_auth(&[]);
        let admin = mint(&ctx, Role::Admin);
        let auth = format!("Bearer {admin}");
        let resp = send_with_headers(
            &ctx.app,
            Method::POST,
            TOK_URI,
            vec![
                ("Authorization", &auth),
                ("Content-Type", "application/json"),
            ],
            r#"{"username":"svc","role":"admin"}"#.to_string(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
        let minted = json["token"].as_str().expect("token in response");
        // The freshly minted admin token satisfies the admin gate.
        assert_eq!(
            post_bearer(&ctx, "/api/v1/admin/reindex?registry=cargo", minted).await,
            StatusCode::ACCEPTED
        );
    }

    /// The admin gate protects the mint route: a write/read token, Basic-auth, and
    /// no-auth are all rejected BEFORE minting anything.
    #[tokio::test]
    async fn admin_mint_write_token_forbidden() {
        let ctx = create_test_context_with_auth(&[]);
        let tok = mint(&ctx, Role::Write);
        assert_eq!(
            post_json_bearer(&ctx, &tok, r#"{"username":"svc","role":"admin"}"#).await,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn admin_mint_read_token_forbidden() {
        let ctx = create_test_context_with_auth(&[]);
        let tok = mint(&ctx, Role::Read);
        assert_eq!(
            post_json_bearer(&ctx, &tok, r#"{"username":"svc","role":"admin"}"#).await,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn admin_mint_basic_no_role_forbidden() {
        // htpasswd Basic carries no role → can never reach the mint handler.
        let ctx = create_test_context_with_auth(&[("alice", "pw")]);
        assert_eq!(
            post_basic(&ctx, TOK_URI, "alice:pw").await,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn admin_mint_no_auth_unauthorized() {
        let ctx = create_test_context_with_auth(&[]);
        let status = send(&ctx.app, Method::POST, TOK_URI, "").await.status();
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    /// An admin caller with a bad role string gets 400 (reaches the handler).
    #[tokio::test]
    async fn admin_mint_invalid_role_bad_request() {
        let ctx = create_test_context_with_auth(&[]);
        let tok = mint(&ctx, Role::Admin);
        assert_eq!(
            post_json_bearer(&ctx, &tok, r#"{"username":"svc","role":"superuser"}"#).await,
            StatusCode::BAD_REQUEST
        );
    }

    /// ttl_days=0 (an instantly-expired token) is rejected.
    #[tokio::test]
    async fn admin_mint_zero_ttl_bad_request() {
        let ctx = create_test_context_with_auth(&[]);
        let tok = mint(&ctx, Role::Admin);
        assert_eq!(
            post_json_bearer(
                &ctx,
                &tok,
                r#"{"username":"svc","role":"admin","ttl_days":0}"#
            )
            .await,
            StatusCode::BAD_REQUEST
        );
    }

    // ── settings / upstreams admin API ────────────────────────────────────

    struct ConfigPathGuard {
        old: Option<std::ffi::OsString>,
    }

    impl ConfigPathGuard {
        fn set(path: &std::path::Path) -> Self {
            let old = std::env::var_os("NORA_CONFIG_PATH");
            std::env::set_var("NORA_CONFIG_PATH", path);
            Self { old }
        }
    }

    impl Drop for ConfigPathGuard {
        fn drop(&mut self) {
            match &self.old {
                Some(value) => std::env::set_var("NORA_CONFIG_PATH", value),
                None => std::env::remove_var("NORA_CONFIG_PATH"),
            }
        }
    }

    async fn settings_get(ctx: &TestContext, auth: Option<&str>) -> axum::response::Response {
        match auth {
            Some(auth) => {
                let header = format!("Bearer {auth}");
                send_with_headers(
                    &ctx.app,
                    Method::GET,
                    "/api/v1/admin/settings",
                    vec![("Authorization", &header)],
                    "",
                )
                .await
            }
            None => send(&ctx.app, Method::GET, "/api/v1/admin/settings", "").await,
        }
    }

    #[tokio::test]
    async fn settings_endpoints_require_admin_role() {
        let _lock = crate::test_env::env_lock();
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "[server]\npublic_url = \"https://old.example\"\n").unwrap();
        let _path = ConfigPathGuard::set(&path);
        let ctx = create_test_context_with_auth(&[]);
        let write = mint(&ctx, Role::Write);
        let read = mint(&ctx, Role::Read);
        assert_eq!(
            settings_get(&ctx, Some(&write)).await.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            settings_get(&ctx, Some(&read)).await.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            settings_get(&ctx, None).await.status(),
            StatusCode::UNAUTHORIZED
        );
        let auth = format!("Bearer {write}");
        let resp = send_with_headers(
            &ctx.app,
            Method::PUT,
            "/api/v1/admin/settings",
            vec![
                ("Authorization", &auth),
                ("Content-Type", "application/json"),
            ],
            r#"{"patch":{"server.public_url":"https://new.example"}}"#.to_string(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let admin = mint(&ctx, Role::Admin);
        assert_eq!(
            settings_get(&ctx, Some(&admin)).await.status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn settings_endpoints_allowed_without_auth() {
        let _lock = crate::test_env::env_lock();
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "[server]\npublic_url = \"https://old.example\"\n").unwrap();
        let _path = ConfigPathGuard::set(&path);
        let ctx = crate::test_helpers::create_test_context();
        let resp = send(&ctx.app, Method::GET, "/api/v1/admin/settings", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let json: serde_json::Value =
            serde_json::from_slice(&crate::test_helpers::body_bytes(resp).await).unwrap();
        assert_eq!(json["config_path"].as_str(), Some(path.to_str().unwrap()));
        assert_eq!(json["auth_enabled"], serde_json::Value::Bool(false));
        let resp = send_with_headers(
            &ctx.app,
            Method::PUT,
            "/api/v1/admin/settings",
            vec![("Content-Type", "application/json")],
            r#"{"patch":{"server.public_url":"https://new.example"}}"#.to_string(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let json: serde_json::Value =
            serde_json::from_slice(&crate::test_helpers::body_bytes(resp).await).unwrap();
        assert_eq!(json["restart_required"], serde_json::Value::Bool(true));
        assert!(std::fs::read_to_string(&path)
            .unwrap()
            .contains("https://new.example"));
    }

    #[tokio::test]
    async fn admin_upstream_endpoints_invalid_path_params_not_found() {
        let _lock = crate::test_env::env_lock();
        let ctx = crate::test_helpers::create_test_context();
        for (method, uri, body) in [
            (Method::GET, "/api/v1/admin/upstreams/notaformat", ""),
            (Method::POST, "/api/v1/admin/upstreams/notaformat", "{}"),
            (Method::DELETE, "/api/v1/admin/upstreams/npm/notanumber", ""),
            (
                Method::PUT,
                "/api/v1/admin/upstreams/notaformat/order",
                "{}",
            ),
            (Method::PUT, "/api/v1/admin/upstreams/notaformat/0", "{}"),
            (
                Method::PUT,
                "/api/v1/admin/upstreams/notaformat/sources/order",
                "{}",
            ),
            (
                Method::POST,
                "/api/v1/admin/upstreams/notaformat/rules",
                "{}",
            ),
            (
                Method::PUT,
                "/api/v1/admin/upstreams/notaformat/rules/0",
                "{}",
            ),
            (
                Method::DELETE,
                "/api/v1/admin/upstreams/npm/rules/notanumber",
                "",
            ),
            (
                Method::PUT,
                "/api/v1/admin/upstreams/npm/rules/notanumber",
                "{}",
            ),
        ] {
            let resp = send_with_headers(
                &ctx.app,
                method,
                uri,
                vec![("Content-Type", "application/json")],
                body.to_string(),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{uri}");
        }
        let resp = send(&ctx.app, Method::GET, "/api/v1/admin/upstreams/raw", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let json: serde_json::Value =
            serde_json::from_slice(&crate::test_helpers::body_bytes(resp).await).unwrap();
        assert_eq!(json["supported"], serde_json::Value::Bool(false));
    }

    #[tokio::test]
    async fn admin_source_model_endpoints_manage_upstreams_and_rules() {
        let _lock = crate::test_env::env_lock();
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            "[cargo]\nsource_order = [\"local\", \"a.example\"]\nproxies = [\"https://a.example\"]\n",
        )
        .unwrap();
        let _path = ConfigPathGuard::set(&path);
        let ctx = crate::test_helpers::create_test_context();
        let json_request = |method, uri: &'static str, body: &str| {
            let app = ctx.app.clone();
            let body = body.to_string();
            async move {
                send_with_headers(
                    &app,
                    method,
                    uri,
                    vec![("Content-Type", "application/json")],
                    body,
                )
                .await
            }
        };

        let resp = send(&ctx.app, Method::GET, "/api/v1/admin/upstreams/cargo", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let json: serde_json::Value =
            serde_json::from_slice(&crate::test_helpers::body_bytes(resp).await).unwrap();
        assert!(json.get("selection").is_none());
        assert_eq!(
            json["source_names"],
            serde_json::json!(["local", "a.example"])
        );
        assert_eq!(json["sources"][0]["name"], "local");
        assert_eq!(json["sources"][0]["local"], true);
        assert_eq!(
            json["sources"][0]["upstream_index"],
            serde_json::Value::Null
        );
        assert_eq!(json["sources"][1]["name"], "a.example");
        assert_eq!(json["sources"][1]["upstream_index"], serde_json::json!(0));
        assert!(json["rules"].as_array().is_some_and(Vec::is_empty));

        let resp = json_request(
            Method::POST,
            "/api/v1/admin/upstreams/cargo",
            r#"{"url":"https://b.example","name":"beta","ignore_version":true}"#,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let json: serde_json::Value =
            serde_json::from_slice(&crate::test_helpers::body_bytes(resp).await).unwrap();
        assert_eq!(json["restart_required"], true);
        let saved = crate::config::Config::try_load_from(Some(path.display().to_string()))
            .expect("saved config");
        assert_eq!(saved.cargo.upstreams().len(), 2);
        assert_eq!(saved.cargo.upstreams()[1].name(), Some("beta"));
        assert!(saved.cargo.upstreams()[1].ignore_version());
        assert_eq!(
            saved.cargo.source_order,
            Some(vec![
                "local".to_string(),
                "a.example".to_string(),
                "beta".to_string()
            ])
        );

        let resp = json_request(
            Method::PUT,
            "/api/v1/admin/upstreams/cargo/0",
            r#"{"name":"alpha","explicit":true}"#,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let saved = crate::config::Config::try_load_from(Some(path.display().to_string()))
            .expect("saved config");
        assert_eq!(saved.cargo.upstreams()[0].name(), Some("alpha"));
        assert!(saved.cargo.upstreams()[0].explicit());
        assert_eq!(
            saved.cargo.source_order,
            Some(vec![
                "local".to_string(),
                "alpha".to_string(),
                "beta".to_string()
            ])
        );

        let resp = json_request(
            Method::POST,
            "/api/v1/admin/upstreams/cargo/rules",
            r#"{"pattern":"foo/*","sources":["local","alpha"]}"#,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let saved = crate::config::Config::try_load_from(Some(path.display().to_string()))
            .expect("saved config");
        assert_eq!(saved.cargo.package_sources.len(), 1);
        assert_eq!(saved.cargo.package_sources[0].pattern, "foo/*");
        assert_eq!(
            saved.cargo.package_sources[0].sources,
            vec!["local", "alpha"]
        );

        let resp = json_request(
            Method::PUT,
            "/api/v1/admin/upstreams/cargo/rules/0",
            r#"{"pattern":"bar/*","sources":["local"]}"#,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let saved = crate::config::Config::try_load_from(Some(path.display().to_string()))
            .expect("saved config");
        assert_eq!(saved.cargo.package_sources.len(), 1);
        assert_eq!(saved.cargo.package_sources[0].pattern, "bar/*");
        assert_eq!(saved.cargo.package_sources[0].sources, vec!["local"]);

        let resp = json_request(
            Method::PUT,
            "/api/v1/admin/upstreams/cargo/rules/9",
            r#"{"pattern":"*","sources":["local"]}"#,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let resp = json_request(
            Method::PUT,
            "/api/v1/admin/upstreams/cargo/rules/0",
            r#"{"pattern":"x/*","sources":["ghost"]}"#,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let saved = crate::config::Config::try_load_from(Some(path.display().to_string()))
            .expect("saved config");
        assert_eq!(saved.cargo.package_sources[0].pattern, "bar/*");

        let resp = json_request(Method::DELETE, "/api/v1/admin/upstreams/cargo/rules/0", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let saved = crate::config::Config::try_load_from(Some(path.display().to_string()))
            .expect("saved config");
        assert!(saved.cargo.package_sources.is_empty());

        let resp = json_request(
            Method::PUT,
            "/api/v1/admin/upstreams/cargo/sources/order",
            r#"{"names":["alpha","local","beta"]}"#,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let saved = crate::config::Config::try_load_from(Some(path.display().to_string()))
            .expect("saved config");
        assert_eq!(
            saved.cargo.source_order,
            Some(vec![
                "alpha".to_string(),
                "local".to_string(),
                "beta".to_string()
            ])
        );

        let resp = json_request(Method::DELETE, "/api/v1/admin/upstreams/cargo/1", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let saved = crate::config::Config::try_load_from(Some(path.display().to_string()))
            .expect("saved config");
        assert_eq!(saved.cargo.upstreams().len(), 1);
        assert_eq!(
            saved.cargo.source_order,
            Some(vec!["alpha".to_string(), "local".to_string()])
        );

        // The order endpoint still accepts the old upstream-index form.
        let resp = json_request(
            Method::PUT,
            "/api/v1/admin/upstreams/cargo/order",
            r#"{"order":[0]}"#,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn admin_source_model_endpoints_require_admin_role() {
        let _lock = crate::test_env::env_lock();
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "[cargo]\nproxies = [\"https://a.example\"]\n").unwrap();
        let _path = ConfigPathGuard::set(&path);
        let ctx = create_test_context_with_auth(&[]);
        let write = mint(&ctx, Role::Write);
        let auth = format!("Bearer {write}");
        for (method, uri, body) in [
            (
                Method::PUT,
                "/api/v1/admin/upstreams/cargo/0",
                r#"{"explicit":true}"#,
            ),
            (
                Method::POST,
                "/api/v1/admin/upstreams/cargo/rules",
                r#"{"pattern":"*","sources":["local"]}"#,
            ),
            (
                Method::PUT,
                "/api/v1/admin/upstreams/cargo/rules/0",
                r#"{"pattern":"*","sources":["local"]}"#,
            ),
            (Method::DELETE, "/api/v1/admin/upstreams/cargo/rules/0", ""),
            (
                Method::PUT,
                "/api/v1/admin/upstreams/cargo/sources/order",
                r#"{"names":["local","a.example"]}"#,
            ),
        ] {
            let resp = send_with_headers(
                &ctx.app,
                method,
                uri,
                vec![
                    ("Authorization", &auth),
                    ("Content-Type", "application/json"),
                ],
                body.to_string(),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{uri}");
        }
    }

    // ── in-process restart (POST /api/v1/admin/restart) ──────────────────

    const RESTART_URI: &str = "/api/v1/admin/restart";

    async fn post_restart_bearer(ctx: &TestContext, token: &str) -> axum::response::Response {
        let auth = format!("Bearer {token}");
        send_with_headers(
            &ctx.app,
            Method::POST,
            RESTART_URI,
            vec![("Authorization", &auth)],
            "",
        )
        .await
    }

    /// The restart route sits under the admin gate: non-admin tokens get 403, no
    /// credential gets 401, and only an admin reaches the handler (which marks the
    /// process for restart and answers 200).
    #[tokio::test]
    async fn restart_endpoint_requires_admin_and_marks_restart() {
        let ctx = create_test_context_with_auth(&[]);
        let admin = mint(&ctx, Role::Admin);
        let write = mint(&ctx, Role::Write);
        let read = mint(&ctx, Role::Read);
        assert!(!ctx.state.control.restart_requested());

        assert_eq!(
            post_restart_bearer(&ctx, &write).await.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            post_restart_bearer(&ctx, &read).await.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send(&ctx.app, Method::POST, RESTART_URI, "").await.status(),
            StatusCode::UNAUTHORIZED
        );
        assert!(
            !ctx.state.control.restart_requested(),
            "refused requests do not request a restart"
        );

        let resp = post_restart_bearer(&ctx, &admin).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let json: serde_json::Value =
            serde_json::from_slice(&crate::test_helpers::body_bytes(resp).await).unwrap();
        assert_eq!(json["status"], "restarting");
        assert!(ctx.state.control.restart_requested());
    }

    /// Without auth configured the admin route is open (the middleware inserts the
    /// anonymous identity) and still requests the restart.
    #[tokio::test]
    async fn restart_endpoint_allowed_without_auth() {
        let ctx = crate::test_helpers::create_test_context();
        assert!(!ctx.state.control.restart_requested());
        let resp = send(&ctx.app, Method::POST, RESTART_URI, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(ctx.state.control.restart_requested());
    }
}
