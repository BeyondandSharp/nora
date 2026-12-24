// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Global settings page and per-format upstream source panel (HTMX).
//!
//! This module renders HTML from `crate::settings`'s view structs and forwards
//! form submissions to its write functions; it never parses or writes TOML
//! itself, and it never echoes a secret value.

use super::components::{html_escape, layout_dark};
use super::i18n::{get_translations, Lang, Translations};
use super::templates::encode_uri_component;
use crate::auth::AuthenticatedRole;
use crate::registry_type::RegistryType;
use crate::settings::{
    self, Applied, Apply, Field, FieldKind, SettingsError, SettingsView, UpstreamsView,
};
use crate::AppState;
use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    Extension,
};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::fmt::Write as _;

const CONFIRM_ENABLE_AUTH_SCRIPT: &str = r##"<script>
function noraConfirmEnableAuth(form) {
    var cb = form.querySelector('input[name="auth.enabled"]');
    if (!cb || !cb.checked || cb.dataset.initial === 'true') { return true; }
    var el = document.getElementById('auth-enable-confirm-text');
    return window.confirm(el ? el.textContent : '');
}
if (!window.noraHtmlErrorSwap) {
    window.noraHtmlErrorSwap = true;
    document.body.addEventListener('htmx:beforeSwap', function (evt) {
        var xhr = evt.detail.xhr;
        if (xhr && xhr.status >= 400 && (xhr.getResponseHeader('content-type') || '').indexOf('text/html') !== -1) {
            evt.detail.shouldSwap = true;
            evt.detail.isError = false;
        }
    });
}
(function () {
    function snapshot(form) {
        var data = new FormData(form);
        var pairs = [];
        data.forEach(function (value, key) {
            pairs.push(encodeURIComponent(key) + '=' + encodeURIComponent(String(value)));
        });
        pairs.sort();
        return pairs.join('&');
    }
    function applyDirtyState(form) {
        var bar = form.querySelector('[data-settings-save-bar]');
        if (!bar) { return; }
        if (typeof form.__noraInitialSnapshot !== 'string') {
            form.__noraInitialSnapshot = snapshot(form);
        }
        var dirty = snapshot(form) !== form.__noraInitialSnapshot;
        bar.dataset.dirty = dirty ? 'true' : 'false';
        if (dirty) {
            bar.classList.remove('translate-y-full', 'opacity-0', 'pointer-events-none');
            bar.classList.add('translate-y-0', 'opacity-100');
        } else {
            bar.classList.remove('translate-y-0', 'opacity-100');
            bar.classList.add('translate-y-full', 'opacity-0', 'pointer-events-none');
        }
    }
    window.noraUpdateSettingsDirty = function (target) {
        if (!target || !target.closest) { return; }
        var form = target.closest('#settings-form');
        if (form) { applyDirtyState(form); }
    };
    window.noraInitSettingsForm = function () {
        var form = document.getElementById('settings-form');
        if (!form) { return; }
        form.__noraInitialSnapshot = snapshot(form);
        applyDirtyState(form);
    };
    window.noraUndoSettings = function (target) {
        var form = target && target.closest ? target.closest('#settings-form') : null;
        if (!form) { form = document.getElementById('settings-form'); }
        if (!form) { return; }
        form.reset();
        applyDirtyState(form);
    };
    if (!window.noraSettingsDirtyBound) {
        window.noraSettingsDirtyBound = true;
        document.addEventListener('input', function (evt) {
            window.noraUpdateSettingsDirty(evt.target);
        });
        document.addEventListener('change', function (evt) {
            window.noraUpdateSettingsDirty(evt.target);
        });
        document.addEventListener('click', function (evt) {
            var target = evt.target;
            if (!target || !target.closest) { return; }
            if (!target.closest('[data-settings-undo]')) { return; }
            evt.preventDefault();
            window.noraUndoSettings(target);
        });
    }
    window.noraInitSettingsForm();
})();
</script>"##;

/// Query shared by the settings page, the save endpoint and the upstream panel.
#[derive(Debug, Default, serde::Deserialize)]
pub(super) struct UiSettingsQuery {
    lang: Option<String>,
    group: Option<String>,
}

fn lang_from_parts(query_lang: Option<&str>, form_lang: Option<&str>, headers: &HeaderMap) -> Lang {
    if let Some(lang) = query_lang {
        return Lang::from_str(lang);
    }
    if let Some(lang) = form_lang {
        return Lang::from_str(lang);
    }
    super::extract_lang_from_headers(headers)
}

/// Whether this caller may use the settings surface: an admin when
/// authentication is on, and anyone when it is off (the page warns then).
fn caller_is_admin(state: &AppState, role: Option<&Extension<AuthenticatedRole>>) -> bool {
    !state.config.auth.enabled || role.is_some_and(|Extension(r)| r.0.can_admin())
}

fn forbidden_response(lang: Lang) -> Response {
    let t = get_translations(lang);
    let body = format!(
        concat!(
            "<!DOCTYPE html><html><head><meta charset=\"UTF-8\"><title>403</title></head>",
            "<body class=\"bg-[#0f172a] text-slate-200 p-8\"><h1 class=\"text-2xl font-bold mb-2\">403</h1>",
            "<p class=\"text-slate-400\">{}</p></body></html>"
        ),
        html_escape(t.settings_err_forbidden)
    );
    (StatusCode::FORBIDDEN, Html(body)).into_response()
}

pub(super) fn admin_error(
    state: &AppState,
    role: Option<&Extension<AuthenticatedRole>>,
    lang: Lang,
) -> Option<Response> {
    if caller_is_admin(state, role) {
        None
    } else {
        Some(forbidden_response(lang))
    }
}

/// Server-render the format's upstream source panel (with its add form, sources,
/// ordering, flags, rules and edit/delete controls) at the top of a format page.
/// Injected right after the layout's `<main>` open tag, so every format page
/// gets it without changing the existing template signatures.
pub(super) fn attach_upstream_controls(
    state: &AppState,
    role: Option<&Extension<AuthenticatedRole>>,
    format: &str,
    lang: Lang,
    html: String,
) -> String {
    if format == "raw" || !caller_is_admin(state, role) {
        return html;
    }
    const MAIN_OPEN: &str = r#"<main class="flex-1 overflow-y-auto p-4 md:p-6">"#;
    let Some(pos) = html.find(MAIN_OPEN) else {
        return html;
    };
    let insert_at = pos + MAIN_OPEN.len();
    let Some(rt) = RegistryType::from_str_opt(format) else {
        return html;
    };
    let panel = match settings::upstreams_view(state, rt) {
        Ok(view) => render_upstream_panel(&view, lang, None, None),
        Err(err) => {
            let msg = settings_error_text(&err, lang);
            error_panel_html(rt.as_str(), lang, &msg)
        }
    };
    let controls = format!(
        r##"{panel}
        {HTMX_ERROR_SWAP_SCRIPT}"##,
        panel = panel,
    );
    format!("{}{}{}", &html[..insert_at], controls, &html[insert_at..])
}

const HTMX_ERROR_SWAP_SCRIPT: &str = r##"<script>
if (!window.noraHtmlErrorSwap) {
    window.noraHtmlErrorSwap = true;
    document.body.addEventListener('htmx:beforeSwap', function (evt) {
        var xhr = evt.detail.xhr;
        if (xhr && xhr.status >= 400 && (xhr.getResponseHeader('content-type') || '').indexOf('text/html') !== -1) {
            evt.detail.shouldSwap = true;
            evt.detail.isError = false;
        }
    });
}
</script>"##;

// ==================== Form parsing ====================

fn decode_component(s: &str) -> String {
    let replaced = s.replace('+', " ");
    percent_encoding::percent_decode_str(&replaced)
        .decode_utf8_lossy()
        .into_owned()
}

fn parse_form_pairs(body: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(body);
    text.split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            (decode_component(key), decode_component(value))
        })
        .collect()
}

fn pairs_to_map(pairs: &[(String, String)]) -> HashMap<String, Vec<String>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    for (key, value) in pairs {
        map.entry(key.clone()).or_default().push(value.clone());
    }
    map
}

// ==================== Settings handlers ====================

/// GET /ui/settings — the full settings page.
pub(super) async fn settings_page(
    State(state): State<AppState>,
    Query(query): Query<UiSettingsQuery>,
    headers: HeaderMap,
    role: Option<Extension<AuthenticatedRole>>,
) -> Response {
    let lang = lang_from_parts(query.lang.as_deref(), None, &headers);
    if let Some(resp) = admin_error(&state, role.as_ref(), lang) {
        return resp;
    }
    let view = settings::settings_view(&state);
    Html(render_settings_full(&view, lang, None, None)).into_response()
}

/// POST /api/ui/settings — apply the submitted settings form.
pub(super) async fn settings_save(
    State(state): State<AppState>,
    Query(query): Query<UiSettingsQuery>,
    headers: HeaderMap,
    role: Option<Extension<AuthenticatedRole>>,
    body: Bytes,
) -> Response {
    let pairs = parse_form_pairs(&body);
    let form_lang = pairs
        .iter()
        .rev()
        .find(|(k, _)| k == "lang")
        .map(|(_, v)| v.as_str());
    let lang = lang_from_parts(query.lang.as_deref(), form_lang, &headers);
    if let Some(resp) = admin_error(&state, role.as_ref(), lang) {
        return resp;
    }
    let htmx = headers.get("hx-request").is_some();
    let map = pairs_to_map(&pairs);
    let view = settings::settings_view(&state);
    let patch = build_settings_patch(&view, &map);

    match settings::apply_settings(&state, &patch).await {
        Ok(applied) => {
            let fresh = settings::settings_view(&state);
            let html = render_settings_response(&fresh, lang, Some(&applied), None, htmx);
            (StatusCode::OK, Html(html)).into_response()
        }
        Err(err) => {
            let status = settings_error_status(&err);
            let message = settings_error_text(&err, lang);
            let fresh = settings::settings_view(&state);
            let html = render_settings_response(&fresh, lang, None, Some(&message), htmx);
            (status, Html(html)).into_response()
        }
    }
}

/// POST /api/ui/restart — restart the NORA process from the header button.
/// Admin-only when authentication is on; the open instance (auth off) is
/// allowed, like the settings surface.
pub(super) async fn ui_restart(
    State(state): State<AppState>,
    Query(query): Query<UiSettingsQuery>,
    headers: HeaderMap,
    role: Option<Extension<AuthenticatedRole>>,
) -> Response {
    let lang = lang_from_parts(query.lang.as_deref(), None, &headers);
    if let Some(resp) = admin_error(&state, role.as_ref(), lang) {
        return resp;
    }
    let _requested = crate::restart::request_restart(&state);
    (
        StatusCode::OK,
        axum::Json(serde_json::json!({ "status": "restarting" })),
    )
        .into_response()
}

/// Turn the submitted form into the JSON patch `apply_settings` takes. Only
/// writable, non-overridden, present fields are forwarded; values are sent as
/// strings (plus JSON for multi-select) because the service layer accepts and
/// validates both forms. Secrets left blank are not sent at all.
fn build_settings_patch(
    view: &SettingsView,
    map: &HashMap<String, Vec<String>>,
) -> Map<String, Value> {
    let mut patch = Map::new();
    for section in &view.sections {
        for field in &section.fields {
            let Some(values) = map.get(&field.key) else {
                continue;
            };
            // A disabled input is not submitted by a browser; if a crafted
            // request does submit an overridden/read-only key, forward it so
            // the service layer refuses it (409 EnvOverridden / 422 Invalid)
            // instead of silently dropping the write.
            if field.secret {
                let raw = values.last().map(String::as_str).unwrap_or("");
                if raw.is_empty() {
                    continue;
                }
                patch.insert(field.key.clone(), Value::String(raw.to_string()));
                continue;
            }
            let value = match &field.kind {
                FieldKind::Bool => {
                    let on = values.iter().any(|v| {
                        matches!(
                            v.trim().to_ascii_lowercase().as_str(),
                            "true" | "1" | "on" | "yes"
                        )
                    });
                    Value::String(if on { "true" } else { "false" }.to_string())
                }
                FieldKind::MultiSelect => {
                    let mut items: Vec<String> = Vec::new();
                    for raw in values {
                        for part in raw.split(',') {
                            let item = part.trim();
                            if !item.is_empty() && !items.iter().any(|seen| seen == item) {
                                items.push(item.to_string());
                            }
                        }
                    }
                    Value::String(items.join(","))
                }
                FieldKind::Text | FieldKind::Number | FieldKind::Select | FieldKind::Json => {
                    let raw = values.last().map(String::as_str).unwrap_or("");
                    Value::String(raw.to_string())
                }
            };
            patch.insert(field.key.clone(), value);
        }
    }
    patch
}

fn settings_error_status(err: &SettingsError) -> StatusCode {
    match err {
        SettingsError::Unauthenticated => StatusCode::UNAUTHORIZED,
        SettingsError::Forbidden => StatusCode::FORBIDDEN,
        SettingsError::NoConfigFile => StatusCode::CONFLICT,
        SettingsError::Unwritable(_) => StatusCode::INTERNAL_SERVER_ERROR,
        SettingsError::EnvOverridden { .. } => StatusCode::CONFLICT,
        SettingsError::Invalid(_) => StatusCode::UNPROCESSABLE_ENTITY,
        SettingsError::Conflict(_) => StatusCode::CONFLICT,
        SettingsError::NotFound(_) => StatusCode::NOT_FOUND,
        SettingsError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn settings_error_text(err: &SettingsError, lang: Lang) -> String {
    let t = get_translations(lang);
    match err {
        SettingsError::Unauthenticated => t.settings_err_unauthenticated.to_string(),
        SettingsError::Forbidden => t.settings_err_forbidden.to_string(),
        SettingsError::NoConfigFile => t.settings_err_no_config.to_string(),
        SettingsError::Unwritable(msg) => t.settings_err_unwritable.replace("{msg}", msg),
        SettingsError::EnvOverridden { key, env } => t
            .settings_err_env_overridden
            .replace("{key}", key)
            .replace("{env}", env),
        SettingsError::Invalid(errors) => t
            .settings_err_invalid
            .replace("{errors}", &errors.join("; ")),
        SettingsError::Conflict(msg) => t.settings_err_conflict.replace("{msg}", msg),
        SettingsError::NotFound(msg) => t.settings_err_not_found.replace("{msg}", msg),
        SettingsError::Io(msg) => t.settings_err_io.replace("{msg}", msg),
    }
}

// ==================== Upstream handlers ====================

fn format_not_found(format: &str, lang: Lang) -> Response {
    let msg = get_translations(lang)
        .settings_err_not_found
        .replace("{msg}", format);
    error_panel(format, lang, &msg, StatusCode::NOT_FOUND)
}

fn error_panel_html(format: &str, lang: Lang, message: &str) -> String {
    let t = get_translations(lang);
    format!(
        r##"<div id="upstream-panel-{}" class="upstream-panel mb-6 bg-[#1e293b] rounded-lg border border-slate-700 p-4 md:p-6">
            <div class="mb-3 flex items-center justify-between">
                <h2 class="text-lg font-semibold text-slate-200">{} — {}</h2>
                <span class="px-2 py-0.5 text-xs font-medium text-orange-400 bg-orange-900/30 border border-orange-800 rounded">{}</span>
            </div>
            <div id="upstream-error" role="alert" class="bg-red-900/30 border border-red-700 rounded-lg p-4 text-red-400">{}</div>
        </div>"##,
        html_escape(format),
        html_escape(t.upstream_panel_title),
        html_escape(format),
        html_escape(t.settings_marker_restart),
        html_escape(message),
    )
}

fn error_panel(format: &str, lang: Lang, message: &str, status: StatusCode) -> Response {
    (status, Html(error_panel_html(format, lang, message))).into_response()
}

fn panel_after_result(
    state: &AppState,
    rt: RegistryType,
    lang: Lang,
    result: Result<Applied, SettingsError>,
) -> Response {
    match result {
        Ok(applied) => match settings::upstreams_view(state, rt) {
            Ok(view) => {
                let html = render_upstream_panel(&view, lang, Some(&applied), None);
                (StatusCode::OK, Html(html)).into_response()
            }
            Err(err) => {
                let status = settings_error_status(&err);
                let msg = settings_error_text(&err, lang);
                error_panel(rt.as_str(), lang, &msg, status)
            }
        },
        Err(err) => {
            let status = settings_error_status(&err);
            let msg = settings_error_text(&err, lang);
            panel_with_error(state, rt, lang, &msg, status)
        }
    }
}

fn panel_with_error(
    state: &AppState,
    rt: RegistryType,
    lang: Lang,
    message: &str,
    status: StatusCode,
) -> Response {
    match settings::upstreams_view(state, rt) {
        Ok(view) => {
            let html = render_upstream_panel(&view, lang, None, Some(message));
            (status, Html(html)).into_response()
        }
        Err(_) => error_panel(rt.as_str(), lang, message, status),
    }
}

/// GET /api/ui/upstreams/{format} — the upstream panel fragment.
pub(super) async fn upstreams_get(
    State(state): State<AppState>,
    Path(format): Path<String>,
    Query(query): Query<UiSettingsQuery>,
    headers: HeaderMap,
    role: Option<Extension<AuthenticatedRole>>,
) -> Response {
    let lang = lang_from_parts(query.lang.as_deref(), None, &headers);
    if let Some(resp) = admin_error(&state, role.as_ref(), lang) {
        return resp;
    }
    let Some(rt) = RegistryType::from_str_opt(&format) else {
        return format_not_found(&format, lang);
    };
    match settings::upstreams_view(&state, rt) {
        Ok(view) => Html(render_upstream_panel(&view, lang, None, None)).into_response(),
        Err(err) => {
            let status = settings_error_status(&err);
            let msg = settings_error_text(&err, lang);
            error_panel(rt.as_str(), lang, &msg, status)
        }
    }
}

/// POST /api/ui/upstreams/{format} — add one upstream entry.
pub(super) async fn upstreams_add(
    State(state): State<AppState>,
    Path(format): Path<String>,
    Query(query): Query<UiSettingsQuery>,
    headers: HeaderMap,
    role: Option<Extension<AuthenticatedRole>>,
    body: Bytes,
) -> Response {
    let pairs = parse_form_pairs(&body);
    let form_lang = pairs
        .iter()
        .rev()
        .find(|(k, _)| k == "lang")
        .map(|(_, v)| v.as_str());
    let lang = lang_from_parts(query.lang.as_deref(), form_lang, &headers);
    if let Some(resp) = admin_error(&state, role.as_ref(), lang) {
        return resp;
    }
    let Some(rt) = RegistryType::from_str_opt(&format) else {
        return format_not_found(&format, lang);
    };
    let view = match settings::upstreams_view(&state, rt) {
        Ok(view) => view,
        Err(err) => {
            let status = settings_error_status(&err);
            let msg = settings_error_text(&err, lang);
            return error_panel(rt.as_str(), lang, &msg, status);
        }
    };
    let map = pairs_to_map(&pairs);
    let (group, body_map) = match build_add_body(&view, &map, lang) {
        Ok(built) => built,
        Err(msg) => {
            return panel_with_error(&state, rt, lang, &msg, StatusCode::UNPROCESSABLE_ENTITY);
        }
    };
    let group = group.or_else(|| {
        query
            .group
            .clone()
            .map(|g| g.trim().to_string())
            .filter(|g| !g.is_empty())
    });
    let result = settings::add_upstream(&state, rt, group.as_deref(), &body_map).await;
    panel_after_result(&state, rt, lang, result)
}

/// Build the JSON body for `add_upstream` from the add-fields form. Returns the
/// group name (for rpm/deb) and the body map keyed by `add_fields[].key`.
fn build_add_body(
    view: &UpstreamsView,
    map: &HashMap<String, Vec<String>>,
    lang: Lang,
) -> Result<(Option<String>, Map<String, Value>), String> {
    let t = get_translations(lang);
    let mut body = Map::new();
    let mut group: Option<String> = None;
    for field in &view.add_fields {
        if field.overridden || field.read_only {
            continue;
        }
        let values = map.get(&field.key);
        let last = values
            .and_then(|v| v.last())
            .map(|s| s.as_str())
            .unwrap_or("");
        if field.secret {
            if !last.is_empty() {
                body.insert(field.key.clone(), Value::String(last.to_string()));
            }
            continue;
        }
        let value = match &field.kind {
            FieldKind::Bool => {
                let on = values.is_some_and(|v| {
                    v.iter().any(|item| {
                        matches!(
                            item.trim().to_ascii_lowercase().as_str(),
                            "true" | "1" | "on" | "yes"
                        )
                    })
                });
                Value::Bool(on)
            }
            FieldKind::Number => {
                let trimmed = last.trim();
                if trimmed.is_empty() {
                    continue;
                }
                match serde_json::from_str::<Value>(trimmed) {
                    Ok(v) if v.is_number() => v,
                    _ => {
                        return Err(t.settings_err_invalid_field.replace("{key}", &field.key));
                    }
                }
            }
            FieldKind::MultiSelect => {
                let mut items: Vec<Value> = Vec::new();
                if let Some(values) = values {
                    for raw in values {
                        for part in raw.split(',') {
                            let item = part.trim();
                            if !item.is_empty() {
                                items.push(Value::String(item.to_string()));
                            }
                        }
                    }
                }
                if items.is_empty() {
                    continue;
                }
                Value::Array(items)
            }
            FieldKind::Json => {
                let trimmed = last.trim();
                if trimmed.is_empty() {
                    continue;
                }
                match serde_json::from_str::<Value>(trimmed) {
                    Ok(v) => v,
                    Err(_) => {
                        return Err(t.settings_err_json_field.replace("{key}", &field.key));
                    }
                }
            }
            FieldKind::Select => Value::String(last.to_string()),
            FieldKind::Text => {
                let required = field.key == "url" || field.key == "group";
                if last.is_empty() && !required {
                    continue;
                }
                if field.key == "group" && !last.trim().is_empty() {
                    group = Some(last.trim().to_string());
                }
                Value::String(last.to_string())
            }
        };
        body.insert(field.key.clone(), value);
    }
    Ok((group, body))
}

/// POST /api/ui/upstreams/{format}/{index}/delete?group=... — remove one entry.
pub(super) async fn upstreams_delete(
    State(state): State<AppState>,
    Path((format, index)): Path<(String, usize)>,
    Query(query): Query<UiSettingsQuery>,
    headers: HeaderMap,
    role: Option<Extension<AuthenticatedRole>>,
    body: Bytes,
) -> Response {
    let pairs = parse_form_pairs(&body);
    let form_lang = pairs
        .iter()
        .rev()
        .find(|(k, _)| k == "lang")
        .map(|(_, v)| v.as_str());
    let lang = lang_from_parts(query.lang.as_deref(), form_lang, &headers);
    if let Some(resp) = admin_error(&state, role.as_ref(), lang) {
        return resp;
    }
    let Some(rt) = RegistryType::from_str_opt(&format) else {
        return format_not_found(&format, lang);
    };
    let map = pairs_to_map(&pairs);
    let group = query
        .group
        .clone()
        .filter(|g| !g.trim().is_empty())
        .or_else(|| {
            map.get("group")
                .and_then(|v| v.last())
                .map(|g| g.trim().to_string())
                .filter(|g| !g.is_empty())
        });
    let result = settings::remove_upstream(&state, rt, group.as_deref(), index).await;
    panel_after_result(&state, rt, lang, result)
}

fn collect_order(pairs: &[(String, String)]) -> Result<Vec<usize>, String> {
    let mut order = Vec::new();
    for (key, value) in pairs {
        if key == "order" || key == "orders" || key.starts_with("order[") {
            for part in value.split(',') {
                let trimmed = part.trim();
                if trimmed.is_empty() {
                    continue;
                }
                match trimmed.parse::<usize>() {
                    Ok(index) => order.push(index),
                    Err(_) => return Err(format!("invalid order index: {trimmed}")),
                }
            }
        }
    }
    if order.is_empty() {
        return Err("order is required".to_string());
    }
    Ok(order)
}

/// POST /api/ui/upstreams/{format}/order — reorder one group's upstreams.
pub(super) async fn upstreams_order(
    State(state): State<AppState>,
    Path(format): Path<String>,
    Query(query): Query<UiSettingsQuery>,
    headers: HeaderMap,
    role: Option<Extension<AuthenticatedRole>>,
    body: Bytes,
) -> Response {
    let pairs = parse_form_pairs(&body);
    let form_lang = pairs
        .iter()
        .rev()
        .find(|(k, _)| k == "lang")
        .map(|(_, v)| v.as_str());
    let lang = lang_from_parts(query.lang.as_deref(), form_lang, &headers);
    if let Some(resp) = admin_error(&state, role.as_ref(), lang) {
        return resp;
    }
    let Some(rt) = RegistryType::from_str_opt(&format) else {
        return format_not_found(&format, lang);
    };
    let t = get_translations(lang);
    let order = match collect_order(&pairs) {
        Ok(order) => order,
        Err(msg) => {
            let message = t.settings_err_invalid_field.replace("{key}", &msg);
            return panel_with_error(&state, rt, lang, &message, StatusCode::UNPROCESSABLE_ENTITY);
        }
    };
    let map = pairs_to_map(&pairs);
    let group = query
        .group
        .clone()
        .filter(|g| !g.trim().is_empty())
        .or_else(|| {
            map.get("group")
                .and_then(|v| v.last())
                .map(|g| g.trim().to_string())
                .filter(|g| !g.is_empty())
        });
    let result = settings::reorder_upstreams(&state, rt, group.as_deref(), &order).await;
    panel_after_result(&state, rt, lang, result)
}

fn form_last(map: &HashMap<String, Vec<String>>, key: &str) -> Option<String> {
    map.get(key).and_then(|values| values.last()).cloned()
}

fn form_bool(map: &HashMap<String, Vec<String>>, key: &str) -> bool {
    map.get(key).is_some_and(|values| {
        values.iter().any(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "true" | "1" | "on" | "yes"
            )
        })
    })
}

fn collect_name_list(pairs: &[(String, String)], key: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for (pair_key, value) in pairs {
        if pair_key != key {
            continue;
        }
        for part in value.split(',') {
            let name = part.trim();
            if !name.is_empty() && !names.iter().any(|seen| seen == name) {
                names.push(name.to_string());
            }
        }
    }
    names
}

fn submit_lang(pairs: &[(String, String)], query: &UiSettingsQuery, headers: &HeaderMap) -> Lang {
    let form_lang = pairs
        .iter()
        .rev()
        .find(|(key, _)| key == "lang")
        .map(|(_, value)| value.as_str());
    lang_from_parts(query.lang.as_deref(), form_lang, headers)
}

fn group_from_request(
    query: &UiSettingsQuery,
    map: &HashMap<String, Vec<String>>,
) -> Option<String> {
    query
        .group
        .clone()
        .filter(|group| !group.trim().is_empty())
        .or_else(|| {
            form_last(map, "group")
                .map(|group| group.trim().to_string())
                .filter(|group| !group.is_empty())
        })
}

/// POST /api/ui/upstreams/{format}/sources/order — reorder the source list by name.
pub(super) async fn upstreams_sources_order(
    State(state): State<AppState>,
    Path(format): Path<String>,
    Query(query): Query<UiSettingsQuery>,
    headers: HeaderMap,
    role: Option<Extension<AuthenticatedRole>>,
    body: Bytes,
) -> Response {
    let pairs = parse_form_pairs(&body);
    let lang = submit_lang(&pairs, &query, &headers);
    if let Some(resp) = admin_error(&state, role.as_ref(), lang) {
        return resp;
    }
    let Some(rt) = RegistryType::from_str_opt(&format) else {
        return format_not_found(&format, lang);
    };
    let names = collect_name_list(&pairs, "names");
    if names.is_empty() {
        let msg = get_translations(lang)
            .settings_err_invalid_field
            .replace("{key}", "names");
        return panel_with_error(&state, rt, lang, &msg, StatusCode::UNPROCESSABLE_ENTITY);
    }
    let result = settings::reorder_sources(&state, rt, &names).await;
    panel_after_result(&state, rt, lang, result)
}

/// POST /api/ui/upstreams/{format}/{index}/update — edit name, credentials, and flags.
pub(super) async fn upstreams_update(
    State(state): State<AppState>,
    Path((format, index)): Path<(String, usize)>,
    Query(query): Query<UiSettingsQuery>,
    headers: HeaderMap,
    role: Option<Extension<AuthenticatedRole>>,
    body: Bytes,
) -> Response {
    let pairs = parse_form_pairs(&body);
    let lang = submit_lang(&pairs, &query, &headers);
    if let Some(resp) = admin_error(&state, role.as_ref(), lang) {
        return resp;
    }
    let Some(rt) = RegistryType::from_str_opt(&format) else {
        return format_not_found(&format, lang);
    };
    let map = pairs_to_map(&pairs);
    let group = group_from_request(&query, &map);
    let mut update = Map::new();
    if let Some(name) = form_last(&map, "name") {
        update.insert("name".to_string(), Value::String(name.trim().to_string()));
    }
    if let Some(auth) = form_last(&map, "auth").filter(|auth| !auth.is_empty()) {
        update.insert("auth".to_string(), Value::String(auth));
    }
    if map.contains_key("ignore_version") {
        update.insert(
            "ignore_version".to_string(),
            Value::Bool(form_bool(&map, "ignore_version")),
        );
    }
    if map.contains_key("explicit") {
        update.insert(
            "explicit".to_string(),
            Value::Bool(form_bool(&map, "explicit")),
        );
    }
    let result = settings::update_upstream(&state, rt, group.as_deref(), index, &update).await;
    panel_after_result(&state, rt, lang, result)
}

/// POST /api/ui/upstreams/{format}/rules — add one package-source rule.
pub(super) async fn upstreams_rule_add(
    State(state): State<AppState>,
    Path(format): Path<String>,
    Query(query): Query<UiSettingsQuery>,
    headers: HeaderMap,
    role: Option<Extension<AuthenticatedRole>>,
    body: Bytes,
) -> Response {
    let pairs = parse_form_pairs(&body);
    let lang = submit_lang(&pairs, &query, &headers);
    if let Some(resp) = admin_error(&state, role.as_ref(), lang) {
        return resp;
    }
    let Some(rt) = RegistryType::from_str_opt(&format) else {
        return format_not_found(&format, lang);
    };
    let map = pairs_to_map(&pairs);
    let pattern = form_last(&map, "pattern")
        .unwrap_or_default()
        .trim()
        .to_string();
    if pattern.is_empty() {
        let msg = get_translations(lang)
            .settings_err_invalid_field
            .replace("{key}", "pattern");
        return panel_with_error(&state, rt, lang, &msg, StatusCode::UNPROCESSABLE_ENTITY);
    }
    let sources = collect_name_list(&pairs, "sources");
    if sources.is_empty() {
        let msg = get_translations(lang)
            .settings_err_invalid_field
            .replace("{key}", "sources");
        return panel_with_error(&state, rt, lang, &msg, StatusCode::UNPROCESSABLE_ENTITY);
    }
    let result = settings::add_package_rule(&state, rt, &pattern, &sources).await;
    panel_after_result(&state, rt, lang, result)
}

/// POST /api/ui/upstreams/{format}/rules/{index}/update — replace one package-source rule.
pub(super) async fn upstreams_rule_update(
    State(state): State<AppState>,
    Path((format, index)): Path<(String, usize)>,
    Query(query): Query<UiSettingsQuery>,
    headers: HeaderMap,
    role: Option<Extension<AuthenticatedRole>>,
    body: Bytes,
) -> Response {
    let pairs = parse_form_pairs(&body);
    let lang = submit_lang(&pairs, &query, &headers);
    if let Some(resp) = admin_error(&state, role.as_ref(), lang) {
        return resp;
    }
    let Some(rt) = RegistryType::from_str_opt(&format) else {
        return format_not_found(&format, lang);
    };
    let map = pairs_to_map(&pairs);
    let pattern = form_last(&map, "pattern")
        .unwrap_or_default()
        .trim()
        .to_string();
    if pattern.is_empty() {
        let msg = get_translations(lang)
            .settings_err_invalid_field
            .replace("{key}", "pattern");
        return panel_with_error(&state, rt, lang, &msg, StatusCode::UNPROCESSABLE_ENTITY);
    }
    let sources = collect_name_list(&pairs, "sources");
    if sources.is_empty() {
        let msg = get_translations(lang)
            .settings_err_invalid_field
            .replace("{key}", "sources");
        return panel_with_error(&state, rt, lang, &msg, StatusCode::UNPROCESSABLE_ENTITY);
    }
    let result = settings::update_package_rule(&state, rt, index, &pattern, &sources).await;
    panel_after_result(&state, rt, lang, result)
}

/// POST /api/ui/upstreams/{format}/rules/{index}/delete — remove one package-source rule.
pub(super) async fn upstreams_rule_delete(
    State(state): State<AppState>,
    Path((format, index)): Path<(String, usize)>,
    Query(query): Query<UiSettingsQuery>,
    headers: HeaderMap,
    role: Option<Extension<AuthenticatedRole>>,
    body: Bytes,
) -> Response {
    let pairs = parse_form_pairs(&body);
    let lang = submit_lang(&pairs, &query, &headers);
    if let Some(resp) = admin_error(&state, role.as_ref(), lang) {
        return resp;
    }
    let Some(rt) = RegistryType::from_str_opt(&format) else {
        return format_not_found(&format, lang);
    };
    let result = settings::remove_package_rule(&state, rt, index).await;
    panel_after_result(&state, rt, lang, result)
}

// ==================== Settings rendering ====================

fn render_settings_response(
    view: &SettingsView,
    lang: Lang,
    applied: Option<&Applied>,
    error: Option<&str>,
    htmx: bool,
) -> String {
    if htmx {
        render_settings_content(view, lang, applied, error)
    } else {
        render_settings_full(view, lang, applied, error)
    }
}

fn render_settings_full(
    view: &SettingsView,
    lang: Lang,
    applied: Option<&Applied>,
    error: Option<&str>,
) -> String {
    let t = get_translations(lang);
    let content = render_settings_content(view, lang, applied, error);
    layout_dark(
        t.settings_title,
        &content,
        Some("settings"),
        "",
        lang,
        view.auth_enabled,
    )
}

fn badge(class: &str, text: &str) -> String {
    format!(
        r##"<span class="px-2 py-0.5 text-xs font-medium rounded border {}">{}</span>"##,
        class,
        html_escape(text)
    )
}

fn section_title(id: &str, t: &Translations) -> String {
    match id {
        "registries" => t.settings_section_registries.to_string(),
        "server" => t.settings_section_server.to_string(),
        "storage" => t.settings_section_storage.to_string(),
        "auth" => t.settings_section_auth.to_string(),
        "curation" => t.settings_section_curation.to_string(),
        "retention" => t.settings_section_retention.to_string(),
        "gc" => t.settings_section_gc.to_string(),
        "retention_gc" | "retention-and-gc" => t.settings_section_retention_gc.to_string(),
        "rate_limit" => t.settings_section_rate_limit.to_string(),
        "circuit_breaker" => t.settings_section_circuit_breaker.to_string(),
        other => humanize_key(other),
    }
}

fn humanize_key(key: &str) -> String {
    let mut out = String::new();
    let mut capitalize = true;
    for c in key.chars() {
        if c == '.' || c == '_' || c == '-' {
            out.push(' ');
            capitalize = true;
        } else if capitalize {
            for upper in c.to_uppercase() {
                out.push(upper);
            }
            capitalize = false;
        } else {
            out.push(c);
        }
    }
    out
}

fn field_label(key: &str, t: &Translations) -> String {
    let label = match key {
        "registries.enable" => t.settings_label_registries_enable,
        "server.public_url" => t.settings_label_public_url,
        "server.host" => t.settings_label_host,
        "server.port" => t.settings_label_port,
        "server.dashboard_show_upstreams" => t.settings_label_dashboard_show_upstreams,
        "storage.path" => t.settings_label_storage_path,
        "storage.mode" => t.settings_label_storage_mode,
        "storage.bucket" => t.settings_label_storage_bucket,
        "storage.s3_url" => t.settings_label_storage_s3_url,
        "storage.s3_region" => t.settings_label_storage_s3_region,
        "storage.s3_virtual_hosted" => t.settings_label_storage_s3_virtual_hosted,
        "storage.s3_access_key" => t.settings_label_storage_s3_access_key,
        "storage.s3_secret_key" => t.settings_label_storage_s3_secret_key,
        "storage.gcs_service_account_path" => t.settings_label_storage_gcs_service_account_path,
        "storage.gcs_base_url" => t.settings_label_storage_gcs_base_url,
        "storage.answer_timeout_secs" => t.settings_label_storage_answer_timeout_secs,
        "auth.enabled" => t.settings_label_auth_enabled,
        "auth.anonymous_read" => t.settings_label_auth_anonymous_read,
        "auth.docker_anon_pull" => t.settings_label_auth_docker_anon_pull,
        "auth.htpasswd_file" | "auth.htpasswd_configured" => t.settings_label_auth_htpasswd,
        "auth.oidc.enabled" | "auth.oidc_configured" => t.settings_label_auth_oidc,
        "curation.mode" => t.settings_label_curation_mode,
        "curation.min_release_age" => t.settings_label_curation_min_release_age,
        "curation.quarantine" => t.settings_label_curation_quarantine,
        "retention.enabled" => t.settings_label_retention_enabled,
        "retention.interval" => t.settings_label_retention_interval,
        "retention.dry_run" => t.settings_label_retention_dry_run,
        "retention.rules" => t.settings_label_retention_rules,
        "gc.enabled" => t.settings_label_gc_enabled,
        "gc.interval" => t.settings_label_gc_interval,
        "gc.dry_run" => t.settings_label_gc_dry_run,
        "gc.grace_secs" => t.settings_label_gc_grace_secs,
        "gc.proxy_cache_max_bytes" => t.settings_label_gc_proxy_cache_max_bytes,
        "rate_limit.enabled" => t.settings_label_rate_limit_enabled,
        "rate_limit.auth_rps" => t.settings_label_rate_limit_auth_rps,
        "rate_limit.auth_burst" => t.settings_label_rate_limit_auth_burst,
        "rate_limit.upload_rps" => t.settings_label_rate_limit_upload_rps,
        "rate_limit.upload_burst" => t.settings_label_rate_limit_upload_burst,
        "rate_limit.general_rps" => t.settings_label_rate_limit_general_rps,
        "rate_limit.general_burst" => t.settings_label_rate_limit_general_burst,
        "circuit_breaker.enabled" => t.settings_label_cb_enabled,
        "circuit_breaker.failure_threshold" => t.settings_label_cb_failure_threshold,
        "circuit_breaker.reset_timeout" => t.settings_label_cb_reset_timeout,
        "circuit_breaker.overrides" => t.settings_label_cb_overrides,
        "url" => t.upstream_url,
        "auth" => t.upstream_auth,
        "group" => t.upstream_group,
        "name" => t.upstream_name,
        "ignore_version" => t.upstream_ignore_version,
        "explicit" => t.upstream_explicit,
        "scopes" => t.settings_label_upstream_scopes,
        "auth_bearer_env" => t.settings_label_upstream_auth_bearer_env,
        "prefix" => t.upstream_repository_name,
        "namespace" => t.settings_label_upstream_namespace,
        "namespaces" => t.settings_label_upstream_namespaces,
        "metadata_ttl" => t.settings_label_upstream_metadata_ttl,
        other => return humanize_key(other),
    };
    label.to_string()
}

fn field_markers(field: &Field, t: &Translations) -> String {
    let mut out = String::new();
    if field.overridden {
        let env = field.env.join(", ");
        let text = t.settings_marker_env_override.replace("{env}", &env);
        out.push_str(&badge(
            "text-amber-400 bg-amber-900/30 border-amber-800",
            &text,
        ));
    } else if field.read_only {
        out.push_str(&badge(
            "text-slate-400 bg-slate-800 border-slate-600",
            t.settings_marker_readonly,
        ));
    } else {
        match &field.apply {
            Apply::Restart => out.push_str(&badge(
                "text-orange-400 bg-orange-900/30 border-orange-800",
                t.settings_marker_restart,
            )),
            Apply::Sighup => out.push_str(&badge(
                "text-blue-400 bg-blue-900/30 border-blue-800",
                t.settings_marker_sighup,
            )),
        }
    }
    if field.pending_restart {
        out.push_str(&badge(
            "text-yellow-400 bg-yellow-900/30 border-yellow-800",
            t.settings_marker_pending_restart,
        ));
    }
    if field.secret {
        out.push_str(&badge(
            "text-purple-400 bg-purple-900/30 border-purple-800",
            t.settings_marker_secret,
        ));
    }
    out
}

fn value_string(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn value_string_list(value: &Value) -> Vec<String> {
    match value {
        Value::Array(items) => items
            .iter()
            .filter_map(|item| item.as_str().map(str::to_string))
            .collect(),
        Value::String(s) => s
            .split(',')
            .map(|part| part.trim().to_string())
            .filter(|part| !part.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

fn option_label(value: &str, label: &str) -> String {
    if label.is_empty() {
        value.to_string()
    } else {
        label.to_string()
    }
}

fn render_field_input(field: &Field, t: &Translations, attrs: &str) -> String {
    let name = html_escape(&field.key);
    match &field.kind {
        FieldKind::Bool => {
            let current = field.value.as_bool().unwrap_or(false);
            let checked = if current { " checked" } else { "" };
            let initial = if current { "true" } else { "false" };
            let hidden = if field.read_only || field.overridden {
                String::new()
            } else {
                format!(r##"<input type="hidden" name="{name}" value="false">"##)
            };
            format!(
                r##"{hidden}<input type="checkbox" id="field-{name}" name="{name}" value="true" data-initial="{initial}"{checked}{attrs} class="h-4 w-4 rounded border-slate-600 bg-slate-800 text-blue-600 focus:ring-blue-500">"##
            )
        }
        FieldKind::Number => {
            let current = value_string(&field.value);
            format!(
                r##"<input type="number" step="any" id="field-{name}" name="{name}" value="{}"{attrs} class="w-full max-w-xs px-3 py-2 bg-slate-800 border border-slate-600 text-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500">"##,
                html_escape(&current)
            )
        }
        FieldKind::Text => {
            if field.secret {
                let placeholder = if field.key == "auth" {
                    t.upstream_auth_placeholder
                } else {
                    t.settings_secret_placeholder
                };
                format!(
                    r##"<input type="password" id="field-{name}" name="{name}" value="" placeholder="{}" autocomplete="new-password"{attrs} class="w-full px-3 py-2 bg-slate-800 border border-slate-600 text-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500 placeholder-slate-500">"##,
                    html_escape(placeholder)
                )
            } else {
                let current = value_string(&field.value);
                let placeholder = if field.key == "group" {
                    format!(
                        " placeholder=\"{}\"",
                        html_escape(t.upstream_group_placeholder)
                    )
                } else {
                    String::new()
                };
                format!(
                    r##"<input type="text" id="field-{name}" name="{name}" value="{}"{placeholder}{attrs} class="w-full px-3 py-2 bg-slate-800 border border-slate-600 text-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500">"##,
                    html_escape(&current)
                )
            }
        }
        FieldKind::Select => {
            let current = value_string(&field.value);
            let mut options = String::new();
            let mut found = false;
            for opt in &field.options {
                let selected = if opt.value == current {
                    found = true;
                    " selected"
                } else {
                    ""
                };
                let _ = write!(
                    options,
                    r##"<option value="{}"{}>{}</option>"##,
                    html_escape(&opt.value),
                    selected,
                    html_escape(&option_label(
                        &opt.value,
                        if opt.value == "all" {
                            t.settings_label_all_formats
                        } else {
                            opt.label.as_str()
                        },
                    ))
                );
            }
            if !found && !current.is_empty() {
                let _ = write!(
                    options,
                    r##"<option value="{}" selected>{}</option>"##,
                    html_escape(&current),
                    html_escape(&current)
                );
            }
            format!(
                r##"<select id="field-{name}" name="{name}"{attrs} class="w-full max-w-xs px-3 py-2 bg-slate-800 border border-slate-600 text-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500">{options}</select>"##
            )
        }
        FieldKind::MultiSelect => {
            let current = value_string_list(&field.value);
            let mut inner = String::new();
            if !(field.read_only || field.overridden) {
                let _ = write!(inner, r##"<input type="hidden" name="{name}" value="">"##);
            }
            for opt in &field.options {
                let checked = if current.iter().any(|v| v == &opt.value) {
                    " checked"
                } else {
                    ""
                };
                let _ = write!(
                    inner,
                    r##"<label class="inline-flex items-center gap-2 whitespace-nowrap text-sm text-slate-300"><input type="checkbox" name="{name}" value="{}"{checked}{attrs} class="h-4 w-4 rounded border-slate-600 bg-slate-800 text-blue-600 focus:ring-blue-500"><span>{}</span></label>"##,
                    html_escape(&opt.value),
                    html_escape(&option_label(
                        &opt.value,
                        if opt.value == "all" {
                            t.settings_label_all_formats
                        } else {
                            opt.label.as_str()
                        },
                    ))
                );
            }
            format!(r##"<div class="flex flex-wrap gap-x-4 gap-y-2">{inner}</div>"##)
        }
        FieldKind::Json => {
            let pretty =
                serde_json::to_string_pretty(&field.value).unwrap_or_else(|_| "null".to_string());
            format!(
                r##"<textarea id="field-{name}" name="{name}" rows="6" spellcheck="false"{attrs} class="w-full px-3 py-2 bg-slate-800 border border-slate-600 text-slate-200 font-mono text-sm rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500">{}</textarea>"##,
                html_escape(&pretty)
            )
        }
    }
}

fn render_field(field: &Field, lang: Lang, show_markers: bool) -> String {
    render_field_with_attrs(field, lang, show_markers, "")
}

fn render_field_with_attrs(
    field: &Field,
    lang: Lang,
    show_markers: bool,
    extra_attrs: &str,
) -> String {
    let t = get_translations(lang);
    let label = field_label(&field.key, t);
    let markers = if show_markers {
        field_markers(field, t)
    } else if field.secret {
        badge(
            "text-purple-400 bg-purple-900/30 border-purple-800",
            t.settings_marker_secret,
        )
    } else {
        String::new()
    };
    let mut attrs = String::from(extra_attrs);
    if field.overridden || field.read_only {
        attrs.push_str(" disabled");
    }
    let input = render_field_input(field, t, &attrs);
    let warning = if field.key == "auth.enabled" {
        format!(
            r##"<p class="text-xs text-amber-400 mt-1">{}</p><span id="auth-enable-confirm-text" class="hidden">{}</span>"##,
            html_escape(t.settings_lockout_warning),
            html_escape(t.settings_confirm_enable_auth)
        )
    } else {
        String::new()
    };
    let key = html_escape(&field.key);
    if field.kind == FieldKind::Bool {
        // The checkbox comes before its label on the same line; the hidden
        // "false" input rendered by `render_field_input` stays before the
        // checkbox so form submission semantics do not change.
        return format!(
            r##"<div class="settings-field min-w-0" data-field-key="{key}">
            <div class="flex flex-wrap items-center gap-2">
                {input}
                <label for="field-{key}" class="text-sm font-medium text-slate-300">{}</label>
                <code class="text-xs text-slate-500 break-all">{key}</code>
                {markers}
            </div>
            {warning}
        </div>"##,
            html_escape(&label)
        );
    }
    format!(
        r##"<div class="settings-field min-w-0" data-field-key="{key}">
            <div class="flex flex-wrap items-center gap-2 mb-1">
                <label for="field-{key}" class="text-sm font-medium text-slate-300">{}</label>
                <code class="text-xs text-slate-500 break-all">{key}</code>
                {markers}
            </div>
            {input}
            {warning}
        </div>"##,
        html_escape(&label)
    )
}

fn render_applied_banner(applied: &Applied, lang: Lang, id: &str) -> String {
    let t = get_translations(lang);
    let mut extra = String::new();
    if applied.restart_required {
        let _ = write!(
            extra,
            r##"<div class="mt-2 flex flex-wrap items-center gap-2"><span class="px-2 py-0.5 text-xs font-medium text-orange-400 bg-orange-900/30 border border-orange-800 rounded">{}</span><span class="text-sm text-slate-300">{}</span><code class="text-xs bg-slate-900 text-slate-300 px-2 py-1 rounded">{}</code></div>"##,
            html_escape(t.settings_marker_restart),
            html_escape(t.settings_restart_required),
            html_escape(t.settings_restart_commands)
        );
    }
    if applied.curation_reloaded {
        let _ = write!(
            extra,
            r##"<p class="mt-2 text-sm text-blue-400">{}</p>"##,
            html_escape(t.settings_curation_reloaded)
        );
    }
    if !applied.warnings.is_empty() {
        let items: String = applied
            .warnings
            .iter()
            .map(|warning| format!("<li>{}</li>", html_escape(warning)))
            .collect();
        let _ = write!(
            extra,
            r##"<div class="mt-2 text-sm text-amber-400"><div class="font-medium">{}</div><ul class="list-disc list-inside">{}</ul></div>"##,
            html_escape(t.settings_warnings),
            items
        );
    }
    let message = if applied.message.trim().is_empty() {
        String::new()
    } else {
        format!(
            "<span class=\"text-sm text-slate-300\">{}</span>",
            html_escape(&applied.message)
        )
    };
    format!(
        r##"<div id="{}" data-restart-required="{}" class="mb-4 bg-green-900/30 border border-green-700 rounded-lg p-4">
            <div class="flex flex-wrap items-center gap-2">
                <span class="text-green-400 font-medium">{}</span>{}
            </div>
            {}
        </div>"##,
        html_escape(id),
        applied.restart_required,
        html_escape(t.settings_flash_applied),
        message,
        extra
    )
}

fn render_settings_content(
    view: &SettingsView,
    lang: Lang,
    applied: Option<&Applied>,
    error: Option<&str>,
) -> String {
    let t = get_translations(lang);
    let mut html = String::from(r##"<div id="settings-page">"##);
    let _ = write!(
        html,
        r##"<div class="mb-6">
            <h1 class="text-2xl font-bold text-slate-200 mb-1">{}</h1>
            <p class="text-slate-400">{}</p>
        </div>"##,
        html_escape(t.settings_title),
        html_escape(t.settings_subtitle)
    );
    let path_html = match &view.config_path {
        Some(path) => format!(
            r##"<code class="text-slate-200 break-all">{}</code>"##,
            html_escape(path)
        ),
        None => format!(
            r##"<span class="text-amber-400">{}</span>"##,
            html_escape(t.settings_no_config_file)
        ),
    };
    let writable_badge = if view.writable {
        badge(
            "text-green-400 bg-green-900/30 border-green-800",
            t.settings_writable,
        )
    } else {
        badge(
            "text-red-400 bg-red-900/30 border-red-800",
            t.settings_not_writable,
        )
    };
    let _ = write!(
        html,
        r##"<div class="mb-6 bg-[#1e293b] rounded-lg border border-slate-700 p-4 md:p-6 space-y-2">
            <div class="flex flex-wrap items-center gap-2 text-sm"><span class="text-slate-400">{}</span>{}</div>
            <div class="flex flex-wrap items-center gap-2 text-sm"><span class="text-slate-400">{}</span>{}</div>
            <p class="text-sm text-slate-400">{}</p>
            <p class="text-sm text-slate-500">{}</p>
        </div>"##,
        html_escape(t.settings_config_path),
        path_html,
        html_escape(t.nav_settings),
        writable_badge,
        html_escape(t.settings_apply_hint),
        html_escape(t.settings_restart_commands)
    );
    if !view.auth_enabled {
        let _ = write!(
            html,
            r##"<div id="auth-disabled-warning" data-auth-disabled="true" role="alert" class="mb-4 bg-red-900/30 border border-red-700 rounded-lg p-4 text-red-400">{}</div>"##,
            html_escape(t.settings_auth_disabled_warning)
        );
    }
    if let Some(err) = error {
        let _ = write!(
            html,
            r##"<div id="settings-error" role="alert" class="mb-4 bg-red-900/30 border border-red-700 rounded-lg p-4 text-red-400">{}</div>"##,
            html_escape(err)
        );
    }
    if let Some(applied) = applied {
        html.push_str(&render_applied_banner(applied, lang, "settings-flash"));
    }
    html.push_str(r##"<form id="settings-form" method="post" action="/api/ui/settings" hx-post="/api/ui/settings" hx-target="#settings-page" hx-swap="outerHTML" onsubmit="return noraConfirmEnableAuth(this)" class="space-y-6 pb-24">"##);
    let _ = write!(
        html,
        r##"<input type="hidden" name="lang" value="{}">"##,
        lang.code()
    );
    for section in &view.sections {
        let title = section_title(section.id, t);
        let fields: String = section
            .fields
            .iter()
            .map(|field| render_field(field, lang, true))
            .collect();
        let _ = write!(
            html,
            r##"<section class="bg-[#1e293b] rounded-lg border border-slate-700 p-4 md:p-6" data-section="{}">
                <h2 class="text-lg font-semibold text-slate-200 mb-4">{}</h2>
                <div class="space-y-4">{}</div>
            </section>"##,
            html_escape(section.id),
            html_escape(&title),
            fields
        );
    }
    let can_save = view.config_path.is_some() && view.writable;
    let disabled = if can_save { "" } else { " disabled" };
    // The save bar floats above the page bottom while the form has unsaved
    // changes; the script below toggles the transform/opacity classes.
    let save_bar = format!(
        r##"<div id="settings-save-bar" data-settings-save-bar data-dirty="false" class="fixed bottom-0 inset-x-0 z-50 px-4 pb-4 translate-y-full opacity-0 pointer-events-none transition-transform duration-200">
            <div class="mx-auto max-w-3xl flex flex-wrap items-center justify-between gap-3 bg-[#1e293b] border border-slate-600 rounded-lg shadow-lg p-4">
                <span class="text-sm text-slate-300">{hint}</span>
                <div class="flex items-center gap-3 ml-auto">
                    <button type="button" id="settings-undo-button" data-settings-undo class="px-4 py-2 bg-slate-700 hover:bg-slate-600 text-slate-200 font-medium rounded-lg transition-colors">{undo}</button>
                    <button type="submit" id="settings-save-button"{disabled} class="px-4 py-2 bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white font-medium rounded-lg transition-colors">{save}</button>
                </div>
            </div>
        </div>"##,
        hint = html_escape(t.settings_unsaved_hint),
        undo = html_escape(t.settings_undo),
        save = html_escape(t.settings_save),
    );
    let _ = write!(
        html,
        r##"{save_bar}
        </form>
        {script}</div>"##,
        script = CONFIRM_ENABLE_AUTH_SCRIPT
    );
    html
}

// ==================== Upstream panel rendering ====================

fn panel_action_url(format: &str, suffix: &str, group: Option<&str>, lang: Lang) -> String {
    let mut url = format!("/api/ui/upstreams/{format}{suffix}");
    let mut sep = '?';
    if let Some(group) = group {
        url.push(sep);
        url.push_str("group=");
        url.push_str(&encode_uri_component(group));
        sep = '&';
    }
    url.push(sep);
    url.push_str("lang=");
    url.push_str(lang.code());
    url
}

fn order_button(
    format: &str,
    group: Option<&str>,
    order: &[usize],
    label: &str,
    disabled: bool,
    lang: Lang,
) -> String {
    let url = panel_action_url(format, "/order", group, lang);
    let order_value = order
        .iter()
        .map(usize::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let disabled_attr = if disabled { " disabled" } else { "" };
    let group_input = group
        .map(|name| {
            format!(
                r##"<input type="hidden" name="group" value="{}">"##,
                html_escape(name)
            )
        })
        .unwrap_or_default();
    format!(
        r##"<form hx-post="{}" hx-target="#upstream-panel-{}" hx-swap="outerHTML" class="inline">
            {group_input}
            <input type="hidden" name="lang" value="{}">
            <input type="hidden" name="order" value="{}">
            <button type="submit"{disabled_attr} class="px-2 py-1 text-xs font-medium text-slate-300 hover:text-white bg-slate-700 hover:bg-slate-600 disabled:opacity-40 border border-slate-600 rounded">{}</button>
        </form>"##,
        html_escape(&url),
        html_escape(format),
        lang.code(),
        html_escape(&order_value),
        html_escape(label)
    )
}

fn render_entry_actions(
    view: &UpstreamsView,
    group: Option<&str>,
    indices: &[usize],
    pos: usize,
    index: usize,
    lang: Lang,
) -> String {
    let t = get_translations(lang);
    let format = view.format.as_str();
    let mut actions = String::new();
    if pos > 0 {
        let mut order = indices.to_vec();
        order.swap(pos, pos - 1);
        actions.push_str(&order_button(
            format,
            group,
            &order,
            t.upstream_move_up,
            false,
            lang,
        ));
    } else {
        actions.push_str(&order_button(
            format,
            group,
            indices,
            t.upstream_move_up,
            true,
            lang,
        ));
    }
    if pos + 1 < indices.len() {
        let mut order = indices.to_vec();
        order.swap(pos, pos + 1);
        actions.push_str(&order_button(
            format,
            group,
            &order,
            t.upstream_move_down,
            false,
            lang,
        ));
    } else {
        actions.push_str(&order_button(
            format,
            group,
            indices,
            t.upstream_move_down,
            true,
            lang,
        ));
    }
    let delete_url = panel_action_url(format, &format!("/{index}/delete"), group, lang);
    let group_input = group
        .map(|name| {
            format!(
                r##"<input type="hidden" name="group" value="{}">"##,
                html_escape(name)
            )
        })
        .unwrap_or_default();
    let _ = write!(
        actions,
        r##"<form hx-post="{}" hx-target="#upstream-panel-{}" hx-swap="outerHTML" hx-confirm="{}" class="inline">
            {group_input}
            <input type="hidden" name="lang" value="{}">
            <button type="submit" class="px-2 py-1 text-xs font-medium text-red-400 hover:text-red-300 bg-red-900/20 hover:bg-red-900/40 border border-red-800 rounded">{}</button>
        </form>"##,
        html_escape(&delete_url),
        html_escape(format),
        html_escape(t.upstream_remove_confirm),
        lang.code(),
        html_escape(t.upstream_remove)
    );
    actions
}

fn json_display(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Array(items) => items
            .iter()
            .map(json_display)
            .collect::<Vec<_>>()
            .join(", "),
        Value::Object(_) => serde_json::to_string(value).unwrap_or_default(),
        other => other.to_string(),
    }
}

fn render_entry_extra(extra: &Value) -> String {
    let Some(map) = extra.as_object() else {
        return String::new();
    };
    let mut chips = String::new();
    for (key, value) in map {
        if value.is_null() {
            continue;
        }
        if value.as_array().is_some_and(|items| items.is_empty()) {
            continue;
        }
        if value.as_str().is_some_and(str::is_empty) {
            continue;
        }
        let shown = json_display(value);
        if shown.is_empty() {
            continue;
        }
        let _ = write!(
            chips,
            r##"<span class="px-2 py-0.5 text-xs bg-slate-900 border border-slate-700 rounded"><span class="text-slate-500">{}</span><span class="text-slate-300">={}</span></span>"##,
            html_escape(key),
            html_escape(&shown)
        );
    }
    if chips.is_empty() {
        String::new()
    } else {
        format!(r##"<div class="mt-1 flex flex-wrap items-center gap-1">{chips}</div>"##)
    }
}

fn compact_badge(class: &str, text: &str) -> String {
    format!(
        r##"<span class="px-1.5 py-0.5 text-[10px] leading-none font-medium rounded border {}">{}</span>"##,
        class,
        html_escape(text)
    )
}

/// The activity share of a source, shown right after its name in the upstream panel.
fn share_badge(percent: f64) -> String {
    format!(
        r##"<span class="shrink-0 px-1.5 py-0.5 text-xs font-medium rounded bg-slate-700 text-blue-400">{:.1}%</span>"##,
        percent
    )
}

fn credential_badge(has_credentials: bool, t: &Translations) -> String {
    if has_credentials {
        compact_badge(
            "text-green-400 bg-green-900/30 border-green-800",
            t.upstream_has_credentials,
        )
    } else {
        compact_badge(
            "text-slate-400 bg-slate-800 border-slate-600",
            t.upstream_no_credentials,
        )
    }
}

fn flag_badges(ignore_version: bool, explicit: bool, t: &Translations) -> String {
    let mut out = String::new();
    if ignore_version {
        out.push_str(&compact_badge(
            "text-sky-400 bg-sky-900/30 border-sky-800",
            t.upstream_ignore_version,
        ));
    }
    if explicit {
        out.push_str(&compact_badge(
            "text-purple-400 bg-purple-900/30 border-purple-800",
            t.upstream_explicit,
        ));
    }
    out
}

fn is_repo_format(format: &str) -> bool {
    matches!(
        RegistryType::from_str_opt(format),
        Some(RegistryType::Rpm | RegistryType::Deb | RegistryType::Apk | RegistryType::Openwrt)
    )
}

const EDIT_BUTTON_CLASS: &str = "px-2 py-1 text-xs font-medium text-slate-200 hover:text-white bg-slate-700 hover:bg-slate-600 border border-slate-600 rounded";
const PRIMARY_BUTTON_CLASS: &str = "px-3 py-1.5 bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium rounded-lg transition-colors";
const ADD_BUTTON_CLASS: &str = "px-3 py-1.5 bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium rounded-lg transition-colors";
const SECONDARY_BUTTON_CLASS: &str = "px-3 py-1.5 bg-slate-700 hover:bg-slate-600 text-slate-200 text-xs font-medium rounded-lg transition-colors";

fn source_order_form(
    format: &str,
    order: &[String],
    up: bool,
    disabled: bool,
    lang: Lang,
) -> String {
    let t = get_translations(lang);
    let url = panel_action_url(format, "/sources/order", None, lang);
    let names_value = order.join(",");
    let label = if up {
        t.upstream_move_up
    } else {
        t.upstream_move_down
    };
    let disabled_attr = if disabled { " disabled" } else { "" };
    format!(
        r##"<form hx-post="{}" hx-target="#upstream-panel-{}" hx-swap="outerHTML" class="inline">
            <input type="hidden" name="lang" value="{}">
            <input type="hidden" name="names" value="{}">
            <button type="submit" title="{}" aria-label="{}"{disabled_attr} class="px-2 py-1 text-xs font-medium text-slate-300 hover:text-white bg-slate-700 hover:bg-slate-600 disabled:opacity-40 border border-slate-600 rounded">{}</button>
        </form>"##,
        html_escape(&url),
        html_escape(format),
        lang.code(),
        html_escape(&names_value),
        html_escape(t.upstream_order_sources),
        html_escape(label),
        html_escape(label),
    )
}

fn source_order_button(
    format: &str,
    names: &[String],
    pos: usize,
    up: bool,
    disabled: bool,
    lang: Lang,
) -> String {
    let mut order = names.to_vec();
    if !disabled {
        if up {
            order.swap(pos, pos - 1);
        } else {
            order.swap(pos, pos + 1);
        }
    }
    source_order_form(format, &order, up, disabled, lang)
}

/// Reorder one source within a repository group of a flat format (docker): the
/// complete source list is submitted, with only the two positions swapped, so
/// other repositories keep their relative order.
fn source_order_swap_button(
    format: &str,
    names: &[String],
    from: usize,
    to: usize,
    up: bool,
    disabled: bool,
    lang: Lang,
) -> String {
    let mut order = names.to_vec();
    if !disabled {
        order.swap(from, to);
    }
    source_order_form(format, &order, up, disabled, lang)
}

fn source_delete_button(format: &str, index: usize, lang: Lang, t: &Translations) -> String {
    let url = panel_action_url(format, &format!("/{index}/delete"), None, lang);
    format!(
        r##"<form hx-post="{}" hx-target="#upstream-panel-{}" hx-swap="outerHTML" hx-confirm="{}" class="inline">
            <input type="hidden" name="lang" value="{}">
            <button type="submit" class="px-2 py-1 text-xs font-medium text-red-400 hover:text-red-300 bg-red-900/20 hover:bg-red-900/40 border border-red-800 rounded">{}</button>
        </form>"##,
        html_escape(&url),
        html_escape(format),
        html_escape(t.upstream_remove_confirm),
        lang.code(),
        html_escape(t.upstream_remove),
    )
}

fn modal_shell(id: &str, title: &str, close_label: &str, body: &str) -> String {
    format!(
        r##"<div id="{id}" class="upstream-modal hidden fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4" data-upstream-modal role="dialog" aria-modal="true" aria-hidden="true" aria-labelledby="{id}-title">
            <div class="w-full max-w-lg max-h-[90vh] overflow-y-auto bg-[#1e293b] border border-slate-600 rounded-lg shadow-lg p-4 md:p-6">
                <div class="mb-3 flex items-center justify-between gap-2">
                    <h3 id="{id}-title" class="text-base font-semibold text-slate-200">{title}</h3>
                    <button type="button" data-close-modal aria-label="{close}" title="{close}" class="px-2 py-1 text-sm leading-none text-slate-400 hover:text-white hover:bg-slate-700 rounded">&times;</button>
                </div>
                {body}
            </div>
        </div>"##,
        id = html_escape(id),
        title = html_escape(title),
        close = html_escape(close_label),
        body = body,
    )
}

fn modal_open_button(modal_id: &str, label: &str, class: &str) -> String {
    format!(
        r##"<button type="button" data-open-modal="{}" class="{}">{}</button>"##,
        html_escape(modal_id),
        class,
        html_escape(label)
    )
}

fn render_source_info(url: Option<&str>, extra: &Value, t: &Translations) -> String {
    let url_text = match url {
        Some(url) => html_escape(url),
        None => "—".to_string(),
    };
    let extra_html = render_entry_extra(extra);
    let extra_block = if extra_html.is_empty() {
        String::new()
    } else {
        format!(
            r##"<div class="mt-1"><div class="text-[11px] text-slate-500">{}</div>{}</div>"##,
            html_escape(t.upstream_extra),
            extra_html
        )
    };
    format!(
        r##"<div class="mb-3 rounded-lg border border-slate-700 bg-slate-900/50 p-3 text-xs text-slate-400">
            <div><span class="text-slate-500">{url_label}:</span> <span class="font-mono break-all text-slate-300">{url_text}</span></div>
            {extra_block}
        </div>"##,
        url_label = html_escape(t.upstream_url),
        url_text = url_text,
        extra_block = extra_block,
    )
}

struct SourceEditModal<'a> {
    modal_id: &'a str,
    format: &'a str,
    group: Option<&'a str>,
    index: Option<usize>,
    name: &'a str,
    url: Option<&'a str>,
    extra: &'a Value,
    ignore_version: bool,
    explicit: bool,
    footer_actions: &'a str,
}

fn render_source_edit_modal(modal: &SourceEditModal<'_>, lang: Lang, t: &Translations) -> String {
    let fmt = html_escape(modal.format);
    let info = render_source_info(modal.url, modal.extra, t);
    let footer_actions = format!(
        r##"<div class="flex flex-wrap items-center gap-1">{}</div>"##,
        modal.footer_actions
    );
    let body = if let Some(index) = modal.index {
        let update_url =
            panel_action_url(modal.format, &format!("/{index}/update"), modal.group, lang);
        let group_input = modal
            .group
            .map(|group| {
                format!(
                    r##"<input type="hidden" name="group" value="{}">"##,
                    html_escape(group)
                )
            })
            .unwrap_or_default();
        let checked_ignore = if modal.ignore_version { " checked" } else { "" };
        let checked_explicit = if modal.explicit { " checked" } else { "" };
        format!(
            r##"{info}
            <form hx-post="{update_url}" hx-target="#upstream-panel-{fmt}" hx-swap="outerHTML" class="space-y-3">
                <input type="hidden" name="lang" value="{lang}">
                {group_input}
                <div>
                    <label class="block text-xs font-medium text-slate-400 mb-1">{name_label}</label>
                    <input type="text" name="name" value="{name}" class="w-full px-3 py-2 bg-slate-800 border border-slate-600 text-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500">
                </div>
                <div>
                    <label class="block text-xs font-medium text-slate-400 mb-1">{auth_label}</label>
                    <input type="password" name="auth" value="" placeholder="{auth_placeholder}" autocomplete="new-password" class="w-full px-3 py-2 bg-slate-800 border border-slate-600 text-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500 placeholder-slate-500">
                </div>
                <div class="flex flex-wrap items-center gap-4">
                    <input type="hidden" name="ignore_version" value="false">
                    <label class="inline-flex items-center gap-2 text-sm text-slate-300"><input type="checkbox" name="ignore_version" value="true"{checked_ignore} class="h-4 w-4 rounded border-slate-600 bg-slate-800 text-blue-600 focus:ring-blue-500"><span>{ignore_label}</span></label>
                    <input type="hidden" name="explicit" value="false">
                    <label class="inline-flex items-center gap-2 text-sm text-slate-300"><input type="checkbox" name="explicit" value="true"{checked_explicit} class="h-4 w-4 rounded border-slate-600 bg-slate-800 text-blue-600 focus:ring-blue-500"><span>{explicit_label}</span></label>
                </div>
                <div class="flex flex-wrap items-center gap-2 pt-1">
                    <button type="submit" class="{primary}">{save}</button>
                    <button type="button" data-close-modal class="{secondary}">{cancel}</button>
                </div>
            </form>
            <div class="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-slate-700 pt-3">{footer_actions}</div>"##,
            info = info,
            update_url = html_escape(&update_url),
            fmt = fmt,
            lang = lang.code(),
            group_input = group_input,
            name_label = html_escape(t.upstream_name),
            name = html_escape(modal.name),
            auth_label = html_escape(t.upstream_auth),
            auth_placeholder = html_escape(t.upstream_auth_placeholder),
            checked_ignore = checked_ignore,
            ignore_label = html_escape(t.upstream_ignore_version),
            checked_explicit = checked_explicit,
            explicit_label = html_escape(t.upstream_explicit),
            primary = PRIMARY_BUTTON_CLASS,
            save = html_escape(t.upstream_save),
            secondary = SECONDARY_BUTTON_CLASS,
            cancel = html_escape(t.upstream_cancel),
            footer_actions = footer_actions,
        )
    } else {
        let local_badge = compact_badge(
            "text-cyan-400 bg-cyan-900/30 border-cyan-800",
            t.upstream_local,
        );
        format!(
            r##"{info}
            <p class="mb-3 flex flex-wrap items-center gap-2 text-sm text-slate-300"><span class="font-semibold">{name}</span>{local_badge}</p>
            <div class="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-slate-700 pt-3">
                {footer_actions}
                <button type="button" data-close-modal class="{secondary}">{cancel}</button>
            </div>"##,
            info = info,
            name = html_escape(modal.name),
            local_badge = local_badge,
            footer_actions = footer_actions,
            secondary = SECONDARY_BUTTON_CLASS,
            cancel = html_escape(t.upstream_cancel),
        )
    };
    modal_shell(
        modal.modal_id,
        t.upstream_edit_title,
        t.upstream_close,
        &body,
    )
}

fn render_add_modal(
    view: &UpstreamsView,
    format: &str,
    hidden: Option<(&str, &str)>,
    modal_id: &str,
    title: &str,
    submit_label: &str,
    lang: Lang,
) -> String {
    let t = get_translations(lang);
    let mut fields = String::new();
    for field in &view.add_fields {
        if hidden.is_some_and(|(key, _)| field.key == key) {
            continue;
        }
        let required = if field.key == "url"
            || (hidden.is_none() && (field.key == "group" || field.key == "prefix"))
        {
            " required"
        } else {
            ""
        };
        fields.push_str(&render_field_with_attrs(field, lang, false, required));
    }
    let hidden_input = hidden
        .map(|(key, value)| {
            format!(
                r##"<input type="hidden" name="{}" value="{}">"##,
                html_escape(key),
                html_escape(value)
            )
        })
        .unwrap_or_default();
    let hidden_info = hidden
        .map(|(key, value)| {
            let shown = if value.is_empty() {
                t.upstream_docker_default_title
            } else {
                value
            };
            format!(
                r##"<p class="mb-3 text-xs text-slate-400"><span class="text-slate-500">{}:</span> <span class="font-mono text-slate-300">{}</span></p>"##,
                html_escape(&field_label(key, t)),
                html_escape(shown)
            )
        })
        .unwrap_or_default();
    let body = format!(
        r##"<form hx-post="/api/ui/upstreams/{fmt}" hx-target="#upstream-panel-{fmt}" hx-swap="outerHTML" class="space-y-3">
            <input type="hidden" name="lang" value="{lang}">
            {hidden_input}
            {hidden_info}
            {fields}
            <div class="flex flex-wrap items-center gap-2 pt-1">
                <button type="submit" class="{primary}">{submit}</button>
                <button type="button" data-close-modal class="{secondary}">{cancel}</button>
            </div>
        </form>"##,
        fmt = html_escape(format),
        lang = lang.code(),
        hidden_input = hidden_input,
        hidden_info = hidden_info,
        fields = fields,
        primary = PRIMARY_BUTTON_CLASS,
        submit = html_escape(submit_label),
        secondary = SECONDARY_BUTTON_CLASS,
        cancel = html_escape(t.upstream_cancel),
    );
    modal_shell(modal_id, title, t.upstream_close, &body)
}

fn render_rule_fields(
    source_names: &[String],
    pattern: &str,
    selected_sources: &[String],
    id_prefix: &str,
    t: &Translations,
) -> String {
    let id = html_escape(id_prefix);
    let mut html = format!(
        r##"<div>
            <label class="block text-xs font-medium text-slate-400 mb-1" for="{id}-pattern">{pattern_label}</label>
            <input type="text" id="{id}-pattern" name="pattern" value="{pattern}" required class="w-full px-3 py-2 bg-slate-800 border border-slate-600 text-slate-200 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500">
        </div>
        <fieldset>
            <legend class="text-xs font-medium text-slate-400 mb-1">{sources_label}</legend>
            <div class="flex flex-wrap gap-x-4 gap-y-2">"##,
        pattern_label = html_escape(t.upstream_rule_pattern),
        pattern = html_escape(pattern),
        sources_label = html_escape(t.upstream_rule_sources),
    );
    for name in source_names {
        let checked = if selected_sources.iter().any(|selected| selected == name) {
            " checked"
        } else {
            ""
        };
        let local_extra = if name == "local" {
            format!(
                r##"<span class="text-xs text-slate-500">({})</span>"##,
                html_escape(t.upstream_local)
            )
        } else {
            String::new()
        };
        let _ = write!(
            html,
            r##"<label class="inline-flex items-center gap-2 whitespace-nowrap text-sm text-slate-300"><input type="checkbox" name="sources" value="{value}"{checked} class="h-4 w-4 rounded border-slate-600 bg-slate-800 text-blue-600 focus:ring-blue-500"><span>{label}</span>{extra}</label>"##,
            value = html_escape(name),
            checked = checked,
            label = html_escape(name),
            extra = local_extra,
        );
    }
    let _ = write!(
        html,
        r##"</div>
        </fieldset>"##
    );
    html
}

fn render_rule_add_modal(view: &UpstreamsView, lang: Lang, t: &Translations) -> String {
    let fmt = html_escape(&view.format);
    let modal_id = format!("upstream-rule-add-modal-{}", view.format);
    let id_prefix = format!("upstream-rule-add-pattern-{}", view.format);
    let fields = render_rule_fields(&view.source_names, "", &[], &id_prefix, t);
    let body = format!(
        r##"<form hx-post="/api/ui/upstreams/{fmt}/rules" hx-target="#upstream-panel-{fmt}" hx-swap="outerHTML" class="space-y-3">
            <input type="hidden" name="lang" value="{lang}">
            {fields}
            <div class="flex flex-wrap items-center gap-2 pt-1">
                <button type="submit" class="{primary}">{add_rule}</button>
                <button type="button" data-close-modal class="{secondary}">{cancel}</button>
            </div>
        </form>"##,
        fmt = fmt,
        lang = lang.code(),
        fields = fields,
        primary = PRIMARY_BUTTON_CLASS,
        add_rule = html_escape(t.upstream_rule_add),
        secondary = SECONDARY_BUTTON_CLASS,
        cancel = html_escape(t.upstream_cancel),
    );
    modal_shell(
        &modal_id,
        t.upstream_rule_add_title,
        t.upstream_close,
        &body,
    )
}

fn render_rule_edit_modal(
    view: &UpstreamsView,
    rule: &crate::settings::PackageRuleView,
    lang: Lang,
    t: &Translations,
) -> String {
    let fmt = html_escape(&view.format);
    let modal_id = format!("upstream-rule-edit-modal-{}-{}", view.format, rule.index);
    let id_prefix = format!("upstream-rule-edit-pattern-{}-{}", view.format, rule.index);
    let update_url = panel_action_url(
        &view.format,
        &format!("/rules/{}/update", rule.index),
        None,
        lang,
    );
    let delete_url = panel_action_url(
        &view.format,
        &format!("/rules/{}/delete", rule.index),
        None,
        lang,
    );
    let fields = render_rule_fields(
        &view.source_names,
        &rule.pattern,
        &rule.sources,
        &id_prefix,
        t,
    );
    let body = format!(
        r##"<form hx-post="{update_url}" hx-target="#upstream-panel-{fmt}" hx-swap="outerHTML" class="space-y-3">
            <input type="hidden" name="lang" value="{lang}">
            {fields}
            <div class="flex flex-wrap items-center gap-2 pt-1">
                <button type="submit" class="{primary}">{save}</button>
                <button type="button" data-close-modal class="{secondary}">{cancel}</button>
            </div>
        </form>
        <div class="mt-3 flex flex-wrap items-center justify-end gap-2 border-t border-slate-700 pt-3">
            <form hx-post="{delete_url}" hx-target="#upstream-panel-{fmt}" hx-swap="outerHTML" hx-confirm="{confirm}" class="inline">
                <input type="hidden" name="lang" value="{lang}">
                <button type="submit" class="{danger}">{remove}</button>
            </form>
        </div>"##,
        update_url = html_escape(&update_url),
        delete_url = html_escape(&delete_url),
        fmt = fmt,
        lang = lang.code(),
        fields = fields,
        primary = PRIMARY_BUTTON_CLASS,
        save = html_escape(t.upstream_save),
        secondary = SECONDARY_BUTTON_CLASS,
        cancel = html_escape(t.upstream_cancel),
        confirm = html_escape(t.upstream_rule_delete_confirm),
        danger = "px-2 py-1 text-xs font-medium text-red-400 hover:text-red-300 bg-red-900/20 hover:bg-red-900/40 border border-red-800 rounded",
        remove = html_escape(t.upstream_remove),
    );
    modal_shell(
        &modal_id,
        t.upstream_rule_edit_title,
        t.upstream_close,
        &body,
    )
}

fn render_rules_section(
    view: &UpstreamsView,
    lang: Lang,
    t: &Translations,
    modals: &mut String,
) -> String {
    let fmt = html_escape(&view.format);
    let mut html = String::new();
    let _ = write!(
        html,
        r##"<div class="upstream-rules mt-6 pt-4 border-t border-slate-700" data-rules-format="{fmt}">
            <h3 class="text-sm font-semibold text-slate-300 mb-1">{title}</h3>
            <p class="text-xs text-slate-500 mb-3">{hint}</p>"##,
        fmt = fmt,
        title = html_escape(t.upstream_rules_title),
        hint = html_escape(t.upstream_rules_hint),
    );
    if view.rules.is_empty() {
        let _ = write!(
            html,
            r##"<p class="text-sm text-slate-500 mb-3">{}</p>"##,
            html_escape(t.upstream_rules_empty)
        );
    } else {
        html.push_str(r##"<div class="space-y-2 mb-3">"##);
        for rule in &view.rules {
            let edit_button = if view.overridden {
                String::new()
            } else {
                let modal_id = format!("upstream-rule-edit-modal-{}-{}", view.format, rule.index);
                modals.push_str(&render_rule_edit_modal(view, rule, lang, t));
                modal_open_button(&modal_id, t.upstream_edit, EDIT_BUTTON_CLASS)
            };
            let sources = html_escape(&rule.sources.join(", "));
            let pattern = html_escape(&rule.pattern);
            let _ = write!(
                html,
                r##"<div class="upstream-rule flex items-center justify-between gap-2 px-3 py-1.5 bg-slate-800/60 border border-slate-700 rounded-lg" data-rule-index="{index}">
                    <div class="flex min-w-0 flex-1 items-center gap-2">
                        <code class="min-w-0 truncate text-sm text-slate-200" title="{pattern}">{pattern}</code>
                        <span class="shrink-0 text-slate-500">→</span>
                        <span class="min-w-0 truncate font-mono text-xs text-slate-300" title="{sources}">{sources}</span>
                    </div>
                    <div class="flex shrink-0 items-center gap-1">{edit_button}</div>
                </div>"##,
                index = rule.index,
                pattern = pattern,
                sources = sources,
                edit_button = edit_button,
            );
        }
        html.push_str("</div>");
    }
    if !view.overridden {
        let modal_id = format!("upstream-rule-add-modal-{}", view.format);
        modals.push_str(&render_rule_add_modal(view, lang, t));
        let _ = write!(
            html,
            r##"<div class="mt-3 flex items-center justify-end">
                {}
            </div>"##,
            modal_open_button(&modal_id, t.upstream_rule_add, ADD_BUTTON_CLASS)
        );
    }
    html.push_str("</div>");
    html
}

const UPSTREAM_MODAL_SCRIPT: &str = r##"<script>
(function () {
    if (window.noraUpstreamModalBound) { return; }
    window.noraUpstreamModalBound = true;
    function closeModal(modal) {
        if (!modal) { return; }
        modal.classList.add('hidden');
        modal.setAttribute('aria-hidden', 'true');
    }
    function openModal(id) {
        var modal = id ? document.getElementById(id) : null;
        if (!modal) { return; }
        modal.classList.remove('hidden');
        modal.setAttribute('aria-hidden', 'false');
    }
    document.addEventListener('click', function (evt) {
        var target = evt.target;
        if (!target || !target.closest) { return; }
        var opener = target.closest('[data-open-modal]');
        if (opener) {
            evt.preventDefault();
            openModal(opener.getAttribute('data-open-modal'));
            return;
        }
        var closer = target.closest('[data-close-modal]');
        if (closer) {
            evt.preventDefault();
            closeModal(closer.closest('[data-upstream-modal]'));
            return;
        }
        if (target.matches && target.matches('[data-upstream-modal]')) {
            closeModal(target);
        }
    });
    document.addEventListener('keydown', function (evt) {
        if (evt.key !== 'Escape') { return; }
        var modals = document.querySelectorAll('[data-upstream-modal]:not(.hidden)');
        for (var i = 0; i < modals.length; i++) {
            closeModal(modals[i]);
        }
    });
})();
</script>"##;

/// One repository group of the docker source list: a non-empty prefix, or the
/// default repository (no prefix) holding the local source and unprefixed sources.
struct DockerRepoGroup {
    prefix: Option<String>,
    sources: Vec<usize>,
}

fn render_upstream_panel(
    view: &UpstreamsView,
    lang: Lang,
    applied: Option<&Applied>,
    error: Option<&str>,
) -> String {
    let t = get_translations(lang);
    let fmt = html_escape(&view.format);
    let apply_badge = match &view.apply {
        Apply::Restart => badge(
            "text-orange-400 bg-orange-900/30 border-orange-800",
            t.settings_marker_restart,
        ),
        Apply::Sighup => badge(
            "text-blue-400 bg-blue-900/30 border-blue-800",
            t.settings_marker_sighup,
        ),
    };
    let pending_badge = if view.pending_restart {
        badge(
            "text-yellow-400 bg-yellow-900/30 border-yellow-800",
            t.settings_marker_pending_restart,
        )
    } else {
        String::new()
    };
    let mut html = String::new();
    let mut modals = String::new();
    let _ = write!(
        html,
        r##"<div id="upstream-panel-{fmt}" class="upstream-panel mb-6 bg-[#1e293b] rounded-lg border border-slate-700 p-4 md:p-6" data-format="{fmt}">
            <div class="mb-4 flex flex-wrap items-center justify-between gap-2">
                <h2 class="text-lg font-semibold text-slate-200">{panel_title} — {fmt}</h2>
                <span class="flex flex-wrap items-center gap-2">{apply_badge}{pending_badge}</span>
            </div>"##,
        fmt = fmt,
        panel_title = html_escape(t.upstream_panel_title),
        apply_badge = apply_badge,
        pending_badge = pending_badge,
    );
    if let Some(err) = error {
        let _ = write!(
            html,
            r##"<div id="upstream-error" role="alert" class="mb-4 bg-red-900/30 border border-red-700 rounded-lg p-4 text-red-400">{}</div>"##,
            html_escape(err)
        );
    }
    if let Some(applied) = applied {
        html.push_str(&render_applied_banner(applied, lang, "upstream-flash"));
    }
    if !view.supported {
        let _ = write!(
            html,
            r##"<p class="text-sm text-slate-400">{}</p></div>"##,
            html_escape(t.upstream_unsupported)
        );
        return html;
    }
    if view.overridden {
        let env = view.env.join(", ");
        let note = t.upstream_env_overridden.replace("{env}", &env);
        let _ = write!(
            html,
            r##"<div id="upstream-env-override" role="status" class="mb-4 bg-amber-900/20 border border-amber-700 rounded-lg p-3 text-sm text-amber-400">{}</div>"##,
            html_escape(&note)
        );
    }
    if is_repo_format(&view.format) {
        if !view.overridden {
            let modal_id = format!("upstream-add-repo-modal-{}", view.format);
            let _ = write!(
                html,
                r##"<div class="mb-4 flex items-center justify-end">{}</div>"##,
                modal_open_button(&modal_id, t.add_repository, ADD_BUTTON_CLASS)
            );
            modals.push_str(&render_add_modal(
                view,
                &view.format,
                None,
                &modal_id,
                t.upstream_add_repository_title,
                t.add_repository,
                lang,
            ));
        }
        if view.groups.is_empty() {
            let _ = write!(
                html,
                r##"<p class="text-sm text-slate-500 mb-3">{}</p>"##,
                html_escape(t.upstream_no_entries)
            );
        }
        for (group_idx, group) in view.groups.iter().enumerate() {
            let repo_name = group.name.as_deref().unwrap_or("");
            let _ = write!(
                html,
                r##"<div class="upstream-repo-group mb-4" data-repo-name="{}" data-repo-default="false">"##,
                html_escape(repo_name)
            );
            if let Some(name) = &group.name {
                let _ = write!(
                    html,
                    r##"<h3 class="text-sm font-semibold text-slate-300 mb-2">{}</h3>"##,
                    html_escape(name)
                );
            }
            if group.entries.is_empty() {
                let _ = write!(
                    html,
                    r##"<p class="text-sm text-slate-500 mb-3">{}</p>"##,
                    html_escape(t.upstream_no_entries)
                );
            } else {
                let indices: Vec<usize> = group.entries.iter().map(|entry| entry.index).collect();
                html.push_str(r##"<div class="space-y-2 mb-3">"##);
                for (pos, entry) in group.entries.iter().enumerate() {
                    let credential = credential_badge(entry.auth.is_some(), t);
                    let flags = flag_badges(entry.ignore_version, entry.explicit, t);
                    let edit_button = if view.overridden {
                        String::new()
                    } else {
                        let modal_id = format!(
                            "upstream-edit-modal-{}-g{}-{}",
                            view.format, group_idx, entry.index
                        );
                        let footer_actions = render_entry_actions(
                            view,
                            group.name.as_deref(),
                            &indices,
                            pos,
                            entry.index,
                            lang,
                        );
                        modals.push_str(&render_source_edit_modal(
                            &SourceEditModal {
                                modal_id: &modal_id,
                                format: &view.format,
                                group: group.name.as_deref(),
                                index: Some(entry.index),
                                name: &entry.name,
                                url: Some(&entry.url),
                                extra: &entry.extra,
                                ignore_version: entry.ignore_version,
                                explicit: entry.explicit,
                                footer_actions: &footer_actions,
                            },
                            lang,
                            t,
                        ));
                        modal_open_button(&modal_id, t.upstream_edit, EDIT_BUTTON_CLASS)
                    };
                    let _ = write!(
                        html,
                        r##"<div class="upstream-entry flex items-center justify-between gap-2 px-3 py-1.5 bg-slate-800/60 border border-slate-700 rounded-lg" data-index="{index}" data-source-name="{name}">
                            <div class="flex min-w-0 flex-1 items-center gap-2">
                                <span class="shrink-0 text-sm font-semibold text-slate-200">{name}</span>
                                {share}
                                <span class="min-w-0 truncate font-mono text-xs text-slate-400" title="{url}">{url}</span>
                                <span class="flex shrink-0 items-center gap-1">{credential}{flags}</span>
                            </div>
                            <div class="flex shrink-0 items-center gap-1">{edit_button}</div>
                        </div>"##,
                        index = entry.index,
                        name = html_escape(&entry.name),
                        share = share_badge(entry.share_percent),
                        url = html_escape(&entry.url),
                        credential = credential,
                        flags = flags,
                        edit_button = edit_button,
                    );
                }
                html.push_str("</div>");
            }
            if !view.overridden {
                let modal_id = format!("upstream-add-modal-{}-g{}", view.format, group_idx);
                let _ = write!(
                    html,
                    r##"<div class="mt-2 mb-3 flex items-center justify-end">{}</div>"##,
                    modal_open_button(&modal_id, t.add_source, ADD_BUTTON_CLASS)
                );
                modals.push_str(&render_add_modal(
                    view,
                    &view.format,
                    Some(("group", repo_name)),
                    &modal_id,
                    t.upstream_add_source_title,
                    t.add_source,
                    lang,
                ));
            }
            html.push_str("</div>");
        }
    } else if view.format == "docker" {
        // Docker sources are grouped into repositories by their prefix. Sources
        // without a prefix (and the built-in local source) belong to the default
        // repository, which is the fallback chain.
        let names: Vec<String> = view.source_names.clone();
        let mut groups: Vec<DockerRepoGroup> = vec![DockerRepoGroup {
            prefix: None,
            sources: Vec::new(),
        }];
        for (source_idx, source) in view.sources.iter().enumerate() {
            let prefix = if source.local {
                None
            } else {
                source
                    .extra
                    .get("prefix")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|prefix| !prefix.is_empty())
                    .map(str::to_string)
            };
            match prefix {
                None => groups[0].sources.push(source_idx),
                Some(prefix) => {
                    if let Some(group) = groups
                        .iter_mut()
                        .find(|group| group.prefix.as_deref() == Some(prefix.as_str()))
                    {
                        group.sources.push(source_idx);
                    } else {
                        groups.push(DockerRepoGroup {
                            prefix: Some(prefix),
                            sources: vec![source_idx],
                        });
                    }
                }
            }
        }
        if !view.overridden {
            let modal_id = format!("upstream-add-repo-modal-{}", view.format);
            let _ = write!(
                html,
                r##"<div class="mb-4 flex items-center justify-end">{}</div>"##,
                modal_open_button(&modal_id, t.add_repository, ADD_BUTTON_CLASS)
            );
            modals.push_str(&render_add_modal(
                view,
                &view.format,
                None,
                &modal_id,
                t.upstream_add_repository_title,
                t.add_repository,
                lang,
            ));
        }
        for (group_idx, group) in groups.iter().enumerate() {
            let repo_name = group.prefix.as_deref().unwrap_or("");
            let _ = write!(
                html,
                r##"<div class="upstream-repo-group mb-4" data-repo-name="{}" data-repo-default="{}">"##,
                html_escape(repo_name),
                group.prefix.is_none()
            );
            if group.prefix.is_some() {
                let _ = write!(
                    html,
                    r##"<h3 class="text-sm font-semibold text-slate-300 mb-2">{}</h3>"##,
                    html_escape(repo_name)
                );
            } else {
                let _ = write!(
                    html,
                    r##"<h3 class="text-sm font-semibold text-slate-300 mb-1">{}</h3>
                    <p class="text-xs text-slate-500 mb-2">{}</p>"##,
                    html_escape(t.upstream_docker_default_title),
                    html_escape(t.upstream_docker_default_hint)
                );
            }
            if group.sources.is_empty() {
                let _ = write!(
                    html,
                    r##"<p class="text-sm text-slate-500 mb-3">{}</p>"##,
                    html_escape(t.upstream_no_entries)
                );
            } else {
                html.push_str(r##"<div class="space-y-2 mb-3">"##);
                for (pos, source_idx) in group.sources.iter().enumerate() {
                    let source = &view.sources[*source_idx];
                    let local_badge = if source.local {
                        compact_badge(
                            "text-cyan-400 bg-cyan-900/30 border-cyan-800",
                            t.upstream_local,
                        )
                    } else {
                        String::new()
                    };
                    let url_html = match (&source.url, source.local) {
                        (Some(url), false) => format!(
                            r##"<span class="min-w-0 truncate font-mono text-xs text-slate-400" title="{url}">{url}</span>"##,
                            url = html_escape(url)
                        ),
                        _ => format!(
                            r##"<span class="min-w-0 truncate font-mono text-xs text-slate-500" title="{local}">—</span>"##,
                            local = html_escape(t.upstream_local)
                        ),
                    };
                    let credential = credential_badge(source.auth.is_some(), t);
                    let flags = flag_badges(source.ignore_version, source.explicit, t);
                    let edit_button = if view.overridden {
                        String::new()
                    } else {
                        let modal_id = match source.upstream_index {
                            Some(index) => format!("upstream-edit-modal-{}-{}", view.format, index),
                            None => format!("upstream-edit-modal-{}-local", view.format),
                        };
                        let current = names
                            .iter()
                            .position(|name| name == &source.name)
                            .unwrap_or(0);
                        let mut footer_actions = String::new();
                        let up_disabled = pos == 0;
                        let up_target = if up_disabled {
                            current
                        } else {
                            let previous = &view.sources[group.sources[pos - 1]].name;
                            names
                                .iter()
                                .position(|name| name == previous)
                                .unwrap_or(current)
                        };
                        footer_actions.push_str(&source_order_swap_button(
                            &view.format,
                            &names,
                            current,
                            up_target,
                            true,
                            up_disabled,
                            lang,
                        ));
                        let down_disabled = pos + 1 >= group.sources.len();
                        let down_target = if down_disabled {
                            current
                        } else {
                            let next = &view.sources[group.sources[pos + 1]].name;
                            names
                                .iter()
                                .position(|name| name == next)
                                .unwrap_or(current)
                        };
                        footer_actions.push_str(&source_order_swap_button(
                            &view.format,
                            &names,
                            current,
                            down_target,
                            false,
                            down_disabled,
                            lang,
                        ));
                        if let Some(index) = source.upstream_index {
                            footer_actions.push_str(&source_delete_button(
                                &view.format,
                                index,
                                lang,
                                t,
                            ));
                        }
                        modals.push_str(&render_source_edit_modal(
                            &SourceEditModal {
                                modal_id: &modal_id,
                                format: &view.format,
                                group: None,
                                index: source.upstream_index,
                                name: &source.name,
                                url: source.url.as_deref(),
                                extra: &source.extra,
                                ignore_version: source.ignore_version,
                                explicit: source.explicit,
                                footer_actions: &footer_actions,
                            },
                            lang,
                            t,
                        ));
                        modal_open_button(&modal_id, t.upstream_edit, EDIT_BUTTON_CLASS)
                    };
                    let _ = write!(
                        html,
                        r##"<div class="upstream-entry source-entry flex items-center justify-between gap-2 px-3 py-1.5 bg-slate-800/60 border border-slate-700 rounded-lg" data-source-name="{name}" data-local="{local}">
                            <div class="flex min-w-0 flex-1 items-center gap-2">
                                <span class="shrink-0 text-sm font-semibold text-slate-200">{name}</span>
                                {share}
                                {local_badge}
                                {url_html}
                                <span class="flex shrink-0 items-center gap-1">{credential}{flags}</span>
                            </div>
                            <div class="flex shrink-0 items-center gap-1">{edit_button}</div>
                        </div>"##,
                        name = html_escape(&source.name),
                        share = share_badge(source.share_percent),
                        local = source.local,
                        local_badge = local_badge,
                        url_html = url_html,
                        credential = credential,
                        flags = flags,
                        edit_button = edit_button,
                    );
                }
                html.push_str("</div>");
            }
            if !view.overridden {
                let modal_id = format!("upstream-add-modal-{}-g{}", view.format, group_idx);
                let _ = write!(
                    html,
                    r##"<div class="mt-2 mb-3 flex items-center justify-end">{}</div>"##,
                    modal_open_button(&modal_id, t.add_source, ADD_BUTTON_CLASS)
                );
                modals.push_str(&render_add_modal(
                    view,
                    &view.format,
                    Some(("prefix", repo_name)),
                    &modal_id,
                    t.upstream_add_source_title,
                    t.add_source,
                    lang,
                ));
            }
            html.push_str("</div>");
        }
        html.push_str(&render_rules_section(view, lang, t, &mut modals));
    } else {
        if view.sources.is_empty() {
            let _ = write!(
                html,
                r##"<p class="text-sm text-slate-500 mb-3">{}</p>"##,
                html_escape(t.upstream_no_entries)
            );
        } else {
            let names: Vec<String> = view
                .sources
                .iter()
                .map(|source| source.name.clone())
                .collect();
            let _ = write!(
                html,
                r##"<h3 class="text-sm font-semibold text-slate-300 mb-2">{}</h3>"##,
                html_escape(t.upstream_sources_title)
            );
            html.push_str(r##"<div class="space-y-2 mb-3">"##);
            for (pos, source) in view.sources.iter().enumerate() {
                let local_badge = if source.local {
                    compact_badge(
                        "text-cyan-400 bg-cyan-900/30 border-cyan-800",
                        t.upstream_local,
                    )
                } else {
                    String::new()
                };
                let url_html = match (&source.url, source.local) {
                    (Some(url), false) => format!(
                        r##"<span class="min-w-0 truncate font-mono text-xs text-slate-400" title="{url}">{url}</span>"##,
                        url = html_escape(url)
                    ),
                    _ => format!(
                        r##"<span class="min-w-0 truncate font-mono text-xs text-slate-500" title="{local}">—</span>"##,
                        local = html_escape(t.upstream_local)
                    ),
                };
                let credential = credential_badge(source.auth.is_some(), t);
                let flags = flag_badges(source.ignore_version, source.explicit, t);
                let edit_button = if view.overridden {
                    String::new()
                } else {
                    let modal_id = match source.upstream_index {
                        Some(index) => format!("upstream-edit-modal-{}-{}", view.format, index),
                        None => format!("upstream-edit-modal-{}-local", view.format),
                    };
                    let mut footer_actions = String::new();
                    footer_actions.push_str(&source_order_button(
                        &view.format,
                        &names,
                        pos,
                        true,
                        pos == 0,
                        lang,
                    ));
                    footer_actions.push_str(&source_order_button(
                        &view.format,
                        &names,
                        pos,
                        false,
                        pos + 1 >= names.len(),
                        lang,
                    ));
                    if let Some(index) = source.upstream_index {
                        footer_actions.push_str(&source_delete_button(
                            &view.format,
                            index,
                            lang,
                            t,
                        ));
                    }
                    modals.push_str(&render_source_edit_modal(
                        &SourceEditModal {
                            modal_id: &modal_id,
                            format: &view.format,
                            group: None,
                            index: source.upstream_index,
                            name: &source.name,
                            url: source.url.as_deref(),
                            extra: &source.extra,
                            ignore_version: source.ignore_version,
                            explicit: source.explicit,
                            footer_actions: &footer_actions,
                        },
                        lang,
                        t,
                    ));
                    modal_open_button(&modal_id, t.upstream_edit, EDIT_BUTTON_CLASS)
                };
                let _ = write!(
                    html,
                    r##"<div class="upstream-entry source-entry flex items-center justify-between gap-2 px-3 py-1.5 bg-slate-800/60 border border-slate-700 rounded-lg" data-source-name="{name}" data-local="{local}">
                        <div class="flex min-w-0 flex-1 items-center gap-2">
                            <span class="shrink-0 text-sm font-semibold text-slate-200">{name}</span>
                            {share}
                            {local_badge}
                            {url_html}
                            <span class="flex shrink-0 items-center gap-1">{credential}{flags}</span>
                        </div>
                        <div class="flex shrink-0 items-center gap-1">{edit_button}</div>
                    </div>"##,
                    name = html_escape(&source.name),
                    share = share_badge(source.share_percent),
                    local = source.local,
                    local_badge = local_badge,
                    url_html = url_html,
                    credential = credential,
                    flags = flags,
                    edit_button = edit_button,
                );
            }
            html.push_str("</div>");
        }
        if !view.overridden {
            let modal_id = format!("upstream-add-modal-{}", view.format);
            let _ = write!(
                html,
                r##"<div class="mt-2 mb-3 flex items-center justify-end">{}</div>"##,
                modal_open_button(&modal_id, t.add_upstream, ADD_BUTTON_CLASS)
            );
            modals.push_str(&render_add_modal(
                view,
                &view.format,
                None,
                &modal_id,
                t.upstream_add_title,
                t.add_upstream,
                lang,
            ));
        }
        html.push_str(&render_rules_section(view, lang, t, &mut modals));
    }
    html.push_str(&modals);
    if !view.overridden {
        html.push_str(UPSTREAM_MODAL_SCRIPT);
    }
    let _ = write!(
        html,
        r##"<p class="mt-4 text-xs text-slate-500">{}</p></div>"##,
        html_escape(t.upstream_restart_note)
    );
    html
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::await_holding_lock)]
mod tests {
    use super::*;
    use crate::settings::{FieldOption, Section};
    use crate::test_helpers::{
        body_bytes, create_test_context_with_auth_and_config, create_test_context_with_config,
        send, send_with_headers, TestContext,
    };
    use crate::tokens::Role;
    use axum::http::{Method, StatusCode};
    use std::path::PathBuf;
    use tempfile::TempDir;

    struct ConfigFile {
        _dir: TempDir,
        path: PathBuf,
    }

    fn config_file(content: &str) -> ConfigFile {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, content).unwrap();
        ConfigFile { _dir: dir, path }
    }

    struct EnvGuard {
        key: &'static str,
        previous: Option<std::ffi::OsString>,
    }

    impl EnvGuard {
        fn install(key: &'static str, value: &str) -> Self {
            let previous = std::env::var_os(key);
            std::env::set_var(key, value);
            Self { key, previous }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match &self.previous {
                Some(value) => std::env::set_var(self.key, value),
                None => std::env::remove_var(self.key),
            }
        }
    }

    fn no_config_env() -> EnvGuard {
        let previous = std::env::var_os("NORA_CONFIG_PATH");
        std::env::remove_var("NORA_CONFIG_PATH");
        EnvGuard {
            key: "NORA_CONFIG_PATH",
            previous,
        }
    }

    fn admin_token(ctx: &TestContext, role: Role) -> String {
        let token = ctx
            .state
            .tokens
            .as_ref()
            .expect("token store enabled")
            .create_token("tester", 30, None, role)
            .expect("create token");
        format!("Bearer {token}")
    }

    async fn request(
        ctx: &TestContext,
        method: Method,
        uri: &str,
        bearer: Option<&str>,
        body: &str,
    ) -> (StatusCode, String) {
        let headers = match bearer {
            Some(auth) => vec![
                ("authorization", auth),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            None => vec![("content-type", "application/x-www-form-urlencoded")],
        };
        let resp = send_with_headers(&ctx.app, method, uri, headers, body.to_string()).await;
        let status = resp.status();
        let text = String::from_utf8_lossy(&body_bytes(resp).await).into_owned();
        (status, text)
    }

    async fn get(ctx: &TestContext, uri: &str) -> (StatusCode, String) {
        let resp = send(&ctx.app, Method::GET, uri, "").await;
        let status = resp.status();
        let text = String::from_utf8_lossy(&body_bytes(resp).await).into_owned();
        (status, text)
    }

    #[tokio::test]
    async fn settings_page_renders_sections_and_markers_for_admin() {
        let _lock = crate::test_env::env_lock();
        let _no_config = no_config_env();
        let _env = EnvGuard::install("NORA_PUBLIC_URL", "https://env.example.com");
        let ctx = create_test_context_with_auth_and_config(&[], |_| {});
        let auth = admin_token(&ctx, Role::Admin);
        let (status, html) = request(&ctx, Method::GET, "/ui/settings", Some(&auth), "").await;
        assert_eq!(status, StatusCode::OK, "{html}");
        for section in [
            "registries",
            "server",
            "storage",
            "auth",
            "curation",
            "retention",
            "gc",
            "rate_limit",
            "circuit_breaker",
        ] {
            assert!(
                html.contains(&format!(r#"data-section="{section}""#)),
                "missing section {section}"
            );
        }
        assert!(html.contains("Restart required"), "restart marker");
        assert!(html.contains("Applies on SIGHUP"), "sighup marker");
        assert!(html.contains("Read-only"), "read-only marker");
        assert!(
            html.contains("Overridden by env NORA_PUBLIC_URL"),
            "env override marker: {html}"
        );
        assert!(html.contains(r#"name="auth.enabled""#), "auth toggle");
        assert!(
            html.contains("noraConfirmEnableAuth"),
            "second confirmation for enabling auth"
        );
        assert!(html.contains("lock you out"), "lockout risk warning");
        assert!(!html.contains("auth-disabled-warning"), "auth is on");
        // An overridden key submitted directly is refused by the service layer.
        let (status, body) = request(
            &ctx,
            Method::POST,
            "/api/ui/settings",
            Some(&auth),
            "lang=en&server.public_url=https%3A%2F%2Fother.example.com",
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("settings-error"), "error banner");
        assert!(body.contains("NORA_PUBLIC_URL"), "error names the env var");
    }

    #[tokio::test]
    async fn settings_page_is_forbidden_for_non_admin() {
        let _lock = crate::test_env::env_lock();
        let ctx = create_test_context_with_auth_and_config(&[], |_| {});
        let auth = admin_token(&ctx, Role::Write);
        let (status, _) = request(&ctx, Method::GET, "/ui/settings", Some(&auth), "").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = request(
            &ctx,
            Method::POST,
            "/api/ui/settings",
            Some(&auth),
            "lang=en&registries.enable=docker",
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = request(
            &ctx,
            Method::GET,
            "/api/ui/upstreams/docker?lang=en",
            Some(&auth),
            "",
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn settings_page_is_available_with_a_warning_when_auth_is_off() {
        let _lock = crate::test_env::env_lock();
        let _no_config = no_config_env();
        let ctx = create_test_context_with_config(|_| {});
        let (status, html) = get(&ctx, "/ui/settings").await;
        assert_eq!(status, StatusCode::OK, "{html}");
        assert!(html.contains("auth-disabled-warning"));
        assert!(
            html.contains("authentication is disabled"),
            "unauthenticated warning: {html}"
        );
        assert!(html.contains("/ui/settings"), "nav has settings link");
    }

    #[tokio::test]
    async fn restart_endpoint_is_allowed_without_auth_and_requests_restart() {
        let _lock = crate::test_env::env_lock();
        let _no_config = no_config_env();
        let ctx = create_test_context_with_config(|_| {});
        let (status, body) = request(&ctx, Method::POST, "/api/ui/restart", None, "").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.contains("restarting"), "{body}");
        assert!(
            ctx.state.control.restart_requested(),
            "the restart flag is set"
        );
    }

    #[tokio::test]
    async fn restart_endpoint_is_forbidden_for_non_admin() {
        let _lock = crate::test_env::env_lock();
        let _no_config = no_config_env();
        let ctx = create_test_context_with_auth_and_config(&[], |_| {});
        let auth = admin_token(&ctx, Role::Write);
        let (status, _) = request(&ctx, Method::POST, "/api/ui/restart", Some(&auth), "").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(
            !ctx.state.control.restart_requested(),
            "a non-admin must not request a restart"
        );
    }

    #[tokio::test]
    async fn restart_endpoint_succeeds_for_admin_with_auth_on() {
        let _lock = crate::test_env::env_lock();
        let _no_config = no_config_env();
        let ctx = create_test_context_with_auth_and_config(&[], |_| {});
        let auth = admin_token(&ctx, Role::Admin);
        let (status, body) = request(&ctx, Method::POST, "/api/ui/restart", Some(&auth), "").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(
            ctx.state.control.restart_requested(),
            "the restart flag is set"
        );
    }

    #[tokio::test]
    async fn every_format_page_renders_upstream_sources_panel_except_raw() {
        let _lock = crate::test_env::env_lock();
        let file = config_file(
            "[docker]\nupstreams = [{ url = \"https://docker.example/\", name = \"docker-src\" }]\n\
             [maven]\nproxies = [{ url = \"https://maven.example/\", name = \"maven-src\" }]\n\
             [npm]\nproxies = [{ url = \"https://npm.example/\", name = \"npm-src\" }]\n\
             [cargo]\nproxies = [{ url = \"https://cargo.example/\", name = \"cargo-src\" }]\n\
             [pypi]\nproxies = [{ url = \"https://pypi.example/\", name = \"pypi-src\" }]\n\
             [go]\nproxies = [{ url = \"https://go.example/\", name = \"go-src\" }]\n\
             [gems]\nproxies = [{ url = \"https://gems.example/\", name = \"gems-src\" }]\n\
             [terraform]\nproxies = [{ url = \"https://terraform.example/\", name = \"terraform-src\" }]\n\
             [nuget]\nproxies = [{ url = \"https://nuget.example/\", name = \"nuget-src\" }]\n\
             [pub_dart]\nproxies = [{ url = \"https://pub.example/\", name = \"pub-src\" }]\n\
             [conan]\nproxies = [{ url = \"https://conan.example/\", name = \"conan-src\" }]\n\
             [composer]\nproxies = [{ url = \"https://composer.example/\", name = \"composer-src\" }]\n\
             [hf]\nproxies = [{ url = \"https://hf.example/\", name = \"hf-src\" }]\n\
             [ansible]\nproxies = [{ url = \"https://ansible.example/\", name = \"ansible-src\" }]\n\
             [cpan]\nproxies = [{ url = \"https://cpan.example/\", name = \"cpan-src\" }]\n\
             [rpm.proxies]\nfedora = { url = \"https://rpm.example/\", name = \"rpm-src\" }\n\
             [deb.proxies]\ndebian = { url = \"https://deb.example/\", name = \"deb-src\" }\n\
             [apk.proxies]\nalpine = { url = \"https://apk.example/\", name = \"apk-src\" }\n\
             [openwrt.proxies]\nopenwrt = { url = \"https://openwrt.example/\", name = \"openwrt-src\" }\n",
        );
        let _env = EnvGuard::install("NORA_CONFIG_PATH", file.path.to_str().unwrap());
        let ctx = create_test_context_with_config(|_| {});
        let formats = [
            "docker",
            "maven",
            "npm",
            "cargo",
            "pypi",
            "go",
            "gems",
            "terraform",
            "nuget",
            "pub",
            "conan",
            "rpm",
            "deb",
            "apk",
            "openwrt",
            "composer",
            "hf",
            "ansible",
            "cpan",
        ];
        for format in formats {
            let (status, html) = get(&ctx, &format!("/ui/{format}?lang=en")).await;
            assert_eq!(status, StatusCode::OK, "{format}");
            assert!(
                html.contains(&format!(r#"id="upstream-panel-{format}""#)),
                "{format}: missing server-rendered upstream panel"
            );
            let add_label = if matches!(format, "docker" | "rpm" | "deb" | "apk" | "openwrt") {
                "Add Repository"
            } else {
                "Add Upstream"
            };
            assert!(
                html.contains(add_label),
                "{format}: missing {add_label} button"
            );
            if matches!(format, "docker" | "rpm" | "deb" | "apk" | "openwrt") {
                assert!(
                    html.contains("Add Source"),
                    "{format}: missing Add Source button"
                );
            }
            assert!(
                html.contains(&format!("/api/ui/upstreams/{format}")),
                "{format}: missing panel endpoint"
            );
            assert!(
                html.contains(
                    "upstream-modal hidden fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4"
                ),
                "{format}: missing hidden add modal"
            );
            assert!(
                html.contains(r#"data-open-modal="upstream-add-modal-"#),
                "{format}: add button does not open its modal"
            );
            assert!(
                html.contains("flex items-center justify-between gap-2 px-3 py-1.5"),
                "{format}: source/rule rows are not compact single-line rows"
            );
            let (source_name, url) = match format {
                "docker" => ("docker-src", "https://docker.example/"),
                "maven" => ("maven-src", "https://maven.example/"),
                "npm" => ("npm-src", "https://npm.example/"),
                "cargo" => ("cargo-src", "https://cargo.example/"),
                "pypi" => ("pypi-src", "https://pypi.example/"),
                "go" => ("go-src", "https://go.example/"),
                "gems" => ("gems-src", "https://gems.example/"),
                "terraform" => ("terraform-src", "https://terraform.example/"),
                "nuget" => ("nuget-src", "https://nuget.example/"),
                "pub" => ("pub-src", "https://pub.example/"),
                "conan" => ("conan-src", "https://conan.example/"),
                "rpm" => ("rpm-src", "https://rpm.example/"),
                "deb" => ("deb-src", "https://deb.example/"),
                "apk" => ("apk-src", "https://apk.example/"),
                "openwrt" => ("openwrt-src", "https://openwrt.example/"),
                "composer" => ("composer-src", "https://composer.example/"),
                "hf" => ("hf-src", "https://hf.example/"),
                "ansible" => ("ansible-src", "https://ansible.example/"),
                "cpan" => ("cpan-src", "https://cpan.example/"),
                _ => unreachable!(),
            };
            assert!(
                html.contains(&format!(r#"data-source-name="{source_name}""#)),
                "{format}: configured source {source_name} missing from page"
            );
            assert!(
                html.contains(url),
                "{format}: configured source URL missing"
            );
            if matches!(format, "rpm" | "deb" | "apk" | "openwrt") {
                let repo = match format {
                    "rpm" => "fedora",
                    "deb" => "debian",
                    "apk" => "alpine",
                    "openwrt" => "openwrt",
                    _ => unreachable!(),
                };
                assert!(
                    html.contains(repo),
                    "{format}: repository group heading missing"
                );
            } else {
                assert!(
                    html.contains(r#"data-source-name="local""#),
                    "{format}: built-in local source missing"
                );
                assert!(
                    html.contains("Local hosting"),
                    "{format}: local source badge missing"
                );
            }
        }
        let (status, html) = get(&ctx, "/ui/raw").await;
        assert_eq!(status, StatusCode::OK);
        assert!(!html.contains("Add Upstream"), "raw has no upstream button");
        assert!(
            !html.contains("Add Repository"),
            "raw has no repository button"
        );
        assert!(!html.contains("Add Source"), "raw has no source button");
        assert!(!html.contains("upstream-panel-raw"), "raw has no panel");
        assert!(
            !html.contains("data-source-name="),
            "raw has no source list"
        );
        assert!(
            !html.contains("data-open-modal"),
            "raw has no upstream modal button"
        );
    }

    #[tokio::test]
    async fn old_selection_controls_and_route_are_gone() {
        let _lock = crate::test_env::env_lock();
        let _no_config = no_config_env();
        let ctx = create_test_context_with_config(|_| {});
        let (status, page) = get(&ctx, "/ui/npm?lang=en").await;
        assert_eq!(status, StatusCode::OK, "{page}");
        for forbidden in [
            "upstream-selection",
            "/selection",
            "Selection mode",
            r#"name="mode""#,
            "highest_version",
        ] {
            assert!(
                !page.contains(forbidden),
                "format page must not render {forbidden}: {page}"
            );
        }
        let (status, panel) = get(&ctx, "/api/ui/upstreams/npm?lang=en").await;
        assert_eq!(status, StatusCode::OK, "{panel}");
        for forbidden in [
            "upstream-selection",
            "/selection",
            "Selection mode",
            r#"name="mode""#,
            "highest_version",
        ] {
            assert!(
                !panel.contains(forbidden),
                "panel must not render {forbidden}: {panel}"
            );
        }
        let (status, body) = request(
            &ctx,
            Method::POST,
            "/api/ui/upstreams/npm/selection",
            None,
            "lang=en&mode=highest_version",
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        let (status, settings) = get(&ctx, "/ui/settings?lang=en").await;
        assert_eq!(status, StatusCode::OK, "{settings}");
        assert!(
            !settings.contains("Selection mode"),
            "settings page has no selection controls"
        );
    }

    #[tokio::test]
    async fn add_upstream_button_is_hidden_from_non_admin() {
        let _lock = crate::test_env::env_lock();
        let _no_config = no_config_env();
        let ctx = create_test_context_with_auth_and_config(&[], |_| {});
        let write_auth = admin_token(&ctx, Role::Write);
        let (status, html) = request(&ctx, Method::GET, "/ui/docker", Some(&write_auth), "").await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            !html.contains("Add Upstream")
                && !html.contains("Add Repository")
                && !html.contains("Add Source"),
            "write token sees no button"
        );
        assert!(
            !html.contains("upstream-panel-docker"),
            "write token sees no panel"
        );
        let admin_auth = admin_token(&ctx, Role::Admin);
        let (status, html) = request(&ctx, Method::GET, "/ui/docker", Some(&admin_auth), "").await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("Add Repository"), "admin sees the button");
        assert!(html.contains("Add Source"), "admin sees the source button");
        assert!(
            html.contains("upstream-panel-docker"),
            "admin sees the panel"
        );
    }

    fn parse_config(path: &std::path::Path) -> crate::config::Config {
        let content = std::fs::read_to_string(path).unwrap();
        toml::from_str(&content).unwrap_or_else(|err| panic!("invalid config {content}: {err}"))
    }

    fn source_positions(html: &str, names: &[&str]) -> Vec<usize> {
        names
            .iter()
            .map(|name| {
                html.find(&format!(r#"data-source-name="{name}""#))
                    .unwrap_or_else(|| panic!("source {name} missing from panel: {html}"))
            })
            .collect()
    }

    fn modal_slice<'a>(html: &'a str, modal_id: &str) -> &'a str {
        let marker = format!(r#"<div id="{modal_id}""#);
        let start = html
            .find(&marker)
            .unwrap_or_else(|| panic!("modal {modal_id} missing from panel: {html}"));
        let after = start + marker.len();
        let end = html[after..]
            .find(r#"<div id="upstream-"#)
            .or_else(|| html[after..].find("<script>"))
            .map(|offset| after + offset)
            .unwrap_or(html.len());
        &html[start..end]
    }

    fn repo_group_slice<'a>(panel: &'a str, repo: &str) -> &'a str {
        let marker = if repo.is_empty() {
            r#"<div class="upstream-repo-group mb-4" data-repo-name="" data-repo-default="true">"#
                .to_string()
        } else {
            format!(
                r#"<div class="upstream-repo-group mb-4" data-repo-name="{repo}" data-repo-default="false">"#
            )
        };
        let start = panel
            .find(&marker)
            .unwrap_or_else(|| panic!("repository group {repo:?} missing from panel: {panel}"));
        let after = start + marker.len();
        let mut end = panel.len();
        for needle in [
            r#"<div class="upstream-repo-group"#,
            r#"class="upstream-rules"#,
            r#"<div id="upstream-"#,
            "<script>",
        ] {
            if let Some(offset) = panel[after..].find(needle) {
                end = end.min(after + offset);
            }
        }
        &panel[start..end]
    }

    fn source_row<'a>(panel: &'a str, name: &str) -> &'a str {
        let attr = format!(r#"data-source-name="{name}""#);
        let pos = panel
            .find(&attr)
            .unwrap_or_else(|| panic!("source {name} missing from panel: {panel}"));
        let start = panel[..pos].rfind("<div ").expect("source row div");
        let after = pos + attr.len();
        let mut end = panel.len();
        for needle in [
            r#"class="upstream-entry"#,
            r#"data-source-name=""#,
            r#"class="mt-2 mb-3"#,
            r#"class="upstream-rules"#,
            r#"<div id="upstream-"#,
            "<script>",
        ] {
            if let Some(offset) = panel[after..].find(needle) {
                end = end.min(after + offset);
            }
        }
        &panel[start..end]
    }

    fn rule_row(panel: &str, index: usize) -> &str {
        let attr = format!(r#"data-rule-index="{index}""#);
        let pos = panel
            .find(&attr)
            .unwrap_or_else(|| panic!("rule {index} missing from panel: {panel}"));
        let start = panel[..pos].rfind("<div ").expect("rule row div");
        let after = pos + attr.len();
        let mut end = panel.len();
        for needle in [
            r#"data-rule-index=""#,
            r#"class="mt-3 flex"#,
            r#"class="upstream-rules"#,
            r#"<div id="upstream-"#,
            "<script>",
        ] {
            if let Some(offset) = panel[after..].find(needle) {
                end = end.min(after + offset);
            }
        }
        &panel[start..end]
    }

    #[tokio::test]
    async fn upstream_panel_lists_are_compact_with_modals_for_edit_and_add() {
        let _lock = crate::test_env::env_lock();
        let file = config_file(
            "[npm]\n[[npm.proxies]]\nurl = \"https://a.example/npm\"\nname = \"alpha\"\nscopes = [\"@alpha\"]\n[[npm.proxies]]\nurl = \"https://b.example/npm\"\nname = \"beta\"\n",
        );
        let _env = EnvGuard::install("NORA_CONFIG_PATH", file.path.to_str().unwrap());
        let ctx = create_test_context_with_config(|_| {});

        let (status, panel) = get(&ctx, "/api/ui/upstreams/npm?lang=en").await;
        assert_eq!(status, StatusCode::OK, "{panel}");
        assert!(
            !panel.contains("<details") && !panel.contains("upstream-add-form"),
            "inline edit/add forms are gone: {panel}"
        );
        let names = ["local", "alpha", "beta"];
        let positions = source_positions(&panel, &names);
        assert!(
            positions.windows(2).all(|pair| pair[0] < pair[1]),
            "initial source order: {positions:?}\n{panel}"
        );
        assert!(panel.contains("Local hosting"));
        assert!(panel.contains(r#"data-source-name="local""#));

        let local_row = source_row(&panel, "local");
        assert!(
            local_row.contains("flex items-center justify-between gap-2 px-3 py-1.5"),
            "local row is compact single-line: {local_row}"
        );
        assert!(
            local_row.contains(r#"data-open-modal="upstream-edit-modal-npm-local""#),
            "local edit button opens the local modal: {local_row}"
        );
        assert_eq!(
            local_row.matches("<button").count(),
            1,
            "local row has only the edit button: {local_row}"
        );
        assert!(local_row.contains(">Edit</button>"));
        assert!(!local_row.contains("<form"), "no inline form: {local_row}");
        assert!(
            !local_row.contains("/sources/order")
                && !local_row.contains("/delete")
                && !local_row.contains("/update"),
            "move/delete/edit forms are not inline: {local_row}"
        );

        let alpha_row = source_row(&panel, "alpha");
        assert!(
            alpha_row.contains("flex items-center justify-between gap-2 px-3 py-1.5"),
            "alpha row is compact single-line: {alpha_row}"
        );
        assert!(
            alpha_row.contains("truncate"),
            "URL is truncated: {alpha_row}"
        );
        assert!(
            alpha_row.contains(r#"title="https://a.example/npm""#),
            "URL keeps the full value in title: {alpha_row}"
        );
        assert!(alpha_row.contains("https://a.example/npm"));
        assert!(alpha_row.contains("No credentials"));
        assert_eq!(
            alpha_row.matches("<button").count(),
            1,
            "alpha row has only the edit button: {alpha_row}"
        );
        assert_eq!(alpha_row.matches(">Edit</button>").count(), 1);
        assert!(!alpha_row.contains("<form"), "no inline form: {alpha_row}");
        assert!(
            !alpha_row.contains("/sources/order")
                && !alpha_row.contains("/delete")
                && !alpha_row.contains("/update")
                && !alpha_row.contains(r#"name="name""#),
            "no inline controls or edit form in row: {alpha_row}"
        );
        let beta_row = source_row(&panel, "beta");
        assert_eq!(
            beta_row.matches("<button").count(),
            1,
            "beta row has only the edit button: {beta_row}"
        );
        assert!(!beta_row.contains("<form"));

        let local_modal = modal_slice(&panel, "upstream-edit-modal-npm-local");
        assert!(
            local_modal.contains(
                "upstream-modal hidden fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4"
            ),
            "local modal is a hidden overlay: {local_modal}"
        );
        assert!(local_modal.contains("data-upstream-modal"));
        assert!(local_modal.contains("data-close-modal"));
        assert!(local_modal.contains("max-w-lg max-h-[90vh] overflow-y-auto"));
        assert!(local_modal.contains("/sources/order"));
        assert!(
            local_modal.contains(r#"name="names" value="alpha,local,beta""#),
            "local move submits the complete names order: {local_modal}"
        );
        assert!(
            !local_modal.contains("/delete"),
            "local modal has no delete"
        );
        assert!(
            !local_modal.contains("/update"),
            "local modal has no edit form"
        );
        assert!(
            !local_modal.contains(r#"name="name""#),
            "local has no name form"
        );
        assert!(
            !local_modal.contains(r#"name="auth""#),
            "local has no auth form"
        );
        assert!(local_modal.contains("Move up") && local_modal.contains("Move down"));
        assert!(local_modal.contains("Local hosting"));

        let alpha_modal = modal_slice(&panel, "upstream-edit-modal-npm-0");
        assert!(
            alpha_modal.contains(
                "upstream-modal hidden fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4"
            ),
            "edit modal is a hidden overlay: {alpha_modal}"
        );
        assert!(alpha_modal.contains("data-upstream-modal"));
        assert!(alpha_modal.contains("data-close-modal"));
        assert!(alpha_modal.contains("max-w-lg max-h-[90vh] overflow-y-auto"));
        for field in [
            r#"name="name" value="alpha""#,
            r#"type="password" name="auth""#,
            r#"name="ignore_version""#,
            r#"name="explicit""#,
        ] {
            assert!(
                alpha_modal.contains(field),
                "edit modal missing {field}: {alpha_modal}"
            );
        }
        assert!(alpha_modal.contains("/api/ui/upstreams/npm/0/update"));
        assert!(alpha_modal.contains("/api/ui/upstreams/npm/0/delete"));
        assert!(alpha_modal.contains("/sources/order"));
        assert!(alpha_modal.contains("Move up"));
        assert!(alpha_modal.contains("Move down"));
        assert!(alpha_modal.contains("Delete"));
        assert!(alpha_modal.contains("Save"));
        assert!(alpha_modal.contains("Cancel"));
        assert!(alpha_modal.contains("Edit upstream source"));
        assert!(alpha_modal.contains("https://a.example/npm"));
        assert!(
            alpha_modal.contains("@alpha"),
            "format extra shown read-only"
        );

        assert!(
            panel.contains(r#"data-open-modal="upstream-add-modal-npm""#),
            "add button below the source list opens the add modal: {panel}"
        );
        let add_modal = modal_slice(&panel, "upstream-add-modal-npm");
        assert!(
            add_modal.contains(
                "upstream-modal hidden fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4"
            ),
            "add modal is a hidden overlay: {add_modal}"
        );
        assert!(add_modal.contains("Add upstream source"));
        for field in [
            r#"name="url""#,
            r#"name="name""#,
            r#"name="auth""#,
            r#"name="ignore_version""#,
            r#"name="explicit""#,
            r#"name="scopes""#,
            r#"name="auth_bearer_env""#,
            r#"type="password""#,
        ] {
            assert!(
                add_modal.contains(field),
                "add modal missing {field}: {add_modal}"
            );
        }
        assert_eq!(
            panel.matches(r#"name="url""#).count(),
            1,
            "the add form exists only inside the hidden modal"
        );
        assert!(add_modal.contains("/api/ui/upstreams/npm"));
        assert!(add_modal.contains("Add Upstream"));
        assert!(add_modal.contains("Cancel"));

        assert!(panel.contains(r#"data-open-modal="upstream-rule-add-modal-npm""#));
        let rule_add_modal = modal_slice(&panel, "upstream-rule-add-modal-npm");
        assert!(
            rule_add_modal.contains(
                "upstream-modal hidden fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4"
            ),
            "rule add modal is a hidden overlay: {rule_add_modal}"
        );
        assert!(rule_add_modal.contains("Add package rule"));
        assert!(rule_add_modal.contains(r#"name="pattern""#));
        assert!(rule_add_modal.contains(r#"name="sources" value="local""#));
        assert!(rule_add_modal.contains(r#"name="sources" value="alpha""#));
        assert!(rule_add_modal.contains(r#"name="sources" value="beta""#));
        assert!(rule_add_modal.contains("/api/ui/upstreams/npm/rules"));
        assert!(rule_add_modal.contains("Add rule"));

        for needle in [
            "noraUpstreamModalBound",
            "data-open-modal",
            "data-close-modal",
            "data-upstream-modal",
            "addEventListener('click'",
            "closeModal",
            "aria-hidden",
        ] {
            assert!(panel.contains(needle), "modal script missing {needle}");
        }
    }

    #[tokio::test]
    async fn upstream_panel_adds_edits_moves_deletes_and_manages_rules() {
        let _lock = crate::test_env::env_lock();
        let file = config_file(
            "[npm]\n[[npm.proxies]]\nurl = \"https://a.example/npm\"\nname = \"alpha\"\n[[npm.proxies]]\nurl = \"https://b.example/npm\"\nname = \"beta\"\n",
        );
        let _env = EnvGuard::install("NORA_CONFIG_PATH", file.path.to_str().unwrap());
        let ctx = create_test_context_with_config(|_| {});

        let (status, panel) = get(&ctx, "/api/ui/upstreams/npm?lang=en").await;
        assert_eq!(status, StatusCode::OK, "{panel}");
        assert!(
            panel.contains(r#"data-open-modal="upstream-add-modal-npm""#),
            "add upstream button opens a modal"
        );
        assert!(
            panel.contains(r#"data-open-modal="upstream-rule-add-modal-npm""#),
            "add rule button opens a modal"
        );

        // Add with optional name, credential and both boolean flags.
        let (status, panel) = request(
            &ctx,
            Method::POST,
            "/api/ui/upstreams/npm",
            None,
            "lang=en&url=https%3A%2F%2Fc.example%2Fnpm&auth=alice%3Asecret&name=gamma&ignore_version=true&explicit=true",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{panel}");
        assert!(panel.contains("upstream-flash"), "applied banner");
        assert!(panel.contains(r#"data-source-name="gamma""#));
        assert!(panel.contains("c.example"), "new upstream shown");
        assert!(!panel.contains("alice:secret"), "credential never echoed");
        let cfg = parse_config(&file.path);
        let gamma = crate::sources::sources_for_config(&cfg, RegistryType::Npm)
            .into_iter()
            .find(|source| source.name == "gamma")
            .expect("gamma source");
        assert!(gamma.ignore_version, "ignore_version written from checkbox");
        assert!(gamma.explicit, "explicit written from checkbox");
        let written = std::fs::read_to_string(&file.path).unwrap();
        assert!(written.contains("c.example"));
        assert!(written.contains("alice:secret"), "credential stored");

        // Edit name, credential and flags on the first upstream.
        let (status, panel) = request(
            &ctx,
            Method::POST,
            "/api/ui/upstreams/npm/0/update?lang=en",
            None,
            "lang=en&name=alpha-renamed&auth=bob%3Anewsecret&ignore_version=false&explicit=true",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{panel}");
        assert!(panel.contains(r#"data-source-name="alpha-renamed""#));
        assert!(!panel.contains("alpha-renamed:secret"));
        let cfg = parse_config(&file.path);
        let alpha = crate::sources::sources_for_config(&cfg, RegistryType::Npm)
            .into_iter()
            .find(|source| source.name == "alpha-renamed")
            .expect("renamed source");
        assert!(!alpha.ignore_version, "ignore_version false submitted");
        assert!(alpha.explicit, "explicit true submitted");
        let written = std::fs::read_to_string(&file.path).unwrap();
        assert!(
            written.contains("bob:newsecret"),
            "new credential stored: {written}"
        );
        assert_eq!(
            written.matches("alice:secret").count(),
            1,
            "the edited upstream's old credential is replaced; gamma keeps its own: {written}"
        );

        // A blank credential in the edit form keeps the stored one.
        let (status, _) = request(
            &ctx,
            Method::POST,
            "/api/ui/upstreams/npm/0/update?lang=en",
            None,
            "lang=en&name=alpha-renamed&auth=&ignore_version=false&explicit=true",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let written = std::fs::read_to_string(&file.path).unwrap();
        assert!(
            written.contains("bob:newsecret"),
            "blank edit keeps credential: {written}"
        );

        // Move local after the first upstream by posting the full names order.
        let (status, panel) = request(
            &ctx,
            Method::POST,
            "/api/ui/upstreams/npm/sources/order",
            None,
            "lang=en&names=alpha-renamed%2Cgamma%2Clocal%2Cbeta",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{panel}");
        assert!(panel.contains("upstream-flash"), "applied banner");
        let positions = source_positions(&panel, &["alpha-renamed", "gamma", "local", "beta"]);
        assert!(
            positions.windows(2).all(|pair| pair[0] < pair[1]),
            "reordered source list: {positions:?}\n{panel}"
        );
        let cfg = parse_config(&file.path);
        assert_eq!(
            cfg.npm.source_order.as_deref(),
            Some(
                [
                    "alpha-renamed".to_string(),
                    "gamma".to_string(),
                    "local".to_string(),
                    "beta".to_string()
                ]
                .as_slice()
            ),
            "source_order written"
        );
        let local_modal = modal_slice(&panel, "upstream-edit-modal-npm-local");
        assert!(
            local_modal.contains(r#"name="names" value="alpha-renamed,gamma,beta,local""#),
            "modal move buttons carry the complete names list: {local_modal}"
        );

        // Delete the added upstream (index 2, written order alpha/gamma/beta).
        let (status, panel) = request(
            &ctx,
            Method::POST,
            "/api/ui/upstreams/npm/2/delete?lang=en",
            None,
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{panel}");
        assert!(!panel.contains(r#"data-source-name="gamma""#));
        assert!(panel.contains(r#"data-source-name="local""#));
        let cfg = parse_config(&file.path);
        assert_eq!(cfg.npm.proxies.len(), 2, "gamma removed from config");

        // Add a package_sources rule with local plus a named source.
        let (status, panel) = request(
            &ctx,
            Method::POST,
            "/api/ui/upstreams/npm/rules",
            None,
            "lang=en&pattern=acme%2F*&sources=local&sources=alpha-renamed",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{panel}");
        assert!(panel.contains(r#"data-rule-index="0""#));
        assert!(panel.contains("acme/*"), "rule pattern shown");
        assert!(panel.contains("local, alpha-renamed"), "rule sources shown");
        let rule = rule_row(&panel, 0);
        assert!(
            rule.contains("flex items-center justify-between gap-2 px-3 py-1.5"),
            "rule row is compact single-line: {rule}"
        );
        assert!(rule.contains("truncate"), "rule row truncates: {rule}");
        assert_eq!(
            rule.matches("<button").count(),
            1,
            "rule row has only the edit button: {rule}"
        );
        assert!(rule.contains(">Edit</button>"));
        assert!(
            !rule.contains("<form"),
            "rule row has no inline form: {rule}"
        );
        assert!(
            !rule.contains("/delete"),
            "rule delete is in the modal: {rule}"
        );
        let rule_modal = modal_slice(&panel, "upstream-rule-edit-modal-npm-0");
        assert!(
            rule_modal.contains(
                "upstream-modal hidden fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4"
            ),
            "rule edit modal is a hidden overlay: {rule_modal}"
        );
        assert!(rule_modal.contains(r#"name="pattern" value="acme/*""#));
        assert!(rule_modal.contains(r#"name="sources" value="local" checked"#));
        assert!(rule_modal.contains(r#"name="sources" value="alpha-renamed" checked"#));
        assert!(rule_modal.contains(r#"name="sources" value="beta""#));
        assert!(!rule_modal.contains(r#"name="sources" value="beta" checked"#));
        assert!(rule_modal.contains("/api/ui/upstreams/npm/rules/0/update"));
        assert!(rule_modal.contains("/api/ui/upstreams/npm/rules/0/delete"));
        assert!(rule_modal.contains("Delete"));
        assert!(rule_modal.contains("Save"));
        assert!(rule_modal.contains("Cancel"));
        assert!(rule_modal.contains("Edit package rule"));
        assert!(panel.contains(r#"data-open-modal="upstream-rule-add-modal-npm""#));
        let cfg = parse_config(&file.path);
        assert_eq!(cfg.npm.package_sources.len(), 1);
        assert_eq!(cfg.npm.package_sources[0].pattern, "acme/*");
        assert_eq!(
            cfg.npm.package_sources[0].sources,
            vec!["local".to_string(), "alpha-renamed".to_string()]
        );

        // Edit the rule through the new update endpoint.
        let (status, panel) = request(
            &ctx,
            Method::POST,
            "/api/ui/upstreams/npm/rules/0/update",
            None,
            "lang=en&pattern=other%2F*&sources=alpha-renamed&sources=local",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{panel}");
        assert!(panel.contains("other/*"), "updated pattern shown");
        assert!(
            panel.contains("alpha-renamed, local"),
            "updated sources shown"
        );
        let cfg = parse_config(&file.path);
        assert_eq!(cfg.npm.package_sources.len(), 1);
        assert_eq!(cfg.npm.package_sources[0].pattern, "other/*");
        assert_eq!(
            cfg.npm.package_sources[0].sources,
            vec!["alpha-renamed".to_string(), "local".to_string()]
        );
        let rule_modal = modal_slice(&panel, "upstream-rule-edit-modal-npm-0");
        assert!(rule_modal.contains(r#"name="pattern" value="other/*""#));
        assert!(rule_modal.contains(r#"name="sources" value="alpha-renamed" checked"#));
        assert!(rule_modal.contains(r#"name="sources" value="local" checked"#));

        let (status, panel) = request(
            &ctx,
            Method::POST,
            "/api/ui/upstreams/npm/rules/0/delete?lang=en",
            None,
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{panel}");
        assert!(!panel.contains(r#"data-rule-index="0""#));
        assert!(
            panel.contains("Add rule"),
            "rule add button stays available"
        );
        let cfg = parse_config(&file.path);
        assert!(cfg.npm.package_sources.is_empty(), "rule deleted");
    }

    #[tokio::test]
    async fn upstream_panel_handles_rpm_repository_groups() {
        let _lock = crate::test_env::env_lock();
        let file = config_file("[rpm]\n[rpm.proxies]\nfedora = \"https://a.example/fedora\"\n");
        let _env = EnvGuard::install("NORA_CONFIG_PATH", file.path.to_str().unwrap());
        let ctx = create_test_context_with_config(|_| {});
        let (status, panel) = get(&ctx, "/api/ui/upstreams/rpm?lang=en").await;
        assert_eq!(status, StatusCode::OK, "{panel}");
        assert!(panel.contains("fedora"), "group heading");
        assert!(panel.contains("https://a.example/fedora"));
        let row = source_row(&panel, "a.example");
        assert!(
            row.contains("flex items-center justify-between gap-2 px-3 py-1.5"),
            "group row is compact single-line: {row}"
        );
        assert!(row.contains("truncate"));
        assert_eq!(
            row.matches("<button").count(),
            1,
            "group row has only the edit button: {row}"
        );
        assert!(row.contains(">Edit</button>"));
        assert!(!row.contains("<form"), "no inline form in group row: {row}");
        assert!(!row.contains("/order") && !row.contains("/delete") && !row.contains("/update"));
        let edit_modal = modal_slice(&panel, "upstream-edit-modal-rpm-g0-0");
        assert!(
            edit_modal.contains(
                "upstream-modal hidden fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4"
            ),
            "group edit modal is a hidden overlay: {edit_modal}"
        );
        assert!(edit_modal.contains("/api/ui/upstreams/rpm/0/update?group=fedora"));
        assert!(edit_modal.contains("/api/ui/upstreams/rpm/0/delete?group=fedora"));
        assert!(edit_modal.contains("/api/ui/upstreams/rpm/order?group=fedora"));
        assert!(edit_modal.contains("Move up"));
        assert!(edit_modal.contains("Move down"));
        assert!(edit_modal.contains("Delete"));
        assert!(
            panel.contains(r#"data-open-modal="upstream-add-modal-rpm-g0""#),
            "per-group add button opens its modal: {panel}"
        );
        let add_modal = modal_slice(&panel, "upstream-add-modal-rpm-g0");
        assert!(
            add_modal.contains(r#"<input type="hidden" name="group" value="fedora">"#),
            "group add modal carries the hidden group field: {add_modal}"
        );
        assert!(add_modal.contains(r#"name="url""#));
        assert!(!add_modal.contains(r#"id="field-group""#));
        assert!(add_modal.contains("Add source"));
        assert!(add_modal.contains("Add Source"));
        assert!(
            !panel.contains("Package source rules"),
            "rpm has no package rules section"
        );
        assert!(
            !panel.contains(r#"name="sources""#),
            "rpm has no rule source picker"
        );

        let (status, panel) = request(
            &ctx,
            Method::POST,
            "/api/ui/upstreams/rpm",
            None,
            "lang=en&group=fedora&url=https%3A%2F%2Fb.example%2Ffedora&name=extra&ignore_version=true&explicit=true",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{panel}");
        assert!(panel.contains("fedora"), "group heading");
        assert!(
            panel.contains(r#"data-source-name="extra""#),
            "new entry shown"
        );
        assert!(panel.contains("b.example"), "new entry URL shown");
        assert!(panel.contains("Ignore version comparison"));
        assert!(panel.contains("Use only when named in a rule"));
        let written = std::fs::read_to_string(&file.path).unwrap();
        assert!(
            written.contains("b.example"),
            "new entry written: {written}"
        );

        let (status, panel) = request(
            &ctx,
            Method::POST,
            "/api/ui/upstreams/rpm/order",
            None,
            "lang=en&group=fedora&order=1,0",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{panel}");
        let positions = source_positions(&panel, &["extra", "a.example"]);
        assert!(
            positions[0] < positions[1],
            "group reordered: {positions:?}\n{panel}"
        );
        let written = std::fs::read_to_string(&file.path).unwrap();
        let b_at = written.find("b.example").expect("b present");
        let a_at = written.find("a.example").expect("a present");
        assert!(b_at < a_at, "group reordered in file: {written}");

        let (status, panel) = request(
            &ctx,
            Method::POST,
            "/api/ui/upstreams/rpm/0/update?group=fedora&lang=en",
            None,
            "lang=en&name=renamed&ignore_version=false&explicit=true",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{panel}");
        assert!(panel.contains(r#"data-source-name="renamed""#));
        let written = std::fs::read_to_string(&file.path).unwrap();
        assert!(written.contains("renamed"), "edited in file: {written}");

        let (status, panel) = request(
            &ctx,
            Method::POST,
            "/api/ui/upstreams/rpm/0/delete?group=fedora&lang=en",
            None,
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{panel}");
        let written = std::fs::read_to_string(&file.path).unwrap();
        assert!(
            !written.contains("b.example"),
            "deleted from group: {written}"
        );
    }

    #[tokio::test]
    async fn upstream_panel_creates_new_deb_rpm_apk_and_openwrt_repositories() {
        let _lock = crate::test_env::env_lock();
        let file = config_file(
            "[rpm]\n[rpm.proxies]\nfedora = \"https://rpm.example/fedora\"\n\
             [deb]\n[deb.proxies]\ndebian = \"https://deb.example/debian\"\n\
             [apk]\n[apk.proxies]\nalpine = \"https://apk.example/alpine\"\n\
             [openwrt]\n[openwrt.proxies]\nopenwrt = \"https://openwrt.example/openwrt\"\n",
        );
        let _env = EnvGuard::install("NORA_CONFIG_PATH", file.path.to_str().unwrap());
        let ctx = create_test_context_with_config(|_| {});
        let cases = [
            (
                "rpm",
                "fedora",
                "ubuntu",
                "https%3A%2F%2Fubuntu.example%2Frpm",
                "https://ubuntu.example/rpm",
                "https%3A%2F%2Fmirror.example%2Frpm",
                "https://mirror.example/rpm",
            ),
            (
                "deb",
                "debian",
                "ubuntu",
                "https%3A%2F%2Fubuntu.example%2Fdeb",
                "https://ubuntu.example/deb",
                "https%3A%2F%2Fmirror.example%2Fdeb",
                "https://mirror.example/deb",
            ),
            (
                "apk",
                "alpine",
                "ubuntu",
                "https%3A%2F%2Fubuntu.example%2Fapk",
                "https://ubuntu.example/apk",
                "https%3A%2F%2Fmirror.example%2Fapk",
                "https://mirror.example/apk",
            ),
            (
                "openwrt",
                "openwrt",
                "ubuntu",
                "https%3A%2F%2Fubuntu.example%2Fopenwrt",
                "https://ubuntu.example/openwrt",
                "https%3A%2F%2Fmirror.example%2Fopenwrt",
                "https://mirror.example/openwrt",
            ),
        ];
        for (format, existing_repo, new_repo, encoded_url, url, encoded_source_url, source_url) in
            cases
        {
            let (status, panel) = get(&ctx, &format!("/api/ui/upstreams/{format}?lang=en")).await;
            assert_eq!(status, StatusCode::OK, "{panel}");
            let repo_button = format!(r#"data-open-modal="upstream-add-repo-modal-{format}""#);
            assert!(
                panel.contains(&repo_button),
                "{format}: missing Add Repository button: {panel}"
            );
            let repo_modal = modal_slice(&panel, &format!("upstream-add-repo-modal-{format}"));
            assert!(repo_modal.contains("Add repository"));
            assert!(repo_modal.contains("Add Repository"));
            assert!(
                repo_modal.contains(
                    r#"<input type="text" id="field-group" name="group" value="" placeholder="Repository name" required"#
                ),
                "{format}: repository modal group must be required: {repo_modal}"
            );
            assert!(repo_modal.contains(">Repository</label>"));
            for field in [
                r#"name="url""#,
                r#"name="auth""#,
                r#"name="name""#,
                r#"name="ignore_version""#,
                r#"name="explicit""#,
            ] {
                assert!(
                    repo_modal.contains(field),
                    "{format}: repository modal missing {field}: {repo_modal}"
                );
            }
            assert!(
                !repo_modal.contains(r#"type="hidden" name="group""#),
                "{format}: repository modal must not hide group"
            );
            assert!(repo_modal.contains(&format!("/api/ui/upstreams/{format}")));
            let add_source_modal = modal_slice(&panel, &format!("upstream-add-modal-{format}-g0"));
            assert!(add_source_modal.contains("Add source"));
            assert!(add_source_modal.contains("Add Source"));
            assert!(add_source_modal.contains(&format!(
                r#"<input type="hidden" name="group" value="{existing_repo}">"#
            )));
            assert!(!add_source_modal.contains(r#"id="field-group""#));
            assert!(add_source_modal.contains(r#"name="url""#));

            let (status, panel) = request(
                &ctx,
                Method::POST,
                &format!("/api/ui/upstreams/{format}"),
                None,
                &format!("lang=en&group={new_repo}&url={encoded_url}&name={new_repo}-official"),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{panel}");
            assert!(
                panel.contains(&format!(r#"data-repo-name="{new_repo}""#)),
                "{format}: new repository group missing: {panel}"
            );
            let group = repo_group_slice(&panel, new_repo);
            assert!(group.contains(&format!(r#"data-source-name="{new_repo}-official""#)));
            assert!(group.contains(url));
            assert!(group.contains("Add Source"));

            let second_url = format!("{encoded_url}2");
            let second_plain = format!("{url}2");
            let (status, panel) = request(
                &ctx,
                Method::POST,
                &format!("/api/ui/upstreams/{format}"),
                None,
                &format!("lang=en&group=kubernetes&url={second_url}&name=kubernetes-official"),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{panel}");
            assert!(panel.contains(r#"data-repo-name="kubernetes""#));
            assert!(panel.contains(&second_plain));

            let (status, panel) = request(
                &ctx,
                Method::POST,
                &format!("/api/ui/upstreams/{format}"),
                None,
                &format!(
                    "lang=en&group={new_repo}&url={encoded_source_url}&name={new_repo}-mirror"
                ),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{panel}");
            let group = repo_group_slice(&panel, new_repo);
            assert!(group.contains(&format!(r#"data-source-name="{new_repo}-official""#)));
            assert!(group.contains(&format!(r#"data-source-name="{new_repo}-mirror""#)));
            assert!(group.contains(source_url));
            assert!(
                panel.contains(&format!(
                    r#"<input type="hidden" name="group" value="{new_repo}">"#
                )),
                "{format}: per-group add source modal hides the new repository name: {panel}"
            );
            let cfg = parse_config(&file.path);
            match format {
                "rpm" => {
                    assert_eq!(cfg.rpm.proxies["fedora"].entries().len(), 1);
                    assert_eq!(
                        cfg.rpm
                            .proxies
                            .get(new_repo)
                            .expect("new rpm repository")
                            .entries()
                            .len(),
                        2
                    );
                    assert!(cfg.rpm.proxies.contains_key("kubernetes"));
                }
                "deb" => {
                    assert_eq!(cfg.deb.proxies["debian"].entries().len(), 1);
                    assert_eq!(
                        cfg.deb
                            .proxies
                            .get(new_repo)
                            .expect("new deb repository")
                            .entries()
                            .len(),
                        2
                    );
                    assert!(cfg.deb.proxies.contains_key("kubernetes"));
                }
                "apk" => {
                    assert_eq!(cfg.apk.proxies["alpine"].entries().len(), 1);
                    assert_eq!(
                        cfg.apk
                            .proxies
                            .get(new_repo)
                            .expect("new apk repository")
                            .entries()
                            .len(),
                        2
                    );
                    assert!(cfg.apk.proxies.contains_key("kubernetes"));
                }
                "openwrt" => {
                    assert_eq!(cfg.openwrt.proxies["openwrt"].entries().len(), 1);
                    assert_eq!(
                        cfg.openwrt
                            .proxies
                            .get(new_repo)
                            .expect("new openwrt repository")
                            .entries()
                            .len(),
                        2
                    );
                    assert!(cfg.openwrt.proxies.contains_key("kubernetes"));
                }
                _ => unreachable!(),
            }
        }
    }

    #[tokio::test]
    async fn upstream_panel_groups_docker_sources_by_prefix() {
        let _lock = crate::test_env::env_lock();
        let file = config_file(
            "[docker]\nupstreams = [\n\
             { url = \"https://k8s.example/\", prefix = \"k8s\", name = \"k8s-official\" },\n\
             { url = \"https://daocloud.example/\", name = \"daocloud\" },\n\
             { url = \"https://official.example/\", name = \"official\" },\n\
             ]\n",
        );
        let _env = EnvGuard::install("NORA_CONFIG_PATH", file.path.to_str().unwrap());
        let ctx = create_test_context_with_config(|_| {});
        let (status, panel) = get(&ctx, "/api/ui/upstreams/docker?lang=en").await;
        assert_eq!(status, StatusCode::OK, "{panel}");

        assert!(
            panel.contains(r#"data-open-modal="upstream-add-repo-modal-docker""#),
            "top Add Repository button: {panel}"
        );
        assert!(panel.contains("Add Repository"));
        let repo_modal = modal_slice(&panel, "upstream-add-repo-modal-docker");
        assert!(repo_modal.contains("Add repository"));
        assert!(repo_modal.contains("Add Repository"));
        assert!(repo_modal.contains(">Repository name</label>"));
        assert!(
            repo_modal.contains(
                r#"<input type="text" id="field-prefix" name="prefix" value="" required"#
            ),
            "prefix must be required in the Add Repository modal: {repo_modal}"
        );
        assert!(
            !repo_modal.contains(r#"type="hidden" name="prefix""#),
            "Add Repository modal has no hidden prefix: {repo_modal}"
        );
        for field in [
            r#"name="url""#,
            r#"name="auth""#,
            r#"name="name""#,
            r#"name="ignore_version""#,
            r#"name="explicit""#,
            r#"name="namespace""#,
            r#"name="namespaces""#,
            r#"name="metadata_ttl""#,
        ] {
            assert!(
                repo_modal.contains(field),
                "docker repository modal missing {field}: {repo_modal}"
            );
        }
        assert!(repo_modal.contains("/api/ui/upstreams/docker"));

        let default_group = repo_group_slice(&panel, "");
        assert!(default_group.contains("Docker Hub"));
        assert!(default_group.contains("fallback chain"));
        for source in ["local", "daocloud", "official"] {
            assert!(
                default_group.contains(&format!(r#"data-source-name="{source}""#)),
                "default docker repository missing {source}: {default_group}"
            );
        }
        assert!(
            !default_group.contains(r#"data-source-name="k8s-official""#),
            "prefixed source must not be in the default repository: {default_group}"
        );
        assert!(default_group.contains(r#"data-open-modal="upstream-add-modal-docker-g0""#));
        assert!(default_group.contains("Add Source"));

        let k8s_group = repo_group_slice(&panel, "k8s");
        assert!(k8s_group.contains(">k8s</h3>"));
        assert!(k8s_group.contains(r#"data-source-name="k8s-official""#));
        assert!(!k8s_group.contains(r#"data-source-name="daocloud""#));
        assert!(!k8s_group.contains(r#"data-source-name="local""#));
        assert!(k8s_group.contains(r#"data-open-modal="upstream-add-modal-docker-g1""#));
        assert!(k8s_group.contains("Add Source"));

        for name in ["local", "daocloud", "official", "k8s-official"] {
            let row = source_row(&panel, name);
            assert!(
                row.contains("flex items-center justify-between gap-2 px-3 py-1.5"),
                "docker row {name} is compact single-line: {row}"
            );
            assert_eq!(
                row.matches("<button").count(),
                1,
                "docker row {name} has only the edit button: {row}"
            );
            assert!(row.contains(">Edit</button>"));
            assert!(
                !row.contains("<form"),
                "docker row {name} has no inline form"
            );
        }

        let default_modal = modal_slice(&panel, "upstream-add-modal-docker-g0");
        assert!(default_modal.contains("Add source"));
        assert!(default_modal.contains("Add Source"));
        assert!(default_modal.contains(r#"<input type="hidden" name="prefix" value="">"#));
        assert!(!default_modal.contains(r#"id="field-prefix""#));
        assert!(default_modal.contains("/api/ui/upstreams/docker"));
        for field in [
            r#"name="url""#,
            r#"name="auth""#,
            r#"name="name""#,
            r#"name="ignore_version""#,
            r#"name="explicit""#,
            r#"name="namespace""#,
            r#"name="namespaces""#,
            r#"name="metadata_ttl""#,
        ] {
            assert!(
                default_modal.contains(field),
                "default repository add source modal missing {field}: {default_modal}"
            );
        }

        let k8s_modal = modal_slice(&panel, "upstream-add-modal-docker-g1");
        assert!(k8s_modal.contains("Add source"));
        assert!(k8s_modal.contains("Add Source"));
        assert!(k8s_modal.contains(r#"<input type="hidden" name="prefix" value="k8s">"#));
        assert!(!k8s_modal.contains(r#"id="field-prefix""#));

        let local_modal = modal_slice(&panel, "upstream-edit-modal-docker-local");
        assert!(local_modal.contains("/api/ui/upstreams/docker/sources/order"));
        assert!(
            local_modal.contains(r#"name="names" value="daocloud,k8s-official,local,official""#),
            "local move down swaps only its group neighbour in the full order: {local_modal}"
        );
        assert!(local_modal.contains("Move up") && local_modal.contains("Move down"));

        let k8s_edit = modal_slice(&panel, "upstream-edit-modal-docker-0");
        assert!(k8s_edit.contains("/api/ui/upstreams/docker/0/update"));
        assert!(k8s_edit.contains("/api/ui/upstreams/docker/0/delete"));
        assert!(k8s_edit.contains("/api/ui/upstreams/docker/sources/order"));
        assert!(
            k8s_edit.contains(r#"name="names" value="local,k8s-official,daocloud,official""#),
            "single-source group keeps the full source order: {k8s_edit}"
        );

        let (status, panel) = request(
            &ctx,
            Method::POST,
            "/api/ui/upstreams/docker/sources/order",
            None,
            "lang=en&names=daocloud%2Ck8s-official%2Clocal%2Cofficial",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{panel}");
        let cfg = parse_config(&file.path);
        assert_eq!(
            cfg.docker.source_order.as_deref(),
            Some(
                [
                    "daocloud".to_string(),
                    "k8s-official".to_string(),
                    "local".to_string(),
                    "official".to_string()
                ]
                .as_slice()
            ),
            "group move writes the complete source order"
        );
        assert!(
            panel.contains(r#"data-repo-name="k8s""#),
            "k8s repository survives a default-repository move: {panel}"
        );
    }

    #[tokio::test]
    async fn upstream_panel_adds_docker_repository_and_prefix_sources() {
        let _lock = crate::test_env::env_lock();
        let file = config_file("[server]\nport = 4000\n");
        let _env = EnvGuard::install("NORA_CONFIG_PATH", file.path.to_str().unwrap());
        let ctx = create_test_context_with_config(|_| {});

        let (status, panel) = request(
            &ctx,
            Method::POST,
            "/api/ui/upstreams/docker",
            None,
            "lang=en&prefix=quay&url=https%3A%2F%2Fquay.example%2F&name=quay-official&metadata_ttl=120",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{panel}");
        let quay_group = repo_group_slice(&panel, "quay");
        assert!(quay_group.contains(r#"data-source-name="quay-official""#));
        assert!(quay_group.contains("https://quay.example/"));

        let (status, panel) = request(
            &ctx,
            Method::POST,
            "/api/ui/upstreams/docker",
            None,
            "lang=en&prefix=quay&url=https%3A%2F%2Fquay-mirror.example%2F&name=quay-mirror",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{panel}");
        let quay_group = repo_group_slice(&panel, "quay");
        assert!(quay_group.contains(r#"data-source-name="quay-official""#));
        assert!(quay_group.contains(r#"data-source-name="quay-mirror""#));
        let default_group = repo_group_slice(&panel, "");
        assert!(default_group.contains(r#"data-source-name="local""#));
        assert!(!default_group.contains(r#"data-source-name="quay-official""#));
        let quay_modal = modal_slice(&panel, "upstream-add-modal-docker-g1");
        assert!(quay_modal.contains(r#"<input type="hidden" name="prefix" value="quay">"#));
        assert!(!quay_modal.contains(r#"id="field-prefix""#));
        let cfg = parse_config(&file.path);
        let prefixes: Vec<Option<String>> = cfg
            .docker
            .upstreams
            .iter()
            .map(|upstream| upstream.prefix.clone())
            .collect();
        assert_eq!(
            prefixes,
            vec![Some("quay".to_string()), Some("quay".to_string())],
            "both sources share the quay repository prefix"
        );
    }

    #[tokio::test]
    async fn upstream_panel_is_read_only_when_env_overrides_the_list() {
        let _lock = crate::test_env::env_lock();
        let file = config_file("[server]\nport = 4000\n");
        let _config_env = EnvGuard::install("NORA_CONFIG_PATH", file.path.to_str().unwrap());
        let _proxy_env = EnvGuard::install("NORA_DOCKER_PROXIES", "https://env.example.com");
        let ctx = create_test_context_with_config(|_| {});
        let (status, panel) = get(&ctx, "/api/ui/upstreams/docker?lang=en").await;
        assert_eq!(status, StatusCode::OK, "{panel}");
        assert!(panel.contains("NORA_DOCKER_PROXIES"), "env named");
        assert!(panel.contains("upstream-env-override"), "override note");
        assert!(
            !panel.contains(r#"name="url""#),
            "no add form when read-only"
        );
        assert!(
            !panel.contains("/delete"),
            "no delete control when read-only"
        );
        assert!(!panel.contains("/update"), "no edit control when read-only");
        assert!(
            !panel.contains("/sources/order"),
            "no reorder control when read-only"
        );
        assert!(
            !panel.contains("<form") && !panel.contains("<button"),
            "no forms or buttons when read-only: {panel}"
        );
        assert!(
            !panel.contains("data-upstream-modal"),
            "no modals when read-only"
        );
        let (status, panel) = request(
            &ctx,
            Method::POST,
            "/api/ui/upstreams/docker",
            None,
            "lang=en&url=https%3A%2F%2Fnew.example.com",
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{panel}");
        assert!(panel.contains("NORA_DOCKER_PROXIES"), "error names env");
    }

    #[tokio::test]
    async fn settings_and_upstream_texts_exist_in_all_languages() {
        let _lock = crate::test_env::env_lock();
        let file = config_file("[server]\nport = 4000\n");
        let _env = EnvGuard::install("NORA_CONFIG_PATH", file.path.to_str().unwrap());
        let ctx = create_test_context_with_config(|_| {});
        let checks = [
            (
                "en",
                "Settings",
                "Restart required",
                "Applies on SIGHUP",
                "Read-only",
                "Add Repository",
                "Upstream sources",
                "Local hosting",
                "Package source rules",
                "Add rule",
                "Local hosting",
                "Ignore version comparison",
                "Use only when named in a rule",
                "Edit",
                "Save",
                "Cancel",
                "Order by sources",
            ),
            (
                "ru",
                "Настройки",
                "Требуется перезапуск",
                "Применяется по SIGHUP",
                "Только чтение",
                "Добавить репозиторий",
                "Источники upstream",
                "Локальное хранилище",
                "Правила источников пакетов",
                "Добавить правило",
                "Локальное хранилище",
                "Игнорировать сравнение версий",
                "Использовать только при указании в правиле",
                "Редактировать",
                "Сохранить",
                "Отмена",
                "Сортировка по источникам",
            ),
            (
                "zh",
                "全局设置",
                "需重启",
                "SIGHUP 生效",
                "只读",
                "添加仓库",
                "上游源",
                "本地托管",
                "包源规则",
                "添加规则",
                "本地托管",
                "忽略版本比较",
                "仅被规则点名时使用",
                "编辑",
                "保存",
                "取消",
                "按源排序",
            ),
        ];
        for (
            lang,
            title,
            restart,
            sighup,
            readonly,
            add,
            panel_title,
            local_label,
            rules_title,
            add_rule,
            tr_local,
            tr_ignore,
            tr_explicit,
            tr_edit,
            tr_save,
            tr_cancel,
            tr_order,
        ) in checks
        {
            let (status, settings) = get(&ctx, &format!("/ui/settings?lang={lang}")).await;
            assert_eq!(status, StatusCode::OK, "{lang}");
            assert!(settings.contains(title), "{lang}: title {title}");
            assert!(settings.contains(restart), "{lang}: restart marker");
            assert!(settings.contains(sighup), "{lang}: sighup marker");
            assert!(settings.contains(readonly), "{lang}: readonly marker");
            let (status, page) = get(&ctx, &format!("/ui/docker?lang={lang}")).await;
            assert_eq!(status, StatusCode::OK, "{lang}");
            assert!(page.contains(add), "{lang}: add repository button");
            assert!(
                page.contains(local_label),
                "{lang}: local label on format page"
            );
            let (status, panel) = get(&ctx, &format!("/api/ui/upstreams/npm?lang={lang}")).await;
            assert_eq!(status, StatusCode::OK, "{lang}");
            assert!(panel.contains(panel_title), "{lang}: panel title");
            assert!(panel.contains(restart), "{lang}: panel restart marker");
            assert!(panel.contains(local_label), "{lang}: panel local label");
            assert!(panel.contains(rules_title), "{lang}: rules title");
            assert!(panel.contains(add_rule), "{lang}: add rule button");
            let parsed = match lang {
                "ru" => Lang::Ru,
                "zh" => Lang::Zh,
                _ => Lang::En,
            };
            let t = get_translations(parsed);
            assert!(
                page.contains(t.add_source),
                "{lang}: add source button on docker page"
            );
            assert!(
                page.contains(t.upstream_docker_default_title),
                "{lang}: docker default repository title"
            );
            assert!(
                page.contains(t.upstream_docker_default_hint),
                "{lang}: docker default repository hint"
            );
            assert!(
                panel.contains(t.upstream_edit_title),
                "{lang}: edit modal title"
            );
            assert!(
                panel.contains(t.upstream_add_title),
                "{lang}: add modal title"
            );
            assert!(
                panel.contains(t.upstream_rule_add_title),
                "{lang}: rule add modal title"
            );
            assert_eq!(t.upstream_local, tr_local, "{lang}: local translation");
            assert_eq!(
                t.upstream_ignore_version, tr_ignore,
                "{lang}: ignore_version translation"
            );
            assert_eq!(
                t.upstream_explicit, tr_explicit,
                "{lang}: explicit translation"
            );
            assert_eq!(t.upstream_edit, tr_edit, "{lang}: edit translation");
            assert_eq!(t.upstream_save, tr_save, "{lang}: save translation");
            assert_eq!(t.upstream_cancel, tr_cancel, "{lang}: cancel translation");
            assert_eq!(
                t.upstream_order_sources, tr_order,
                "{lang}: order sources translation"
            );
        }
        let modal_texts = [
            (
                Lang::En,
                "Edit upstream source",
                "Add upstream source",
                "Edit package rule",
                "Add package rule",
                "Close",
            ),
            (
                Lang::Ru,
                "Редактировать источник upstream",
                "Добавить источник upstream",
                "Редактировать правило источников пакетов",
                "Добавить правило источников пакетов",
                "Закрыть",
            ),
            (
                Lang::Zh,
                "编辑上游源",
                "添加上游源",
                "编辑包源规则",
                "添加包源规则",
                "关闭",
            ),
        ];
        for (lang, edit_title, add_title, rule_edit_title, rule_add_title, close) in modal_texts {
            let t = get_translations(lang);
            assert_eq!(t.upstream_edit_title, edit_title, "{lang:?}: edit title");
            assert_eq!(t.upstream_add_title, add_title, "{lang:?}: add title");
            assert_eq!(
                t.upstream_rule_edit_title, rule_edit_title,
                "{lang:?}: rule edit title"
            );
            assert_eq!(
                t.upstream_rule_add_title, rule_add_title,
                "{lang:?}: rule add title"
            );
            assert_eq!(t.upstream_close, close, "{lang:?}: close label");
        }
    }

    #[test]
    fn repository_and_source_labels_exist_in_all_languages() {
        let expectations = [
            (
                Lang::En,
                "Add Repository",
                "Add repository",
                "Repository name",
                "Add Source",
                "Add source",
                "Docker Hub",
                "fallback chain",
            ),
            (
                Lang::Ru,
                "Добавить репозиторий",
                "Добавить репозиторий",
                "Имя репозитория",
                "Добавить источник",
                "Добавить источник",
                "Docker Hub",
                "резервная цепочка",
            ),
            (
                Lang::Zh,
                "添加仓库",
                "添加仓库",
                "仓库名",
                "添加源",
                "添加源",
                "Docker Hub",
                "默认仓库",
            ),
        ];
        for (
            lang,
            add_repository,
            add_repository_title,
            repository_name,
            add_source,
            add_source_title,
            docker_default_title,
            docker_default_hint,
        ) in expectations
        {
            let t = get_translations(lang);
            assert_eq!(t.add_repository, add_repository, "{lang:?}: add repository");
            assert_eq!(
                t.upstream_add_repository_title, add_repository_title,
                "{lang:?}: add repository modal title"
            );
            assert_eq!(
                t.upstream_repository_name, repository_name,
                "{lang:?}: repository name label"
            );
            assert_eq!(t.add_source, add_source, "{lang:?}: add source");
            assert_eq!(
                t.upstream_add_source_title, add_source_title,
                "{lang:?}: add source modal title"
            );
            assert_eq!(
                t.upstream_docker_default_title, docker_default_title,
                "{lang:?}: docker default repository title"
            );
            assert!(
                t.upstream_docker_default_hint.contains(docker_default_hint),
                "{lang:?}: docker default repository hint: {}",
                t.upstream_docker_default_hint
            );
        }
    }

    fn make_field(key: &str, kind: FieldKind, value: Value, options: Vec<FieldOption>) -> Field {
        Field {
            key: key.to_string(),
            kind,
            value,
            options,
            env: Vec::new(),
            overridden: false,
            pending_restart: false,
            apply: Apply::Restart,
            read_only: false,
            secret: false,
        }
    }

    #[test]
    fn bool_field_renders_checkbox_before_label_on_same_line() {
        let field = make_field(
            "auth.enabled",
            FieldKind::Bool,
            Value::Bool(false),
            Vec::new(),
        );
        let html = render_field(&field, Lang::En, true);
        let hidden = html
            .find(r#"<input type="hidden" name="auth.enabled" value="false">"#)
            .expect("hidden false input");
        let checkbox = html
            .find(r#"<input type="checkbox" id="field-auth.enabled" name="auth.enabled""#)
            .expect("checkbox input");
        let label = html
            .find(r#"<label for="field-auth.enabled" class="text-sm font-medium text-slate-300">Authentication enabled</label>"#)
            .expect("label");
        assert!(
            hidden < checkbox,
            "hidden false input must precede the checkbox: {html}"
        );
        assert!(
            checkbox < label,
            "checkbox must precede the label text: {html}"
        );
        let row_start = html
            .find(r#"<div class="flex flex-wrap items-center gap-2">"#)
            .expect("inline flex row");
        let row_end = row_start + html[row_start..].find("</div>").expect("row closing tag");
        assert!(
            hidden > row_start && hidden < row_end,
            "hidden false input belongs to the inline row: {html}"
        );
        assert!(
            checkbox > row_start && checkbox < row_end,
            "checkbox belongs to the inline row: {html}"
        );
        assert!(
            label > row_start && label < row_end,
            "label shares the checkbox row: {html}"
        );
        let warning = html.find("lock you out").expect("lockout warning");
        assert!(
            warning > row_end,
            "auth.enabled warning stays on the next line: {html}"
        );

        // Read-only booleans drop the hidden false input and keep the checkbox
        // disabled, still before the label.
        let mut read_only = make_field(
            "auth.enabled",
            FieldKind::Bool,
            Value::Bool(true),
            Vec::new(),
        );
        read_only.read_only = true;
        let html = render_field(&read_only, Lang::En, true);
        assert!(
            !html.contains(r#"type="hidden""#),
            "read-only field has no hidden input: {html}"
        );
        let checkbox = html.find(r#"<input type="checkbox""#).expect("checkbox");
        let disabled = html.find(" disabled").expect("disabled attribute");
        let label = html
            .find(r#"<label for="field-auth.enabled""#)
            .expect("label");
        assert!(
            checkbox < disabled && disabled < label,
            "checkbox stays disabled before label: {html}"
        );
    }

    #[test]
    fn multiselect_formats_wrap_without_overflow() {
        let mut options = vec![FieldOption {
            value: "all".to_string(),
            label: "All formats".to_string(),
        }];
        for rt in RegistryType::all() {
            options.push(FieldOption {
                value: rt.as_str().to_string(),
                label: rt.display_name().to_string(),
            });
        }
        assert_eq!(options.len(), 21, "all formats plus the all option");
        let field = make_field(
            "registries.enable",
            FieldKind::MultiSelect,
            Value::Array(vec![Value::String("docker".to_string())]),
            options,
        );
        let html = render_field(&field, Lang::En, true);
        assert!(
            html.contains(r#"<div class="flex flex-wrap gap-x-4 gap-y-2">"#),
            "options container must wrap: {html}"
        );
        assert_eq!(
            html.matches(
                r#"<label class="inline-flex items-center gap-2 whitespace-nowrap text-sm text-slate-300">"#
            )
            .count(),
            21,
            "every option label stays on one line inside the wrapping row: {html}"
        );
        assert_eq!(html.matches(r#"type="checkbox""#).count(), 21);
        assert!(
            html.contains(r#"<label class="inline-flex items-center gap-2 whitespace-nowrap text-sm text-slate-300"><input type="checkbox" name="registries.enable" value="all""#),
            "checkbox precedes option text: {html}"
        );
        assert!(
            html.contains(r#"value="docker" checked"#),
            "selected format stays checked: {html}"
        );
        assert!(
            html.contains(r#"class="settings-field min-w-0""#),
            "field container can shrink: {html}"
        );
        assert!(
            html.contains(r#"class="text-xs text-slate-500 break-all">registries.enable</code>"#),
            "long keys wrap: {html}"
        );
    }

    #[test]
    fn tailwind_css_contains_required_utilities() {
        let css = include_str!("static/tailwind.css");
        let required = [
            ".flex-wrap",
            ".max-w-xs",
            ".space-y-2",
            ".space-y-3",
            ".space-y-6",
            ".items-end",
            ".justify-end",
            ".list-disc",
            ".list-inside",
            ".text-amber-400",
            ".text-orange-400",
            r".bg-amber-900\/20",
            r".bg-orange-900\/30",
            r".bg-slate-800\/60",
            ".border-amber-700",
            ".border-orange-800",
            r".disabled\:opacity-40",
            r".disabled\:opacity-50",
            ".gap-x-4",
            ".gap-y-2",
            ".whitespace-nowrap",
            ".break-all",
            ".min-w-0",
            ".fixed",
            ".bottom-0",
            ".inset-x-0",
            ".z-50",
            ".translate-y-full",
            ".translate-y-0",
            ".opacity-0",
            ".opacity-100",
            ".transition-transform",
            ".duration-200",
            ".pointer-events-none",
            ".pb-24",
            ".shadow-lg",
            ".max-w-3xl",
            ".text-red-500",
            r".hover\:bg-red-900\/30",
            r".hover\:text-red-400",
            ".text-sky-400",
            r".bg-sky-900\/30",
            ".border-sky-800",
            ".text-cyan-400",
            r".bg-cyan-900\/30",
            ".border-cyan-800",
            ".cursor-pointer",
            r".bg-black\/60",
            r".max-h-\[90vh\]",
            ".overflow-y-auto",
            ".w-full",
            ".max-w-lg",
            ".shrink-0",
            ".flex-1",
            ".truncate",
            ".text-base",
            r".text-\[10px\]",
            ".leading-none",
            r".px-1\.5",
            r".py-1\.5",
            ".pt-3",
            ".mt-3",
            ".space-y-1",
        ];
        for selector in required {
            assert!(css.contains(selector), "tailwind.css is missing {selector}");
        }
    }

    #[test]
    fn storage_field_labels_are_localized_in_all_languages() {
        let specs: [(&str, FieldKind, Value, bool); 9] = [
            (
                "storage.bucket",
                FieldKind::Text,
                Value::String("artifacts".to_string()),
                false,
            ),
            (
                "storage.s3_url",
                FieldKind::Text,
                Value::String("https://s3.example.com".to_string()),
                false,
            ),
            (
                "storage.s3_region",
                FieldKind::Text,
                Value::String("us-east-1".to_string()),
                false,
            ),
            (
                "storage.s3_virtual_hosted",
                FieldKind::Bool,
                Value::Bool(true),
                false,
            ),
            (
                "storage.s3_access_key",
                FieldKind::Text,
                Value::String(String::new()),
                true,
            ),
            (
                "storage.s3_secret_key",
                FieldKind::Text,
                Value::String(String::new()),
                true,
            ),
            (
                "storage.gcs_service_account_path",
                FieldKind::Text,
                Value::String("/etc/nora/gcs.json".to_string()),
                false,
            ),
            (
                "storage.gcs_base_url",
                FieldKind::Text,
                Value::String("https://storage.googleapis.com".to_string()),
                false,
            ),
            (
                "storage.answer_timeout_secs",
                FieldKind::Number,
                Value::from(30_u64),
                false,
            ),
        ];
        let fields: Vec<Field> = specs
            .iter()
            .map(|(key, kind, value, secret)| {
                let mut field = make_field(key, *kind, value.clone(), Vec::new());
                field.secret = *secret;
                field
            })
            .collect();
        let view = SettingsView {
            config_path: Some("/etc/nora/config.toml".to_string()),
            writable: true,
            auth_enabled: true,
            sections: vec![Section {
                id: "storage",
                fields,
            }],
        };
        let expectations: [(Lang, &str, [&str; 9]); 3] = [
            (
                Lang::En,
                "Storage",
                [
                    "Bucket",
                    "S3 endpoint URL",
                    "S3 region",
                    "S3 virtual-hosted-style addressing",
                    "S3 access key (not shown after saving)",
                    "S3 secret key (not shown after saving)",
                    "GCS service account key file path",
                    "GCS endpoint URL",
                    "Storage answer timeout (seconds)",
                ],
            ),
            (
                Lang::Ru,
                "Хранилище",
                [
                    "Бакет",
                    "URL конечной точки S3",
                    "Регион S3",
                    "Виртуальная адресация S3 (virtual-hosted-style)",
                    "Ключ доступа S3 (не отображается после сохранения)",
                    "Секретный ключ S3 (не отображается после сохранения)",
                    "Путь к файлу ключа сервисного аккаунта GCS",
                    "URL конечной точки GCS",
                    "Таймаут ответа хранилища (секунды)",
                ],
            ),
            (
                Lang::Zh,
                "存储",
                [
                    "存储桶",
                    "S3 端点 URL",
                    "S3 区域",
                    "S3 虚拟主机风格寻址",
                    "S3 Access Key（写入后不回显）",
                    "S3 Secret Key（写入后不回显）",
                    "GCS 服务账号密钥文件路径",
                    "GCS 端点 URL",
                    "存储应答超时（秒）",
                ],
            ),
        ];
        for (lang, section_title, labels) in expectations {
            let html = render_settings_content(&view, lang, None, None);
            assert!(
                html.contains(r#"data-section="storage""#),
                "{lang:?}: storage section missing"
            );
            assert!(
                html.contains(&format!(
                    r#"<h2 class="text-lg font-semibold text-slate-200 mb-4">{section_title}</h2>"#
                )),
                "{lang:?}: localized section title missing: {html}"
            );
            for ((key, _, _, secret), label) in specs.iter().zip(labels) {
                let expected = format!(
                    r#"<label for="field-{key}" class="text-sm font-medium text-slate-300">{label}</label>"#
                );
                assert!(
                    html.contains(&expected),
                    "{lang:?}: {key} should render as {label}: {html}"
                );
                let fallback = humanize_key(key);
                assert!(
                    !html.contains(&format!(">{fallback}<")),
                    "{lang:?}: {key} fell back to humanize_key ({fallback})"
                );
                if *secret {
                    assert!(
                        html.contains(&format!(
                            r#"<input type="password" id="field-{key}" name="{key}""#
                        )),
                        "{lang:?}: {key} must stay a password input"
                    );
                }
            }
        }
    }

    fn settings_content_view(writable: bool, config_path: Option<&str>) -> SettingsView {
        SettingsView {
            config_path: config_path.map(str::to_string),
            writable,
            auth_enabled: true,
            sections: vec![Section {
                id: "storage",
                fields: vec![
                    make_field(
                        "storage.path",
                        FieldKind::Text,
                        Value::String("data".to_string()),
                        Vec::new(),
                    ),
                    make_field(
                        "storage.s3_virtual_hosted",
                        FieldKind::Bool,
                        Value::Bool(false),
                        Vec::new(),
                    ),
                ],
            }],
        }
    }

    fn save_bar_markup(html: &str) -> &str {
        let start = html
            .find(r#"<div id="settings-save-bar""#)
            .expect("save bar start");
        let end = html[start..]
            .find("</form>")
            .map(|i| start + i)
            .expect("save bar end");
        &html[start..end]
    }

    #[test]
    fn save_bar_is_hidden_by_default_and_holds_the_only_submit_button() {
        let view = settings_content_view(true, Some("/etc/nora/config.toml"));
        let html = render_settings_content(&view, Lang::En, None, None);
        let bar = save_bar_markup(&html);
        assert!(
            bar.starts_with(
                r#"<div id="settings-save-bar" data-settings-save-bar data-dirty="false" class="fixed bottom-0 inset-x-0 z-50 px-4 pb-4 translate-y-full opacity-0 pointer-events-none transition-transform duration-200">"#
            ),
            "bar must start hidden with a dirty marker: {bar}"
        );
        assert!(
            html.contains(r#"class="space-y-6 pb-24""#),
            "form leaves room for the floating bar"
        );
        assert_eq!(
            html.matches(r#"type="submit""#).count(),
            1,
            "the settings page has exactly one submit button"
        );
        assert!(
            bar.contains(r#"type="submit""#),
            "submit button is inside the save bar"
        );
        assert!(bar.contains(r#"id="settings-save-button""#));
        assert!(bar.contains(">Save</button>"));
        assert!(bar.contains(r#"id="settings-undo-button""#));
        assert!(bar.contains(r#"type="button""#));
        assert!(bar.contains(">Undo</button>"));
        assert!(bar.contains("Unsaved changes"));
        assert!(
            !bar.contains(r#"id="settings-save-button" disabled"#),
            "writable config keeps save enabled: {bar}"
        );
        assert!(
            !html.contains(r#"<div class="flex items-center gap-3">"#),
            "the old inline save button is gone"
        );

        let view = settings_content_view(false, Some("/etc/nora/config.toml"));
        let html = render_settings_content(&view, Lang::En, None, None);
        let bar = save_bar_markup(&html);
        assert!(
            bar.contains(r#"id="settings-save-button" disabled"#),
            "save stays disabled when the config is not writable: {bar}"
        );
        assert!(
            !bar.contains(r#"id="settings-undo-button" disabled"#),
            "undo stays available when saving is disabled: {bar}"
        );
    }

    #[test]
    fn save_bar_labels_follow_language() {
        let view = settings_content_view(true, Some("/etc/nora/config.toml"));
        let expectations = [
            (Lang::En, "Save", "Undo", "Unsaved changes"),
            (
                Lang::Ru,
                "Сохранить",
                "Отменить",
                "Есть несохранённые изменения",
            ),
            (Lang::Zh, "保存", "撤销", "有未保存的修改"),
        ];
        for (lang, save, undo, hint) in expectations {
            let html = render_settings_content(&view, lang, None, None);
            let bar = save_bar_markup(&html);
            assert!(
                bar.contains(&format!(">{save}</button>")),
                "{lang:?}: save label missing: {bar}"
            );
            assert!(
                bar.contains(&format!(">{undo}</button>")),
                "{lang:?}: undo label missing: {bar}"
            );
            assert!(bar.contains(hint), "{lang:?}: unsaved hint missing: {bar}");
            assert!(
                html.contains(&format!(
                    r#"<input type="hidden" name="lang" value="{}">"#,
                    lang.code()
                )),
                "{lang:?}: language input stays in the form"
            );
        }
    }

    #[test]
    fn settings_dirty_script_has_dirty_undo_and_reinit_handlers() {
        let view = settings_content_view(true, Some("/etc/nora/config.toml"));
        let html = render_settings_content(&view, Lang::En, None, None);
        assert!(
            html.contains(CONFIRM_ENABLE_AUTH_SCRIPT),
            "the script is part of the HTMX swap target"
        );
        for needle in [
            "new FormData(form)",
            "window.noraInitSettingsForm",
            "window.noraUpdateSettingsDirty",
            "window.noraUndoSettings",
            "addEventListener('input'",
            "addEventListener('change'",
            "addEventListener('click'",
            "form.reset()",
            "data-settings-save-bar",
            "data-settings-undo",
            "bar.dataset.dirty",
            "translate-y-full",
            "translate-y-0",
            "opacity-0",
            "opacity-100",
            "pointer-events-none",
            "htmx:beforeSwap",
            "window.noraSettingsDirtyBound",
            "window.noraInitSettingsForm();",
        ] {
            assert!(
                CONFIRM_ENABLE_AUTH_SCRIPT.contains(needle),
                "settings script missing {needle}"
            );
        }
    }
}
