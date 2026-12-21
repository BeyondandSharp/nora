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
use crate::upstream_select::UpstreamSelection;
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
    mode: Option<String>,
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

fn admin_error(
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

/// Append the "Add Upstream" control and its empty panel slot to a format page.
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
    let t = get_translations(lang);
    let format_attr = html_escape(format);
    let controls = format!(
        r##"
        <div class="mb-4 flex items-center justify-end">
            <button type="button"
                    hx-get="/api/ui/upstreams/{fmt}?lang={lang}"
                    hx-target="#upstream-panel-{fmt}"
                    hx-swap="outerHTML"
                    class="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white text-sm font-medium rounded-lg transition-colors">
                {label}
            </button>
        </div>
        <div id="upstream-panel-{fmt}"></div>
        <script>
        if (!window.noraHtmlErrorSwap) {{
            window.noraHtmlErrorSwap = true;
            document.body.addEventListener('htmx:beforeSwap', function (evt) {{
                var xhr = evt.detail.xhr;
                if (xhr && xhr.status >= 400 && (xhr.getResponseHeader('content-type') || '').indexOf('text/html') !== -1) {{
                    evt.detail.shouldSwap = true;
                    evt.detail.isError = false;
                }}
            }});
        }}
        </script>
    "##,
        fmt = format_attr,
        lang = lang.code(),
        label = html_escape(t.add_upstream),
    );
    format!("{}{}{}", &html[..insert_at], controls, &html[insert_at..])
}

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

fn error_panel(format: &str, lang: Lang, message: &str, status: StatusCode) -> Response {
    let t = get_translations(lang);
    let html = format!(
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
    );
    (status, Html(html)).into_response()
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

/// POST /api/ui/upstreams/{format}/selection — set the selection mode.
pub(super) async fn upstreams_selection(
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
    let map = pairs_to_map(&pairs);
    let mode = map
        .get("mode")
        .and_then(|v| v.last())
        .cloned()
        .or_else(|| map.get("selection").and_then(|v| v.last()).cloned())
        .or_else(|| query.mode.clone())
        .unwrap_or_default();
    let Some(selection) = UpstreamSelection::parse(&mode) else {
        let msg = get_translations(lang)
            .settings_err_invalid_field
            .replace("{key}", "mode");
        return panel_with_error(&state, rt, lang, &msg, StatusCode::UNPROCESSABLE_ENTITY);
    };
    let result = settings::set_selection(&state, rt, selection).await;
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
        "scopes" => t.settings_label_upstream_scopes,
        "auth_bearer_env" => t.settings_label_upstream_auth_bearer_env,
        "prefix" => t.settings_label_upstream_prefix,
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
    let mut attrs = String::new();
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

fn render_add_form(view: &UpstreamsView, fmt: &str, lang: Lang, t: &Translations) -> String {
    let fields: String = view
        .add_fields
        .iter()
        .map(|field| render_field(field, lang, false))
        .collect();
    format!(
        r##"<div class="mt-4 pt-4 border-t border-slate-700">
            <h3 class="text-sm font-semibold text-slate-300 mb-3">{}</h3>
            <form hx-post="/api/ui/upstreams/{}" hx-target="#upstream-panel-{}" hx-swap="outerHTML" class="space-y-3">
                <input type="hidden" name="lang" value="{}">
                {}
                <button type="submit" class="px-3 py-1.5 bg-blue-600 hover:bg-blue-700 text-white text-sm font-medium rounded-lg transition-colors">{}</button>
            </form>
        </div>"##,
        html_escape(t.upstream_add),
        fmt,
        fmt,
        lang.code(),
        fields,
        html_escape(t.upstream_add)
    )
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
    let _ = write!(
        html,
        r##"<div id="upstream-panel-{fmt}" class="upstream-panel mb-6 bg-[#1e293b] rounded-lg border border-slate-700 p-4 md:p-6" data-format="{fmt}">
            <div class="mb-4 flex flex-wrap items-center justify-between gap-2">
                <h2 class="text-lg font-semibold text-slate-200">{} — {fmt}</h2>
                <span class="flex flex-wrap items-center gap-2">{apply_badge}{pending_badge}</span>
            </div>"##,
        html_escape(t.upstream_panel_title)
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
    if view.selection_overridden {
        let env = view.selection_env.join(", ");
        let note = t.upstream_selection_env_overridden.replace("{env}", &env);
        let _ = write!(
            html,
            r##"<div id="upstream-selection-env-override" role="status" class="mb-4 bg-amber-900/20 border border-amber-700 rounded-lg p-3 text-sm text-amber-400">{}</div>"##,
            html_escape(&note)
        );
    }
    let selection_disabled = view.overridden || view.selection_overridden;
    let disabled_attr = if selection_disabled { " disabled" } else { "" };
    let selected_order = if view.selection == "highest_version" {
        ""
    } else {
        " selected"
    };
    let selected_highest = if view.selection == "highest_version" {
        " selected"
    } else {
        ""
    };
    let save_selection = if selection_disabled {
        String::new()
    } else {
        format!(
            r##"<button type="submit" class="px-3 py-1.5 bg-blue-600 hover:bg-blue-700 text-white text-sm font-medium rounded-lg transition-colors">{}</button>"##,
            html_escape(t.upstream_save_selection)
        )
    };
    let _ = write!(
        html,
        r##"<form hx-post="/api/ui/upstreams/{fmt}/selection" hx-target="#upstream-panel-{fmt}" hx-swap="outerHTML" class="mb-4 flex flex-wrap items-end gap-3">
            <input type="hidden" name="lang" value="{}">
            <div>
                <label class="block text-xs font-medium text-slate-400 mb-1">{}</label>
                <select name="mode"{disabled_attr} class="px-3 py-1.5 bg-slate-800 border border-slate-600 text-slate-200 text-sm rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500">
                    <option value="order"{selected_order}>{}</option>
                    <option value="highest_version"{selected_highest}>{}</option>
                </select>
            </div>
            {save_selection}
        </form>"##,
        lang.code(),
        html_escape(t.upstream_selection),
        html_escape(t.upstream_selection_order),
        html_escape(t.upstream_selection_highest_version)
    );
    if view.groups.is_empty() {
        let _ = write!(
            html,
            r##"<p class="text-sm text-slate-500">{}</p>"##,
            html_escape(t.upstream_no_entries)
        );
    }
    for group in &view.groups {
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
            continue;
        }
        let indices: Vec<usize> = group.entries.iter().map(|entry| entry.index).collect();
        html.push_str(r##"<div class="space-y-2 mb-3">"##);
        for (pos, entry) in group.entries.iter().enumerate() {
            let credential = if entry.auth.is_some() {
                badge(
                    "text-green-400 bg-green-900/30 border-green-800",
                    t.upstream_has_credentials,
                )
            } else {
                badge(
                    "text-slate-400 bg-slate-800 border-slate-600",
                    t.upstream_no_credentials,
                )
            };
            let extra = render_entry_extra(&entry.extra);
            let actions = if view.overridden {
                String::new()
            } else {
                render_entry_actions(
                    view,
                    group.name.as_deref(),
                    &indices,
                    pos,
                    entry.index,
                    lang,
                )
            };
            let _ = write!(
                html,
                r##"<div class="upstream-entry flex flex-col md:flex-row md:items-center md:justify-between gap-2 bg-slate-800/60 border border-slate-700 rounded-lg p-3" data-index="{}">
                    <div class="min-w-0">
                        <div class="font-mono text-sm text-slate-200 break-all">{}</div>
                        <div class="mt-1 flex flex-wrap items-center gap-2">{}{}</div>
                    </div>
                    <div class="flex flex-wrap items-center gap-1">{}</div>
                </div>"##,
                entry.index,
                html_escape(&entry.url),
                credential,
                extra,
                actions
            );
        }
        html.push_str("</div>");
    }
    if !view.overridden {
        html.push_str(&render_add_form(view, &view.format, lang, t));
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
    async fn every_format_page_has_add_upstream_button_except_raw() {
        let _lock = crate::test_env::env_lock();
        let _no_config = no_config_env();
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
            "composer",
            "hf",
            "ansible",
            "cpan",
        ];
        for format in formats {
            let (status, html) = get(&ctx, &format!("/ui/{format}")).await;
            assert_eq!(status, StatusCode::OK, "{format}");
            assert!(
                html.contains("Add Upstream"),
                "{format}: missing Add Upstream button"
            );
            assert!(
                html.contains(&format!(r#"id="upstream-panel-{format}""#)),
                "{format}: missing upstream panel slot"
            );
            assert!(
                html.contains(&format!("/api/ui/upstreams/{format}")),
                "{format}: missing panel endpoint"
            );
        }
        let (status, html) = get(&ctx, "/ui/raw").await;
        assert_eq!(status, StatusCode::OK);
        assert!(!html.contains("Add Upstream"), "raw has no upstream button");
        assert!(!html.contains("upstream-panel-raw"), "raw has no panel");
    }

    #[tokio::test]
    async fn add_upstream_button_is_hidden_from_non_admin() {
        let _lock = crate::test_env::env_lock();
        let _no_config = no_config_env();
        let ctx = create_test_context_with_auth_and_config(&[], |_| {});
        let write_auth = admin_token(&ctx, Role::Write);
        let (status, html) = request(&ctx, Method::GET, "/ui/docker", Some(&write_auth), "").await;
        assert_eq!(status, StatusCode::OK);
        assert!(!html.contains("Add Upstream"), "write token sees no button");
        let admin_auth = admin_token(&ctx, Role::Admin);
        let (status, html) = request(&ctx, Method::GET, "/ui/docker", Some(&admin_auth), "").await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("Add Upstream"), "admin sees the button");
    }

    #[tokio::test]
    async fn invalid_settings_submission_reports_error_and_leaves_file_unchanged() {
        let _lock = crate::test_env::env_lock();
        let file = config_file("[curation]\nmode = \"audit\"\n\n[server]\nport = 4000\n");
        let before = std::fs::read_to_string(&file.path).unwrap();
        let _env = EnvGuard::install("NORA_CONFIG_PATH", file.path.to_str().unwrap());
        let ctx = create_test_context_with_config(|_| {});
        for (lang, expected) in [
            ("en", "Invalid configuration"),
            ("ru", "Некорректная конфигурация"),
            ("zh", "配置无效"),
        ] {
            let body = format!("lang={lang}&curation.mode=bogus");
            let (status, html) = request(&ctx, Method::POST, "/api/ui/settings", None, &body).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{lang}: {html}");
            assert!(html.contains("settings-error"), "{lang}: error banner");
            assert!(
                html.contains(expected),
                "{lang}: expected {expected} in {html}"
            );
            assert!(!html.contains("settings-flash"), "{lang}: no applied flash");
            assert_eq!(
                std::fs::read_to_string(&file.path).unwrap(),
                before,
                "{lang}: file must not change"
            );
        }
    }

    #[tokio::test]
    async fn valid_settings_submission_rewrites_file_and_marks_restart() {
        let _lock = crate::test_env::env_lock();
        let file = config_file("[server]\nport = 4000\n\n[storage]\npath = \"data\"\n");
        let _env = EnvGuard::install("NORA_CONFIG_PATH", file.path.to_str().unwrap());
        let ctx = create_test_context_with_config(|_| {});
        let (status, html) = request(
            &ctx,
            Method::POST,
            "/api/ui/settings",
            None,
            "lang=en&server.public_url=https%3A%2F%2Freg.example.com",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{html}");
        assert!(html.contains("settings-flash"), "applied flash");
        assert!(html.contains("Applied"), "applied word");
        assert!(html.contains("Restart required"), "restart marker");
        assert!(html.contains("Pending restart"), "pending-restart marker");
        assert!(
            html.contains("systemctl restart nora"),
            "restart command shown"
        );
        let written = std::fs::read_to_string(&file.path).unwrap();
        assert!(
            written.contains("https://reg.example.com"),
            "config file rewritten: {written}"
        );
    }

    #[tokio::test]
    async fn upstream_panel_adds_deletes_reorders_and_selects() {
        let _lock = crate::test_env::env_lock();
        let file = config_file(
            "[npm]\nupstream_selection = \"order\"\nproxies = [\"https://a.example/npm\", \"https://b.example/npm\"]\n",
        );
        let _env = EnvGuard::install("NORA_CONFIG_PATH", file.path.to_str().unwrap());
        let ctx = create_test_context_with_config(|_| {});

        let (status, panel) = get(&ctx, "/api/ui/upstreams/npm?lang=en").await;
        assert_eq!(status, StatusCode::OK, "{panel}");
        assert!(panel.contains(r#"name="url""#), "add form has url");
        assert!(panel.contains(r#"name="auth""#), "add form has auth");
        assert!(
            panel.contains(r#"type="password""#),
            "auth is a password input"
        );

        let (status, panel) = request(
            &ctx,
            Method::POST,
            "/api/ui/upstreams/npm/order",
            None,
            "lang=en&order=1,0",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{panel}");
        assert!(panel.contains("upstream-flash"), "applied banner");
        let written = std::fs::read_to_string(&file.path).unwrap();
        let b_at = written.find("b.example").expect("b present");
        let a_at = written.find("a.example").expect("a present");
        assert!(b_at < a_at, "reordered in file: {written}\npanel: {panel}");

        let (status, panel) = request(
            &ctx,
            Method::POST,
            "/api/ui/upstreams/npm/selection",
            None,
            "lang=en&mode=highest_version",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{panel}");
        let written = std::fs::read_to_string(&file.path).unwrap();
        assert!(
            written.contains("highest_version"),
            "selection written: {written}"
        );

        let (status, panel) = request(
            &ctx,
            Method::POST,
            "/api/ui/upstreams/npm",
            None,
            "lang=en&url=https%3A%2F%2Fc.example%2Fnpm&auth=alice%3Asecret",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{panel}");
        assert!(
            panel.contains("Restart required"),
            "restart marker after add"
        );
        assert!(
            panel.contains("Pending restart"),
            "pending restart after add"
        );
        assert!(panel.contains("c.example"), "new upstream shown");
        assert!(!panel.contains("alice:secret"), "credential never echoed");
        let written = std::fs::read_to_string(&file.path).unwrap();
        assert!(written.contains("c.example"), "new upstream written");
        assert!(
            written.contains("alice:secret"),
            "credential stored in config"
        );

        let (status, panel) = request(
            &ctx,
            Method::POST,
            "/api/ui/upstreams/npm/0/delete?lang=en",
            None,
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{panel}");
        let written = std::fs::read_to_string(&file.path).unwrap();
        assert!(
            !written.contains("b.example"),
            "deleted from file: {written}"
        );
    }

    #[tokio::test]
    async fn upstream_panel_reorders_array_of_tables() {
        let _lock = crate::test_env::env_lock();
        let file = config_file(
            "[npm]\nupstream_selection = \"order\"\n\n[[npm.proxies]]\nurl = \"https://a.example/npm\"\n\n[[npm.proxies]]\nurl = \"https://b.example/npm\"\n",
        );
        let _env = EnvGuard::install("NORA_CONFIG_PATH", file.path.to_str().unwrap());
        let ctx = create_test_context_with_config(|_| {});
        let (status, panel) = request(
            &ctx,
            Method::POST,
            "/api/ui/upstreams/npm/order",
            None,
            "lang=en&order=1,0",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{panel}");
        let written = std::fs::read_to_string(&file.path).unwrap();
        let b_at = written.find("b.example").expect("b present");
        let a_at = written.find("a.example").expect("a present");
        assert!(b_at < a_at, "reordered array-of-tables: {written}");
    }

    #[tokio::test]
    async fn upstream_panel_handles_rpm_repository_groups() {
        let _lock = crate::test_env::env_lock();
        let file = config_file("[rpm]\n[rpm.proxies]\nfedora = \"https://a.example/fedora\"\n");
        let _env = EnvGuard::install("NORA_CONFIG_PATH", file.path.to_str().unwrap());
        let ctx = create_test_context_with_config(|_| {});
        let (status, panel) = request(
            &ctx,
            Method::POST,
            "/api/ui/upstreams/rpm",
            None,
            "lang=en&group=fedora&url=https%3A%2F%2Fb.example%2Ffedora",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{panel}");
        assert!(panel.contains("fedora"), "group heading");
        assert!(panel.contains("b.example"), "new entry shown");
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
        let written = std::fs::read_to_string(&file.path).unwrap();
        let b_at = written.find("b.example").expect("b present");
        let a_at = written.find("a.example").expect("a present");
        assert!(b_at < a_at, "group reordered: {written}");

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
                "Add Upstream",
                "Upstream sources",
            ),
            (
                "ru",
                "Настройки",
                "Требуется перезапуск",
                "Применяется по SIGHUP",
                "Только чтение",
                "Добавить upstream",
                "Источники upstream",
            ),
            (
                "zh",
                "全局设置",
                "需重启",
                "SIGHUP 生效",
                "只读",
                "添加上游源",
                "上游源",
            ),
        ];
        for (lang, title, restart, sighup, readonly, add, panel_title) in checks {
            let (status, settings) = get(&ctx, &format!("/ui/settings?lang={lang}")).await;
            assert_eq!(status, StatusCode::OK, "{lang}");
            assert!(settings.contains(title), "{lang}: title {title}");
            assert!(settings.contains(restart), "{lang}: restart marker");
            assert!(settings.contains(sighup), "{lang}: sighup marker");
            assert!(settings.contains(readonly), "{lang}: readonly marker");
            let (status, page) = get(&ctx, &format!("/ui/docker?lang={lang}")).await;
            assert_eq!(status, StatusCode::OK, "{lang}");
            assert!(page.contains(add), "{lang}: add upstream button");
            let (status, panel) = get(&ctx, &format!("/api/ui/upstreams/npm?lang={lang}")).await;
            assert_eq!(status, StatusCode::OK, "{lang}");
            assert!(panel.contains(panel_title), "{lang}: panel title");
            assert!(panel.contains(restart), "{lang}: panel restart marker");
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
        assert_eq!(options.len(), 19, "all formats plus the all option");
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
            19,
            "every option label stays on one line inside the wrapping row: {html}"
        );
        assert_eq!(html.matches(r#"type="checkbox""#).count(), 19);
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
