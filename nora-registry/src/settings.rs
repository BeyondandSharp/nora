// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Settings service: read and write `config.toml` for the web UI and admin API.
//!
//! Edits are made on a `toml_edit` document so comments and layout survive, validated
//! through the same `Config` parse and `validate_with_config_path` path as startup, and
//! published with an atomic same-directory rewrite. Every write is serialized, checks
//! that the file was not changed out from under NORA since it was last read, and refuses
//! any key an environment variable overrides.

use std::collections::{HashMap, HashSet};
use std::env;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use toml_edit::{Array, ArrayOfTables, DocumentMut, InlineTable, Item, Table, Value as TomlValue};

use crate::config::{Config, EnableSpec, PackageSourceRule, StorageMode};
use crate::log_redact::KnownTexts;
use crate::registry_type::RegistryType;
use crate::sources::LOCAL_SOURCE_NAME;
use crate::AppState;

/// The placeholder shown in place of an upstream credential. Never a real value.
const CREDENTIAL_MASK: &str = "••••";

/// How a setting change takes effect.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Apply {
    /// The process reads this setting at startup only; a restart applies it.
    Restart,
    /// A SIGHUP reload applies this curation setting immediately.
    Sighup,
}

/// The input kind of a setting field.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FieldKind {
    Text,
    Number,
    Bool,
    Select,
    MultiSelect,
    Json,
}

/// One choice of a `Select` / `MultiSelect` field.
#[derive(Serialize, Clone, Debug)]
pub(crate) struct FieldOption {
    pub value: String,
    pub label: String,
}

/// One editable (or display-only) configuration field.
#[derive(Serialize, Clone, Debug)]
pub(crate) struct Field {
    pub key: String,
    pub kind: FieldKind,
    pub value: Value,
    pub options: Vec<FieldOption>,
    pub env: Vec<String>,
    pub overridden: bool,
    /// The saved value differs from the value the running server uses; a restart applies it.
    pub pending_restart: bool,
    pub apply: Apply,
    pub read_only: bool,
    pub secret: bool,
}

/// A group of related fields on the settings page.
#[derive(Serialize, Clone, Debug)]
pub(crate) struct Section {
    pub id: &'static str,
    pub fields: Vec<Field>,
}

/// The settings page view.
#[derive(Serialize)]
pub(crate) struct SettingsView {
    pub config_path: Option<String>,
    pub writable: bool,
    pub auth_enabled: bool,
    pub sections: Vec<Section>,
}

/// One upstream of a format, as the upstream panel shows it.
#[derive(Serialize, Debug)]
pub(crate) struct UpstreamEntry {
    pub index: usize,
    pub name: String,
    pub url: String,
    pub auth: Option<String>,
    pub ignore_version: bool,
    pub explicit: bool,
    pub extra: Value,
    /// Share of the repository's activity events (since restart) this source served, percent.
    pub share_percent: f64,
}

/// A list of upstreams: the one flat list of a format, or one repository of rpm/deb.
#[derive(Serialize, Debug)]
pub(crate) struct UpstreamGroup {
    pub name: Option<String>,
    pub entries: Vec<UpstreamEntry>,
}

/// The upstream panel view of one format.
#[derive(Serialize)]
pub(crate) struct UpstreamsView {
    pub format: String,
    pub supported: bool,
    /// Every effective source in effective order (flat formats include the built-in local
    /// source; rpm/deb show their repositories in groups instead).
    pub sources: Vec<UpstreamSource>,
    /// Selectable source names (flat formats include "local"), for package_sources rules.
    pub source_names: Vec<String>,
    /// The format's package_sources rules, in declaration order.
    pub rules: Vec<PackageRuleView>,
    pub env: Vec<String>,
    pub overridden: bool,
    pub groups: Vec<UpstreamGroup>,
    pub add_fields: Vec<Field>,
    pub apply: Apply,
    /// The saved sources, order or rules differ from the running configuration.
    pub pending_restart: bool,
}

/// One effective source of a flat format, as the upstream panel shows it.
#[derive(Serialize, Debug)]
pub(crate) struct UpstreamSource {
    pub name: String,
    pub local: bool,
    /// The URL, credentials masked; always null for the built-in local source.
    pub url: Option<String>,
    /// Never a real credential: Some("••••") when one is configured.
    pub auth: Option<String>,
    pub ignore_version: bool,
    pub explicit: bool,
    /// Index in the format's effective upstream list; None for the local source.
    pub upstream_index: Option<usize>,
    /// Format-specific fields (npm scopes/auth_bearer_env, docker prefix/namespace/...).
    pub extra: Value,
    /// Share of the registry's (or, for Docker, the repository's) activity events this source
    /// served, percent.
    pub share_percent: f64,
}

/// One package_sources rule as the panel shows it.
#[derive(Serialize, Debug)]
pub(crate) struct PackageRuleView {
    pub index: usize,
    pub pattern: String,
    pub sources: Vec<String>,
}

/// What a write applied, and what still waits for a restart.
#[derive(Serialize, Debug)]
pub(crate) struct Applied {
    pub restart_required: bool,
    pub curation_reloaded: bool,
    pub warnings: Vec<String>,
    pub message: String,
}

/// What a settings call refused, and why. Renders as JSON by default; the UI reads
/// [`SettingsError::status`], [`SettingsError::message`] and [`SettingsError::errors`]
/// to render an HTML fragment from the same error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SettingsError {
    #[allow(dead_code)]
    Unauthenticated,
    #[allow(dead_code)]
    Forbidden,
    NoConfigFile,
    Unwritable(String),
    EnvOverridden {
        key: String,
        env: String,
    },
    Invalid(Vec<String>),
    Conflict(String),
    NotFound(String),
    Io(String),
}

impl SettingsError {
    /// The HTTP status this error answers with.
    pub(crate) fn status(&self) -> StatusCode {
        match self {
            Self::Unauthenticated => StatusCode::UNAUTHORIZED,
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::NoConfigFile | Self::EnvOverridden { .. } | Self::Conflict(_) => {
                StatusCode::CONFLICT
            }
            Self::Invalid(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::Unwritable(_) | Self::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// A stable machine-readable error code.
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Unauthenticated => "unauthenticated",
            Self::Forbidden => "forbidden",
            Self::NoConfigFile => "no_config_file",
            Self::Unwritable(_) => "unwritable",
            Self::EnvOverridden { .. } => "env_overridden",
            Self::Invalid(_) => "invalid",
            Self::Conflict(_) => "conflict",
            Self::NotFound(_) => "not_found",
            Self::Io(_) => "io_error",
        }
    }

    /// The human-readable message. Never contains a credential or a patched value.
    pub(crate) fn message(&self) -> String {
        match self {
            Self::Unauthenticated => "Authentication is required.".to_string(),
            Self::Forbidden => "An admin role is required to change settings.".to_string(),
            Self::NoConfigFile => "No configuration file was found: set NORA_CONFIG_PATH or create config.toml in the working directory.".to_string(),
            Self::Unwritable(message) | Self::Conflict(message) | Self::NotFound(message) | Self::Io(message) => message.clone(),
            Self::EnvOverridden { key, env } => format!(
                "{key} is overridden by the environment variable {env}; unset {env} to change it in the configuration file"
            ),
            Self::Invalid(errors) => errors.join("; "),
        }
    }

    /// Every validation error, for the `Invalid` variant; empty otherwise.
    #[allow(dead_code)]
    pub(crate) fn errors(&self) -> &[String] {
        match self {
            Self::Invalid(errors) => errors.as_slice(),
            _ => &[],
        }
    }
}

impl fmt::Display for SettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for SettingsError {}

impl IntoResponse for SettingsError {
    fn into_response(self) -> Response {
        let status = self.status();
        let mut body = Map::new();
        body.insert("error".to_string(), Value::String(self.message()));
        body.insert("code".to_string(), Value::String(self.code().to_string()));
        match &self {
            Self::Invalid(errors) => {
                body.insert(
                    "errors".to_string(),
                    Value::Array(errors.iter().cloned().map(Value::String).collect()),
                );
            }
            Self::EnvOverridden { key, env } => {
                body.insert("key".to_string(), Value::String(key.clone()));
                body.insert("env".to_string(), Value::String(env.clone()));
            }
            _ => {}
        }
        (status, Json(Value::Object(body))).into_response()
    }
}

// ── Field specifications ────────────────────────────────────────────────────

const STORAGE_MODE_OPTIONS: &[(&str, &str)] = &[("local", "Local"), ("s3", "S3"), ("gcs", "GCS")];
const CURATION_MODE_OPTIONS: &[(&str, &str)] =
    &[("off", "Off"), ("audit", "Audit"), ("enforce", "Enforce")];
const QUARANTINE_OPTIONS: &[(&str, &str)] = &[
    ("off", "Off"),
    ("observe", "Observe"),
    ("enforce", "Enforce"),
];

struct FieldSpec {
    key: &'static str,
    section: &'static str,
    kind: FieldKind,
    /// A `Text` field that may be cleared with null or an empty string.
    nullable: bool,
    options: &'static [(&'static str, &'static str)],
    env: &'static [&'static str],
    apply: Apply,
    read_only: bool,
    secret: bool,
}

impl FieldSpec {
    const fn new(key: &'static str, section: &'static str, kind: FieldKind) -> Self {
        Self {
            key,
            section,
            kind,
            nullable: false,
            options: &[],
            env: &[],
            apply: Apply::Restart,
            read_only: false,
            secret: false,
        }
    }

    const fn nullable(mut self) -> Self {
        self.nullable = true;
        self
    }

    const fn options(mut self, options: &'static [(&'static str, &'static str)]) -> Self {
        self.options = options;
        self
    }

    const fn env(mut self, env: &'static [&'static str]) -> Self {
        self.env = env;
        self
    }

    const fn apply(mut self, apply: Apply) -> Self {
        self.apply = apply;
        self
    }

    const fn read_only(mut self) -> Self {
        self.read_only = true;
        self
    }

    const fn secret(mut self) -> Self {
        self.secret = true;
        self
    }
}

const ALL_FIELD_SPECS: &[FieldSpec] = &[
    FieldSpec::new("registries.enable", "registries", FieldKind::MultiSelect)
        .env(&["NORA_REGISTRIES_ENABLE"]),
    FieldSpec::new("server.public_url", "server", FieldKind::Text)
        .nullable()
        .env(&["NORA_PUBLIC_URL"]),
    FieldSpec::new("server.host", "server", FieldKind::Text)
        .env(&["NORA_HOST"])
        .read_only(),
    FieldSpec::new("server.port", "server", FieldKind::Number)
        .env(&["NORA_PORT"])
        .read_only(),
    FieldSpec::new("server.dashboard_show_upstreams", "server", FieldKind::Bool)
        .env(&["NORA_DASHBOARD_SHOW_UPSTREAMS"]),
    FieldSpec::new("storage.mode", "storage", FieldKind::Select)
        .options(STORAGE_MODE_OPTIONS)
        .env(&["NORA_STORAGE_MODE"]),
    FieldSpec::new("storage.path", "storage", FieldKind::Text).env(&["NORA_STORAGE_PATH"]),
    FieldSpec::new("storage.bucket", "storage", FieldKind::Text).env(&["NORA_STORAGE_BUCKET"]),
    FieldSpec::new("storage.s3_url", "storage", FieldKind::Text).env(&["NORA_STORAGE_S3_URL"]),
    FieldSpec::new("storage.s3_region", "storage", FieldKind::Text)
        .env(&["NORA_STORAGE_S3_REGION"]),
    FieldSpec::new("storage.s3_virtual_hosted", "storage", FieldKind::Bool)
        .env(&["NORA_STORAGE_S3_VIRTUAL_HOSTED"]),
    FieldSpec::new("storage.s3_access_key", "storage", FieldKind::Text)
        .env(&["NORA_STORAGE_S3_ACCESS_KEY"])
        .secret(),
    FieldSpec::new("storage.s3_secret_key", "storage", FieldKind::Text)
        .env(&["NORA_STORAGE_S3_SECRET_KEY"])
        .secret(),
    FieldSpec::new(
        "storage.gcs_service_account_path",
        "storage",
        FieldKind::Text,
    )
    .nullable()
    .env(&["NORA_STORAGE_GCS_SERVICE_ACCOUNT_PATH"]),
    FieldSpec::new("storage.gcs_base_url", "storage", FieldKind::Text)
        .nullable()
        .env(&["NORA_STORAGE_GCS_BASE_URL"]),
    FieldSpec::new("storage.answer_timeout_secs", "storage", FieldKind::Number)
        .env(&["NORA_STORAGE_ANSWER_TIMEOUT_SECS"]),
    FieldSpec::new("auth.enabled", "auth", FieldKind::Bool).env(&["NORA_AUTH_ENABLED"]),
    FieldSpec::new("auth.anonymous_read", "auth", FieldKind::Bool)
        .env(&["NORA_AUTH_ANONYMOUS_READ"]),
    FieldSpec::new("auth.docker_anon_pull", "auth", FieldKind::Bool)
        .env(&["NORA_AUTH_DOCKER_ANON_PULL"]),
    FieldSpec::new("auth.htpasswd_file", "auth", FieldKind::Text)
        .env(&["NORA_AUTH_HTPASSWD_FILE"])
        .read_only(),
    FieldSpec::new("auth.oidc.enabled", "auth", FieldKind::Bool)
        .env(&["NORA_AUTH_OIDC_ENABLED"])
        .read_only(),
    FieldSpec::new("curation.mode", "curation", FieldKind::Select)
        .options(CURATION_MODE_OPTIONS)
        .env(&["NORA_CURATION_MODE"])
        .apply(Apply::Sighup),
    FieldSpec::new("curation.min_release_age", "curation", FieldKind::Text)
        .nullable()
        .env(&["NORA_CURATION_MIN_RELEASE_AGE"])
        .apply(Apply::Sighup),
    // The digest quarantine is read from the startup configuration (HeldQuarantine),
    // so a SIGHUP reload does not apply a change to it.
    FieldSpec::new("curation.quarantine", "curation", FieldKind::Select)
        .options(QUARANTINE_OPTIONS)
        .env(&["NORA_CURATION_QUARANTINE"]),
    FieldSpec::new("retention.enabled", "retention", FieldKind::Bool)
        .env(&["NORA_RETENTION_ENABLED"]),
    FieldSpec::new("retention.interval", "retention", FieldKind::Number)
        .env(&["NORA_RETENTION_INTERVAL"]),
    FieldSpec::new("retention.dry_run", "retention", FieldKind::Bool)
        .env(&["NORA_RETENTION_DRY_RUN"]),
    FieldSpec::new("retention.rules", "retention", FieldKind::Json),
    FieldSpec::new("gc.enabled", "gc", FieldKind::Bool).env(&["NORA_GC_ENABLED"]),
    FieldSpec::new("gc.interval", "gc", FieldKind::Number).env(&["NORA_GC_INTERVAL"]),
    FieldSpec::new("gc.dry_run", "gc", FieldKind::Bool).env(&["NORA_GC_DRY_RUN"]),
    FieldSpec::new("gc.grace_secs", "gc", FieldKind::Number).env(&["NORA_GC_GRACE"]),
    FieldSpec::new("gc.proxy_cache_max_bytes", "gc", FieldKind::Number)
        .env(&["NORA_GC_PROXY_CACHE_MAX_BYTES"]),
    FieldSpec::new("rate_limit.enabled", "rate_limit", FieldKind::Bool)
        .env(&["NORA_RATE_LIMIT_ENABLED"]),
    FieldSpec::new("rate_limit.auth_rps", "rate_limit", FieldKind::Number)
        .env(&["NORA_RATE_LIMIT_AUTH_RPS"]),
    FieldSpec::new("rate_limit.auth_burst", "rate_limit", FieldKind::Number)
        .env(&["NORA_RATE_LIMIT_AUTH_BURST"]),
    FieldSpec::new("rate_limit.upload_rps", "rate_limit", FieldKind::Number)
        .env(&["NORA_RATE_LIMIT_UPLOAD_RPS"]),
    FieldSpec::new("rate_limit.upload_burst", "rate_limit", FieldKind::Number)
        .env(&["NORA_RATE_LIMIT_UPLOAD_BURST"]),
    FieldSpec::new("rate_limit.general_rps", "rate_limit", FieldKind::Number)
        .env(&["NORA_RATE_LIMIT_GENERAL_RPS"]),
    FieldSpec::new("rate_limit.general_burst", "rate_limit", FieldKind::Number)
        .env(&["NORA_RATE_LIMIT_GENERAL_BURST"]),
    FieldSpec::new(
        "circuit_breaker.enabled",
        "circuit_breaker",
        FieldKind::Bool,
    )
    .env(&["NORA_CB_ENABLED"]),
    FieldSpec::new(
        "circuit_breaker.failure_threshold",
        "circuit_breaker",
        FieldKind::Number,
    )
    .env(&["NORA_CB_THRESHOLD"]),
    FieldSpec::new(
        "circuit_breaker.reset_timeout",
        "circuit_breaker",
        FieldKind::Number,
    )
    .env(&["NORA_CB_RESET_TIMEOUT"]),
];

fn field_spec(key: &str) -> Option<&'static FieldSpec> {
    ALL_FIELD_SPECS.iter().find(|spec| spec.key == key)
}

fn number_max(key: &str) -> u64 {
    match key {
        "rate_limit.auth_burst"
        | "rate_limit.upload_burst"
        | "rate_limit.general_burst"
        | "circuit_breaker.failure_threshold" => u64::from(u32::MAX),
        _ => i64::MAX as u64,
    }
}

fn env_is_set(var: &str) -> bool {
    env::var(var).is_ok()
}

fn registry_options() -> Vec<FieldOption> {
    RegistryType::all()
        .iter()
        .map(|rt| FieldOption {
            value: rt.as_str().to_string(),
            label: rt.display_name().to_string(),
        })
        .collect()
}

/// The concrete format names of an enabled set, in `RegistryType::all()` order.
fn enabled_registry_names(enabled: &HashSet<RegistryType>) -> Vec<String> {
    RegistryType::all()
        .iter()
        .filter(|rt| enabled.contains(rt))
        .map(|rt| rt.as_str().to_string())
        .collect()
}

/// Resolve an enable-list submission (accepting `all`, `-format` exclusions and format
/// names) into concrete format names in `RegistryType::all()` order.
///
/// A submission that combines `all` with formats `all` already covers (the old UI offered
/// an `all` checkbox next to the concrete formats) means every format `all` covers, so
/// those redundant inclusions are dropped before [`EnableSpec::resolve`] validates the
/// rest. Opt-in formats, exclusions and unknown names are kept so validation still
/// decides them.
fn resolve_enable_items(items: &[String]) -> Result<Vec<String>, String> {
    let normalized: Vec<String> = if items.iter().any(|item| item == "all") {
        items
            .iter()
            .filter(|item| {
                if *item == "all" || item.starts_with('-') {
                    true
                } else {
                    RegistryType::from_str_opt(item).is_none_or(|rt| !rt.in_all())
                }
            })
            .cloned()
            .collect()
    } else {
        items.to_vec()
    };
    let enabled = EnableSpec::List(normalized).resolve()?;
    Ok(enabled_registry_names(&enabled))
}

// ── Configuration file resolution and fingerprints ──────────────────────────

/// The configuration file the settings page edits, as an absolute path, or `None` when
/// `NORA_CONFIG_PATH` is unset and there is no `config.toml` in the working directory.
fn resolve_config_path() -> Option<PathBuf> {
    let raw = match env::var("NORA_CONFIG_PATH") {
        Ok(value) if !value.trim().is_empty() => PathBuf::from(value),
        _ => {
            let default = PathBuf::from("config.toml");
            if fs::symlink_metadata(&default).is_ok() {
                default
            } else {
                return None;
            }
        }
    };
    if raw.is_absolute() {
        Some(raw)
    } else {
        env::current_dir().ok().map(|cwd| cwd.join(&raw))
    }
}

fn fingerprint_bytes(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    format!("sha256:{}", hex::encode(digest))
}

static LAST_SEEN: LazyLock<Mutex<HashMap<PathBuf, String>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn last_seen() -> MutexGuard<'static, HashMap<PathBuf, String>> {
    LAST_SEEN.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Record the current on-disk state of `path` as the last state NORA read.
fn record_seen_current(path: &Path) {
    let state = match fs::read(path) {
        Ok(bytes) => fingerprint_bytes(&bytes),
        Err(e) if e.kind() == io::ErrorKind::NotFound => "missing".to_string(),
        Err(_) => return,
    };
    last_seen().insert(path.to_path_buf(), state);
}

fn check_and_record_seen(path: &Path, state: &str) -> Result<(), SettingsError> {
    let mut seen = last_seen();
    if let Some(previous) = seen.get(path) {
        if previous != state {
            return Err(SettingsError::Conflict(
                "The configuration file was changed on disk after it was last read. Reload the settings and try again.".to_string(),
            ));
        }
    }
    seen.insert(path.to_path_buf(), state.to_string());
    Ok(())
}

static WRITE_LOCK: Mutex<()> = Mutex::new(());

fn write_lock() -> MutexGuard<'static, ()> {
    WRITE_LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

fn unwritable(path: &Path, reason: &str) -> SettingsError {
    SettingsError::Unwritable(format!(
        "Cannot write the configuration file {p}: {reason}. Make sure the target is a regular file (not a symlink or directory) that the NORA process can write: fix its owner with `chown <user> {p}`, its permissions with `chmod 0640 {p}`, or point NORA_CONFIG_PATH at a writable configuration file.",
        p = path.display()
    ))
}

/// Whether the process can write the configuration file at `path` (or create it, when
/// its parent directory is writable). A symlink or directory target is never writable.
fn is_writable_config(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return false;
            }
            #[cfg(unix)]
            {
                rustix::fs::access(path, rustix::fs::Access::WRITE_OK).is_ok()
            }
            #[cfg(not(unix))]
            {
                !meta.permissions().readonly()
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let Some(parent) = path.parent() else {
                return false;
            };
            let parent_is_dir = fs::metadata(parent).map(|m| m.is_dir()).unwrap_or(false);
            if !parent_is_dir {
                return false;
            }
            #[cfg(unix)]
            {
                rustix::fs::access(
                    parent,
                    rustix::fs::Access::WRITE_OK | rustix::fs::Access::EXEC_OK,
                )
                .is_ok()
            }
            #[cfg(not(unix))]
            {
                true
            }
        }
        Err(_) => false,
    }
}

// ── Current values (from the running configuration) ───────────────────��─────

fn option_text(value: &Option<String>) -> Value {
    match value {
        Some(text) => Value::String(text.clone()),
        None => Value::Null,
    }
}

fn field_value(cfg: &Config, enabled: &HashSet<RegistryType>, key: &str) -> Value {
    match key {
        "registries.enable" => Value::Array(
            enabled_registry_names(enabled)
                .into_iter()
                .map(Value::String)
                .collect(),
        ),
        "server.public_url" => option_text(&cfg.server.public_url),
        "server.host" => Value::String(cfg.server.host.clone()),
        "server.port" => Value::from(cfg.server.port),
        "server.dashboard_show_upstreams" => Value::Bool(cfg.server.dashboard_show_upstreams),
        "storage.path" => Value::String(cfg.storage.path.clone()),
        "storage.mode" => Value::String(
            match cfg.storage.mode {
                StorageMode::Local => "local",
                StorageMode::S3 => "s3",
                StorageMode::Gcs => "gcs",
            }
            .to_string(),
        ),
        "storage.bucket" => Value::String(cfg.storage.bucket.clone()),
        "storage.s3_url" => Value::String(cfg.storage.s3_url.clone()),
        "storage.s3_region" => Value::String(cfg.storage.s3_region.clone()),
        "storage.s3_virtual_hosted" => Value::Bool(cfg.storage.s3_virtual_hosted),
        // Credentials are write-only: never echo the configured value back to the UI.
        "storage.s3_access_key" | "storage.s3_secret_key" => Value::Null,
        "storage.gcs_service_account_path" => option_text(&cfg.storage.gcs_service_account_path),
        "storage.gcs_base_url" => option_text(&cfg.storage.gcs_base_url),
        "storage.answer_timeout_secs" => Value::from(cfg.storage.answer_timeout_secs),
        "auth.enabled" => Value::Bool(cfg.auth.enabled),
        "auth.anonymous_read" => Value::Bool(cfg.auth.anonymous_read),
        "auth.docker_anon_pull" => Value::Bool(cfg.auth.docker_anon_pull),
        "auth.htpasswd_file" => Value::String(cfg.auth.htpasswd_file.clone()),
        "auth.oidc.enabled" => Value::Bool(cfg.auth.oidc.enabled),
        "curation.mode" => Value::String(cfg.curation.mode.to_string()),
        "curation.min_release_age" => option_text(&cfg.curation.min_release_age),
        "curation.quarantine" => Value::String(
            cfg.curation
                .quarantine
                .as_ref()
                .map_or_else(|| "off".to_string(), |mode| mode.to_string()),
        ),
        "retention.enabled" => Value::Bool(cfg.retention.enabled),
        "retention.interval" => Value::from(cfg.retention.interval),
        "retention.dry_run" => Value::Bool(cfg.retention.dry_run),
        "retention.rules" => {
            serde_json::to_value(&cfg.retention.rules).unwrap_or_else(|_| Value::Array(Vec::new()))
        }
        "gc.enabled" => Value::Bool(cfg.gc.enabled),
        "gc.interval" => Value::from(cfg.gc.interval),
        "gc.dry_run" => Value::Bool(cfg.gc.dry_run),
        "gc.grace_secs" => Value::from(cfg.gc.grace_secs),
        "gc.proxy_cache_max_bytes" => Value::from(cfg.gc.proxy_cache_max_bytes),
        "rate_limit.enabled" => Value::Bool(cfg.rate_limit.enabled),
        "rate_limit.auth_rps" => Value::from(cfg.rate_limit.auth_rps),
        "rate_limit.auth_burst" => Value::from(cfg.rate_limit.auth_burst),
        "rate_limit.upload_rps" => Value::from(cfg.rate_limit.upload_rps),
        "rate_limit.upload_burst" => Value::from(cfg.rate_limit.upload_burst),
        "rate_limit.general_rps" => Value::from(cfg.rate_limit.general_rps),
        "rate_limit.general_burst" => Value::from(cfg.rate_limit.general_burst),
        "circuit_breaker.enabled" => Value::Bool(cfg.circuit_breaker.enabled),
        "circuit_breaker.failure_threshold" => Value::from(cfg.circuit_breaker.failure_threshold),
        "circuit_breaker.reset_timeout" => Value::from(cfg.circuit_breaker.reset_timeout),
        _ => Value::Null,
    }
}

/// The configuration file as saved on disk: the parsed configuration, its TOML table
/// (to tell an explicitly saved key from a default), and its enabled registry set.
struct SavedFile {
    cfg: Config,
    table: toml::Table,
    enabled: HashSet<RegistryType>,
}

fn load_saved_file() -> Option<SavedFile> {
    let path = resolve_config_path()?;
    let content = fs::read_to_string(path).ok()?;
    let table: toml::Table = content.parse().ok()?;
    let cfg: Config = toml::from_str(&content).ok()?;
    let enabled = if env_is_set("NORA_REGISTRIES_ENABLE") {
        HashSet::new()
    } else {
        cfg.enabled_registries()
    };
    Some(SavedFile {
        cfg,
        table,
        enabled,
    })
}

/// Whether the dotted key is written in the file (not merely filled by a default).
fn table_key_present(table: &toml::Table, key: &str) -> bool {
    let mut current = table;
    let mut segments = key.split('.').peekable();
    while let Some(segment) = segments.next() {
        if segments.peek().is_none() {
            return current.contains_key(segment);
        }
        match current.get(segment) {
            Some(toml::Value::Table(next)) => current = next,
            _ => return false,
        }
    }
    false
}

/// Whether the settings view shows the value saved in the file for `spec` rather than the
/// running configuration: the file names the key explicitly and no env var overrides it.
fn displays_saved_value(saved: &SavedFile, spec: &FieldSpec, overridden: bool) -> bool {
    !overridden && table_key_present(&saved.table, spec.key)
}

fn build_field(spec: &FieldSpec, state: &AppState, saved: Option<&SavedFile>) -> Field {
    let options = if spec.key == "registries.enable" {
        registry_options()
    } else {
        spec.options
            .iter()
            .map(|(value, label)| FieldOption {
                value: (*value).to_string(),
                label: (*label).to_string(),
            })
            .collect()
    };
    let effective_value = field_value(&state.config, &state.enabled_registries, spec.key);
    let overridden = spec.env.iter().any(|name| env_is_set(name));
    // A key overridden by the environment shows the value actually in effect. Otherwise
    // a value saved in the file is shown (so an edit is visible before a restart), and a
    // key the file does not name shows the running value.
    let saved_value = match saved {
        Some(file) if displays_saved_value(file, spec, overridden) => {
            Some(field_value(&file.cfg, &file.enabled, spec.key))
        }
        _ => None,
    };
    let value = match &saved_value {
        Some(saved_value) => saved_value.clone(),
        None => effective_value.clone(),
    };
    let pending_restart = saved_value.as_ref().is_some_and(|saved_value| {
        normalize_json_for_compare(saved_value) != normalize_json_for_compare(&effective_value)
    });
    Field {
        key: spec.key.to_string(),
        kind: spec.kind,
        value,
        options,
        env: spec.env.iter().map(|name| (*name).to_string()).collect(),
        overridden,
        pending_restart,
        apply: spec.apply,
        read_only: spec.read_only,
        secret: spec.secret,
    }
}

/// The settings page view: the effective configuration, which environment variables can
/// override each field, and whether the configuration file can be written.
pub(crate) fn settings_view(state: &AppState) -> SettingsView {
    let path = resolve_config_path();
    let writable = path.as_deref().is_some_and(is_writable_config);
    if let Some(path) = &path {
        record_seen_current(path);
    }
    let saved = load_saved_file();
    let mut sections: Vec<Section> = Vec::new();
    for spec in ALL_FIELD_SPECS {
        let field = build_field(spec, state, saved.as_ref());
        match sections.last_mut() {
            Some(section) if section.id == spec.section => section.fields.push(field),
            _ => sections.push(Section {
                id: spec.section,
                fields: vec![field],
            }),
        }
    }
    SettingsView {
        config_path: path.map(|p| p.display().to_string()),
        writable,
        auth_enabled: state.config.auth.enabled,
        sections,
    }
}

// ── Validation of a candidate configuration ─────────────────────────────────

fn strings_of(content: &str) -> Vec<String> {
    fn walk(value: &toml::Value, out: &mut Vec<String>) {
        match value {
            toml::Value::String(text) => out.push(text.clone()),
            toml::Value::Array(values) => values.iter().for_each(|v| walk(v, out)),
            toml::Value::Table(table) => table.values().for_each(|v| walk(v, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    if let Ok(table) = content.parse::<toml::Table>() {
        table.values().for_each(|v| walk(v, &mut out));
    }
    out
}

fn masked_toml_error(content: &str, message: &str, span: Option<std::ops::Range<usize>>) -> String {
    let mask = KnownTexts::default();
    mask.mask_also(
        strings_of(content)
            .iter()
            .flat_map(|text| crate::url_userinfo::texts_the_filter_misses(text)),
    );
    let message = mask.redact_text(message).into_owned();
    let at = span
        .and_then(|span| content.get(..span.start))
        .map(|before| {
            let line = before.matches('\n').count() + 1;
            let column = before.rsplit('\n').next().unwrap_or("").chars().count() + 1;
            (line, column)
        });
    match at {
        Some((line, column)) => format!(
            "Invalid TOML in the configuration file at line {line}, column {column}: {message}"
        ),
        None => format!("Invalid TOML in the configuration file: {message}"),
    }
}

fn key_path(path: &serde_ignored::Path<'_>) -> String {
    use serde_ignored::Path;
    let mut segments = Vec::new();
    let mut at = path;
    loop {
        at = match at {
            Path::Root => break,
            Path::Seq { parent, index } => {
                segments.push(index.to_string());
                parent
            }
            Path::Map { parent, key } => {
                segments.push(key.clone());
                parent
            }
            Path::Some { parent }
            | Path::NewtypeStruct { parent }
            | Path::NewtypeVariant { parent } => parent,
        };
    }
    segments.reverse();
    segments.join(".")
}

fn parse_doc(content: &str) -> Result<DocumentMut, SettingsError> {
    content.parse::<DocumentMut>().map_err(|e| {
        SettingsError::Invalid(vec![masked_toml_error(content, e.message(), e.span())])
    })
}

fn hf_curation_refusal(key: &str) -> String {
    format!(
        "{key}: Hugging Face has no curation section of its own, so this setting would hold nothing; remove it"
    )
}

/// Parse and validate `content` exactly as a start from this file would judge it, and
/// return the validation warnings. Errors carry every problem found.
fn validate_candidate(content: &str) -> Result<Vec<String>, SettingsError> {
    let mut unknown = Vec::new();
    let deserializer = toml::Deserializer::parse(content).map_err(|e| {
        SettingsError::Invalid(vec![masked_toml_error(content, e.message(), e.span())])
    })?;
    let mut config: Config = serde_ignored::deserialize(deserializer, |path| {
        unknown.push(key_path(&path));
    })
    .map_err(|e| SettingsError::Invalid(vec![masked_toml_error(content, e.message(), e.span())]))?;
    config.curation.mode_explicit = content
        .parse::<toml::Table>()
        .ok()
        .and_then(|table| table.get("curation")?.get("mode").cloned())
        .is_some();
    let mut errors = Vec::new();
    for key in &unknown {
        if key == "curation.hf" || key.starts_with("curation.hf.") {
            errors.push(hf_curation_refusal(key));
        }
    }
    let strict = matches!(
        env::var("NORA_CONFIG_STRICT"),
        Ok(value) if value.to_lowercase() == "true" || value == "1"
    );
    if strict {
        for key in &unknown {
            if key != "curation.hf" && !key.starts_with("curation.hf.") {
                errors.push(format!(
                    "unknown config key {key} (NORA_CONFIG_STRICT is on)"
                ));
            }
        }
    }
    if !errors.is_empty() {
        return Err(SettingsError::Invalid(errors));
    }
    let enabled = config.enabled_registries();
    config.apply_enabled_registries(&enabled);
    // `apply_env_overrides` reads each npm entry's bearer token from the variable
    // `auth_bearer_env` names before validation; resolve them the same way here so a
    // candidate that names a set variable validates as it will at startup.
    for entry in &mut config.npm.proxies {
        if let crate::config::NpmProxyEntry::Full(proxy) = entry {
            if let Some(var) = &proxy.auth_bearer_env {
                proxy.auth_bearer = env::var(var)
                    .ok()
                    .filter(|value| !value.is_empty())
                    .map(crate::secrets::ProtectedString::new);
            }
        }
    }
    let (warnings, errors) = config.validate_with_config_path(Config::path_from_env());
    let mask = KnownTexts::default();
    mask.mask_also(config.userinfo_the_filter_misses());
    if !errors.is_empty() {
        let errors = errors
            .into_iter()
            .map(|error| mask.redact_text(&error).into_owned())
            .collect();
        return Err(SettingsError::Invalid(errors));
    }
    Ok(warnings
        .into_iter()
        .map(|warning| mask.redact_text(&warning).into_owned())
        .collect())
}

// ── Patch parsing ───────────────────────────────────────────────────────────

enum ParsedValue {
    Bool(bool),
    Number(u64),
    Text(Option<String>),
    Select(String),
    Multi(Vec<String>),
    Json(Value),
}

fn normalize_rule_json(value: &Value) -> Result<Value, String> {
    match value {
        Value::Null => Err("null is not allowed in a TOML value".to_string()),
        Value::Bool(_) | Value::Number(_) | Value::String(_) => Ok(value.clone()),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                if item.is_null() {
                    return Err("null is not allowed in a list".to_string());
                }
                out.push(normalize_rule_json(item)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            let mut out = Map::new();
            for (key, item) in map {
                if item.is_null() {
                    continue;
                }
                out.insert(key.clone(), normalize_rule_json(item)?);
            }
            Ok(Value::Object(out))
        }
    }
}

fn parse_bool_value(raw: &Value) -> Result<bool, String> {
    match raw {
        Value::Bool(value) => Ok(*value),
        Value::String(text) => match text.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "on" | "yes" => Ok(true),
            "false" | "0" | "off" | "no" => Ok(false),
            _ => Err("must be a boolean (true/false)".to_string()),
        },
        _ => Err("must be a boolean (true/false)".to_string()),
    }
}

fn parse_number_value(spec: &FieldSpec, raw: &Value) -> Result<u64, String> {
    let number = match raw {
        Value::Number(number) => number.as_u64(),
        Value::String(text) => text.trim().parse::<u64>().ok(),
        _ => None,
    }
    .ok_or_else(|| "must be a non-negative integer".to_string())?;
    let max = number_max(spec.key);
    if number > max {
        return Err(format!("must be at most {max}"));
    }
    Ok(number)
}

fn parse_patch_value(spec: &FieldSpec, raw: &Value) -> Result<ParsedValue, String> {
    match spec.kind {
        FieldKind::Bool => parse_bool_value(raw).map(ParsedValue::Bool),
        FieldKind::Number => parse_number_value(spec, raw).map(ParsedValue::Number),
        FieldKind::Text => match raw {
            Value::Null if spec.nullable || spec.secret => Ok(ParsedValue::Text(None)),
            Value::String(text) => {
                if (spec.nullable || spec.secret) && text.is_empty() {
                    Ok(ParsedValue::Text(None))
                } else {
                    Ok(ParsedValue::Text(Some(text.clone())))
                }
            }
            _ => Err("must be a string".to_string()),
        },
        FieldKind::Select => {
            let Value::String(text) = raw else {
                return Err("must be a string".to_string());
            };
            let normalized = text.trim().to_ascii_lowercase();
            if spec.options.iter().any(|(value, _)| *value == normalized) {
                Ok(ParsedValue::Select(normalized))
            } else {
                let allowed: Vec<&str> = spec.options.iter().map(|(value, _)| *value).collect();
                Err(format!("must be one of: {}", allowed.join(", ")))
            }
        }
        FieldKind::MultiSelect => {
            let items: Vec<String> = match raw {
                Value::Array(values) => {
                    let mut out = Vec::with_capacity(values.len());
                    for value in values {
                        let Value::String(text) = value else {
                            return Err("must be a list of strings".to_string());
                        };
                        let trimmed = text.trim();
                        if !trimmed.is_empty() {
                            out.push(trimmed.to_string());
                        }
                    }
                    out
                }
                Value::String(text) => text
                    .split(',')
                    .map(str::trim)
                    .filter(|item| !item.is_empty())
                    .map(str::to_string)
                    .collect(),
                _ => return Err("must be a list of strings".to_string()),
            };
            let spec_value = EnableSpec::List(items.clone());
            if spec.key == "registries.enable" {
                // Store an explicit format list even when the caller wrote `all` or
                // `-format` exclusions.
                Ok(ParsedValue::Multi(resolve_enable_items(&items)?))
            } else {
                spec_value.resolve()?;
                Ok(ParsedValue::Multi(items))
            }
        }
        FieldKind::Json => {
            let decoded = match raw {
                Value::String(text) => serde_json::from_str::<Value>(text)
                    .map_err(|_| "must be valid JSON".to_string())?,
                other => other.clone(),
            };
            let Value::Array(items) = &decoded else {
                return Err("must be a JSON array".to_string());
            };
            let mut normalized = Vec::with_capacity(items.len());
            for item in items {
                if item.is_null() {
                    return Err("null is not allowed in a list".to_string());
                }
                normalized.push(normalize_rule_json(item)?);
            }
            Ok(ParsedValue::Json(Value::Array(normalized)))
        }
    }
}

fn normalize_json_for_compare(value: &Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.iter().map(normalize_json_for_compare).collect()),
        Value::Object(map) => {
            let mut out = Map::new();
            for (key, item) in map {
                if !item.is_null() {
                    out.insert(key.clone(), normalize_json_for_compare(item));
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// The configured credential of a secret field, or `None` when it is unset.
fn secret_field_value<'a>(cfg: &'a Config, key: &str) -> Option<&'a str> {
    match key {
        "storage.s3_access_key" => crate::secrets::expose_opt(&cfg.storage.s3_access_key),
        "storage.s3_secret_key" => crate::secrets::expose_opt(&cfg.storage.s3_secret_key),
        _ => None,
    }
}

fn value_changed(
    state: &AppState,
    spec: &FieldSpec,
    saved: Option<&SavedFile>,
    value: &ParsedValue,
) -> bool {
    // Compare against the value the settings page shows for this field (the saved file's
    // value when it names the key and no env var overrides it, else the running value), so
    // a pending restart can be reverted back to the running configuration.
    let overridden = spec.env.iter().any(|name| env_is_set(name));
    let saved_shown = saved.filter(|file| displays_saved_value(file, spec, overridden));
    let base_cfg: &Config = saved_shown.map_or_else(|| state.config.as_ref(), |file| &file.cfg);
    let base_enabled: &HashSet<RegistryType> =
        saved_shown.map_or_else(|| state.enabled_registries.as_ref(), |file| &file.enabled);
    if spec.secret {
        // An empty or null submission keeps the stored credential and never counts as a
        // change; a non-empty value replaces it (or is no change when already equal).
        return match value {
            ParsedValue::Text(None) => false,
            ParsedValue::Text(Some(text)) => {
                secret_field_value(base_cfg, spec.key) != Some(text.as_str())
            }
            _ => true,
        };
    }
    let current = field_value(base_cfg, base_enabled, spec.key);
    match value {
        ParsedValue::Bool(new_value) => current.as_bool() != Some(*new_value),
        ParsedValue::Number(new_value) => current.as_u64() != Some(*new_value),
        ParsedValue::Text(new_value) => match (new_value, &current) {
            (Some(text), Value::String(old)) => old != text,
            (None, Value::Null) => false,
            _ => true,
        },
        ParsedValue::Select(new_value) => current.as_str() != Some(new_value.as_str()),
        ParsedValue::Multi(items) => {
            if spec.key == "registries.enable" {
                match EnableSpec::List(items.clone()).resolve() {
                    Ok(resolved) => resolved != *base_enabled,
                    Err(_) => true,
                }
            } else {
                let mut a = items.clone();
                a.sort_unstable();
                let mut b: Vec<String> = current
                    .as_array()
                    .map(|values| {
                        values
                            .iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                b.sort_unstable();
                a != b
            }
        }
        ParsedValue::Json(new_value) => {
            normalize_json_for_compare(new_value) != normalize_json_for_compare(&current)
        }
    }
}

// ── toml_edit helpers ───────────────────────────────────────────────────────

fn ensure_table<'a>(table: &'a mut Table, key: &str) -> Result<&'a mut Table, SettingsError> {
    if !table.contains_key(key) {
        table.insert(key, Item::Table(Table::new()));
    }
    let item = table
        .get_mut(key)
        .ok_or_else(|| SettingsError::Invalid(vec![format!("config path {key} is not a table")]))?;
    if matches!(item, Item::Value(TomlValue::InlineTable(_))) {
        if let Item::Value(TomlValue::InlineTable(inline)) = &*item {
            let converted = inline.clone().into_table();
            *item = Item::Table(converted);
        }
    }
    match item {
        Item::Table(inner) => Ok(inner),
        _ => Err(SettingsError::Invalid(vec![format!(
            "config path {key} is not a table"
        )])),
    }
}

fn table_for_key_mut<'a>(
    root: &'a mut Table,
    key: &'static str,
) -> Result<(&'a mut Table, &'static str), SettingsError> {
    let Some((path, field)) = key.rsplit_once('.') else {
        return Err(SettingsError::Invalid(vec![format!(
            "config key {key} has no table"
        )]));
    };
    let mut table = root;
    for segment in path.split('.') {
        table = ensure_table(table, segment)?;
    }
    Ok((table, field))
}

fn set_scalar(
    doc: &mut DocumentMut,
    key: &'static str,
    value: TomlValue,
) -> Result<(), SettingsError> {
    let (table, field) = table_for_key_mut(doc.as_table_mut(), key)?;
    set_table_entry(table, field, Item::Value(value));
    Ok(())
}

/// Insert or replace an entry while keeping its key and value decor (the comments and
/// spacing around it). `Table::insert` reformats the key and drops a preceding comment.
fn set_table_entry(table: &mut Table, field: &str, mut item: Item) {
    if let Some(existing) = table.get_mut(field) {
        if let (Item::Value(old_value), Item::Value(new_value)) = (&*existing, &mut item) {
            *new_value.decor_mut() = old_value.decor().clone();
        }
        *existing = item;
    } else {
        table.insert(field, item);
    }
}

fn remove_key(doc: &mut DocumentMut, key: &'static str) -> Result<(), SettingsError> {
    let (table, field) = table_for_key_mut(doc.as_table_mut(), key)?;
    table.remove(field);
    Ok(())
}

fn expect_bool(value: &ParsedValue) -> Result<bool, SettingsError> {
    match value {
        ParsedValue::Bool(inner) => Ok(*inner),
        _ => Err(internal_value_error()),
    }
}

fn expect_number(value: &ParsedValue) -> Result<u64, SettingsError> {
    match value {
        ParsedValue::Number(inner) => Ok(*inner),
        _ => Err(internal_value_error()),
    }
}

fn expect_text(value: &ParsedValue) -> Result<&Option<String>, SettingsError> {
    match value {
        ParsedValue::Text(inner) => Ok(inner),
        _ => Err(internal_value_error()),
    }
}

fn expect_select(value: &ParsedValue) -> Result<&str, SettingsError> {
    match value {
        ParsedValue::Select(inner) => Ok(inner.as_str()),
        _ => Err(internal_value_error()),
    }
}

fn expect_multi(value: &ParsedValue) -> Result<&[String], SettingsError> {
    match value {
        ParsedValue::Multi(inner) => Ok(inner.as_slice()),
        _ => Err(internal_value_error()),
    }
}

fn expect_json(value: &ParsedValue) -> Result<&Value, SettingsError> {
    match value {
        ParsedValue::Json(inner) => Ok(inner),
        _ => Err(internal_value_error()),
    }
}

fn internal_value_error() -> SettingsError {
    SettingsError::Invalid(vec!["internal settings value mismatch".to_string()])
}

fn string_array(items: &[String]) -> TomlValue {
    let mut array = Array::new();
    for item in items {
        array.push(TomlValue::from(item.clone()));
    }
    TomlValue::Array(array)
}

fn json_value_to_toml(value: &Value) -> Result<TomlValue, SettingsError> {
    match value {
        Value::Null => Err(SettingsError::Invalid(vec![
            "null is not allowed in a TOML value".to_string(),
        ])),
        Value::Bool(inner) => Ok(TomlValue::from(*inner)),
        Value::Number(number) => {
            if let Some(inner) = number.as_i64() {
                Ok(TomlValue::from(inner))
            } else if let Some(inner) = number.as_u64() {
                i64::try_from(inner).map(TomlValue::from).map_err(|_| {
                    SettingsError::Invalid(vec![
                        "number is too large for the configuration file".to_string()
                    ])
                })
            } else {
                Err(SettingsError::Invalid(vec![
                    "only integer numbers are allowed in the configuration file".to_string(),
                ]))
            }
        }
        Value::String(text) => Ok(TomlValue::from(text.clone())),
        Value::Array(items) => {
            let mut array = Array::new();
            for item in items {
                array.push(json_value_to_toml(item)?);
            }
            Ok(TomlValue::Array(array))
        }
        Value::Object(map) => Ok(TomlValue::InlineTable(json_object_to_inline(map)?)),
    }
}

fn json_object_to_inline(map: &Map<String, Value>) -> Result<InlineTable, SettingsError> {
    let mut table = InlineTable::new();
    for (key, value) in map {
        table.insert(key.clone(), json_value_to_toml(value)?);
    }
    Ok(table)
}

fn write_retention_rules(doc: &mut DocumentMut, value: &Value) -> Result<(), SettingsError> {
    let Some(rules) = value.as_array() else {
        return Err(SettingsError::Invalid(vec![
            "retention.rules must be an array of rule objects".to_string(),
        ]));
    };
    let existing_arrays_of_tables = doc
        .as_table()
        .get("retention")
        .and_then(|item| match item {
            Item::Table(table) => Some(table),
            _ => None,
        })
        .and_then(|table| table.get("rules"))
        .is_some_and(|item| matches!(item, Item::ArrayOfTables(_)));
    let item = if existing_arrays_of_tables {
        let mut tables = ArrayOfTables::new();
        for rule in rules {
            let Some(object) = rule.as_object() else {
                return Err(SettingsError::Invalid(vec![
                    "retention.rules entries must be objects".to_string(),
                ]));
            };
            let mut table = Table::new();
            for (key, value) in object {
                table.insert(key, Item::Value(json_value_to_toml(value)?));
            }
            tables.push(table);
        }
        Item::ArrayOfTables(tables)
    } else {
        let mut array = Array::new();
        for rule in rules {
            let Some(object) = rule.as_object() else {
                return Err(SettingsError::Invalid(vec![
                    "retention.rules entries must be objects".to_string(),
                ]));
            };
            array.push(TomlValue::InlineTable(json_object_to_inline(object)?));
        }
        Item::Value(TomlValue::Array(array))
    };
    let (table, field) = table_for_key_mut(doc.as_table_mut(), "retention.rules")?;
    set_table_entry(table, field, item);
    Ok(())
}

fn write_setting(
    doc: &mut DocumentMut,
    key: &'static str,
    value: &ParsedValue,
) -> Result<(), SettingsError> {
    match key {
        "registries.enable" => {
            let items = expect_multi(value)?;
            let resolved = resolve_enable_items(items).map_err(|error| {
                SettingsError::Invalid(vec![format!("registries.enable: {error}")])
            })?;
            let mut array = Array::new();
            for item in resolved {
                array.push(TomlValue::from(item));
            }
            set_scalar(doc, key, TomlValue::Array(array))
        }
        "server.public_url"
        | "curation.min_release_age"
        | "storage.gcs_service_account_path"
        | "storage.gcs_base_url" => {
            let text = expect_text(value)?;
            match text {
                Some(inner) => set_scalar(doc, key, TomlValue::from(inner.clone())),
                None => remove_key(doc, key),
            }
        }
        "storage.s3_access_key" | "storage.s3_secret_key" => {
            let text = expect_text(value)?;
            match text {
                Some(inner) => set_scalar(doc, key, TomlValue::from(inner.clone())),
                // Empty/null leaves the stored credential untouched.
                None => Ok(()),
            }
        }
        "storage.path" | "storage.bucket" | "storage.s3_url" | "storage.s3_region" => {
            let text = expect_text(value)?;
            let Some(inner) = text else {
                return Err(SettingsError::Invalid(vec![format!(
                    "{key} must be a string"
                )]));
            };
            set_scalar(doc, key, TomlValue::from(inner.clone()))
        }
        "auth.enabled"
        | "auth.anonymous_read"
        | "auth.docker_anon_pull"
        | "server.dashboard_show_upstreams"
        | "storage.s3_virtual_hosted"
        | "retention.enabled"
        | "retention.dry_run"
        | "gc.enabled"
        | "gc.dry_run"
        | "rate_limit.enabled"
        | "circuit_breaker.enabled" => {
            let inner = expect_bool(value)?;
            set_scalar(doc, key, TomlValue::from(inner))
        }
        "retention.interval"
        | "storage.answer_timeout_secs"
        | "gc.interval"
        | "gc.grace_secs"
        | "gc.proxy_cache_max_bytes"
        | "rate_limit.auth_rps"
        | "rate_limit.auth_burst"
        | "rate_limit.upload_rps"
        | "rate_limit.upload_burst"
        | "rate_limit.general_rps"
        | "rate_limit.general_burst"
        | "circuit_breaker.failure_threshold"
        | "circuit_breaker.reset_timeout" => {
            let inner = expect_number(value)?;
            let number = i64::try_from(inner)
                .map_err(|_| SettingsError::Invalid(vec![format!("{key} is too large")]))?;
            set_scalar(doc, key, TomlValue::from(number))
        }
        "storage.mode" | "curation.mode" | "curation.quarantine" => {
            let inner = expect_select(value)?;
            set_scalar(doc, key, TomlValue::from(inner.to_string()))
        }
        "retention.rules" => write_retention_rules(doc, expect_json(value)?),
        _ => Err(internal_value_error()),
    }
}

// ── Atomic write ────────────────────────────────────────────────────────────

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct ExistingConfig {
    content: String,
    meta: Option<fs::Metadata>,
}

impl ExistingConfig {
    fn fingerprint(&self) -> String {
        if self.meta.is_some() {
            fingerprint_bytes(self.content.as_bytes())
        } else {
            "missing".to_string()
        }
    }
}

fn read_config_for_write(path: &Path) -> Result<ExistingConfig, SettingsError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SettingsError::Unwritable(format!(
                    "Refusing to write the configuration file {p}: it is a symbolic link. Replace it with a regular file or point NORA_CONFIG_PATH at the real configuration file.",
                    p = path.display()
                )));
            }
            if meta.is_dir() {
                return Err(SettingsError::Unwritable(format!(
                    "Cannot write the configuration file {p}: it is a directory, not a configuration file. Point NORA_CONFIG_PATH at a regular file.",
                    p = path.display()
                )));
            }
            if !meta.is_file() {
                return Err(SettingsError::Unwritable(format!(
                    "Cannot write the configuration file {p}: it is not a regular file. Point NORA_CONFIG_PATH at a regular file.",
                    p = path.display()
                )));
            }
            if !is_writable_config(path) {
                return Err(unwritable(
                    path,
                    "the file is not writable by the NORA process",
                ));
            }
            let content = fs::read_to_string(path).map_err(|e| match e.kind() {
                io::ErrorKind::PermissionDenied => {
                    unwritable(path, "the file is not readable by the NORA process")
                }
                _ => SettingsError::Io(format!(
                    "Cannot read the configuration file {p}: {e}",
                    p = path.display()
                )),
            })?;
            Ok(ExistingConfig {
                content,
                meta: Some(meta),
            })
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if !is_writable_config(path) {
                return Err(unwritable(
                    path,
                    "the file does not exist and its parent directory is not writable by the NORA process",
                ));
            }
            Ok(ExistingConfig {
                content: String::new(),
                meta: None,
            })
        }
        Err(e) => Err(unwritable(path, &format!("cannot inspect the path: {e}"))),
    }
}

fn atomic_write_config(
    path: &Path,
    content: &str,
    original: Option<&fs::Metadata>,
) -> Result<(), SettingsError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let Some(file_name) = path.file_name() else {
        return Err(unwritable(path, "the path has no file name"));
    };
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let counter = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(
        ".{}.tmp-{}-{nanos}-{counter}",
        file_name.to_string_lossy(),
        std::process::id()
    ));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&tmp)
        .map_err(|e| unwritable(path, &temporary_file_error_reason(parent, &e)))?;
    let written = write_temp_file(&mut file, content, original, path);
    if let Err(error) = written {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(error);
    }
    drop(file);
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(unwritable(
            path,
            &format!("cannot replace it with the new contents: {e}"),
        ));
    }
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Why a temporary file could not be created in the configuration directory. The
/// atomic rewrite needs the directory itself to be writable, not just the file.
fn temporary_file_error_reason(parent: &Path, error: &io::Error) -> String {
    format!(
        "cannot create a temporary file in {parent}: {error} — the directory must be writable by the NORA process (chown/chmod {parent} to the service user, or point NORA_CONFIG_PATH into a writable directory)",
        parent = parent.display()
    )
}

fn write_temp_file(
    file: &mut File,
    content: &str,
    original: Option<&fs::Metadata>,
    path: &Path,
) -> Result<(), SettingsError> {
    let io_error = |message: &str, error: io::Error| {
        SettingsError::Io(format!("{message} for {p}: {error}", p = path.display()))
    };
    file.write_all(content.as_bytes())
        .map_err(|e| io_error("Cannot write the temporary configuration file", e))?;
    file.sync_all()
        .map_err(|e| io_error("Cannot sync the temporary configuration file", e))?;
    if let Some(meta) = original {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mode = meta.mode() & 0o7777;
            rustix::fs::fchmod(&mut *file, rustix::fs::Mode::from_raw_mode(mode)).map_err(|e| {
                io_error(
                    "Cannot preserve the configuration file permissions",
                    io::Error::from(e),
                )
            })?;
            let euid = rustix::process::geteuid().as_raw();
            let egid = rustix::process::getegid().as_raw();
            if meta.uid() != euid || meta.gid() != egid {
                rustix::fs::fchown(
                    &mut *file,
                    Some(rustix::process::Uid::from_raw(meta.uid())),
                    Some(rustix::process::Gid::from_raw(meta.gid())),
                )
                .map_err(|e| {
                    unwritable(
                        path,
                        &format!(
                            "cannot preserve its owner (uid {}, gid {}): {e}; run NORA as that owner or chown the file to the NORA user",
                            meta.uid(),
                            meta.gid()
                        ),
                    )
                })?;
            }
        }
        #[cfg(not(unix))]
        {
            let _ = meta;
        }
    }
    file.sync_all()
        .map_err(|e| io_error("Cannot sync the temporary configuration file", e))?;
    Ok(())
}

// ── Applying a settings patch ───────────────────────────────────────────────

fn no_changes() -> Applied {
    Applied {
        restart_required: false,
        curation_reloaded: false,
        warnings: Vec::new(),
        message: "No changes.".to_string(),
    }
}

fn applied_message(restart_required: bool, curation_reloaded: bool) -> String {
    match (restart_required, curation_reloaded) {
        (false, false) => "No changes.".to_string(),
        (true, false) => "Saved. Restart NORA to apply the changes.".to_string(),
        (false, true) => "Saved. Curation policy reloaded.".to_string(),
        (true, true) => {
            "Saved. Curation policy reloaded; restart NORA to apply the remaining changes."
                .to_string()
        }
    }
}

#[cfg(test)]
static SIGHUP_COUNT: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
fn send_sighup() -> Result<(), String> {
    SIGHUP_COUNT.fetch_add(1, Ordering::SeqCst);
    Ok(())
}

#[cfg(not(test))]
fn send_sighup() -> Result<(), String> {
    #[cfg(unix)]
    {
        rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::HUP)
            .map_err(|e| format!("failed to send SIGHUP: {e}"))
    }
    #[cfg(not(unix))]
    {
        Err("SIGHUP is not available on this platform".to_string())
    }
}

#[cfg(test)]
fn sighup_count() -> u64 {
    SIGHUP_COUNT.load(Ordering::SeqCst)
}

/// Apply a `{key: value}` patch of the fields `settings_view` exposes, write the
/// configuration file atomically and report whether a restart (or only a curation
/// reload) is needed.
pub(crate) async fn apply_settings(
    state: &AppState,
    patch: &Map<String, Value>,
) -> Result<Applied, SettingsError> {
    let _guard = write_lock();
    let mut known: Vec<(&'static FieldSpec, &Value)> = Vec::new();
    let mut errors = Vec::new();
    for (key, raw) in patch {
        match field_spec(key) {
            None => errors.push(format!("unknown setting: {key}")),
            Some(spec) if spec.read_only => errors.push(format!("{key} is read-only")),
            Some(spec) => known.push((spec, raw)),
        }
    }
    let mut parsed: Vec<(&'static FieldSpec, ParsedValue)> = Vec::with_capacity(known.len());
    for (spec, raw) in known {
        match parse_patch_value(spec, raw) {
            Ok(value) => parsed.push((spec, value)),
            Err(error) => errors.push(format!("{}: {error}", spec.key)),
        }
    }
    if !errors.is_empty() {
        return Err(SettingsError::Invalid(errors));
    }
    for (spec, _) in &parsed {
        if let Some(env_name) = spec.env.iter().find(|name| env_is_set(name)) {
            return Err(SettingsError::EnvOverridden {
                key: spec.key.to_string(),
                env: (*env_name).to_string(),
            });
        }
    }
    let path = resolve_config_path().ok_or(SettingsError::NoConfigFile)?;
    let saved = load_saved_file();
    let changes: Vec<(&'static FieldSpec, ParsedValue)> = parsed
        .into_iter()
        .filter(|(spec, value)| value_changed(state, spec, saved.as_ref(), value))
        .collect();
    if changes.is_empty() {
        return Ok(no_changes());
    }
    let existing = read_config_for_write(&path)?;
    check_and_record_seen(&path, &existing.fingerprint())?;
    let mut doc = parse_doc(&existing.content)?;
    for (spec, value) in &changes {
        write_setting(&mut doc, spec.key, value)?;
    }
    let new_content = doc.to_string();
    let mut warnings = validate_candidate(&new_content)?;
    atomic_write_config(&path, &new_content, existing.meta.as_ref())?;
    last_seen().insert(path, fingerprint_bytes(new_content.as_bytes()));
    let mut restart_required = changes.iter().any(|(spec, _)| spec.apply == Apply::Restart);
    let curation_changed = changes
        .iter()
        .any(|(spec, _)| spec.key.starts_with("curation."));
    let sighup_effective_changed = changes
        .iter()
        .any(|(spec, _)| spec.key.starts_with("curation.") && spec.apply == Apply::Sighup);
    let mut curation_reloaded = false;
    if curation_changed {
        match send_sighup() {
            Ok(()) => curation_reloaded = sighup_effective_changed,
            Err(error) => {
                warnings.push(format!(
                    "The settings were saved, but the SIGHUP signal to reload curation could not be sent: {error}"
                ));
                if sighup_effective_changed {
                    restart_required = true;
                }
            }
        }
    }
    let message = applied_message(restart_required, curation_reloaded);
    Ok(Applied {
        restart_required,
        curation_reloaded,
        warnings,
        message,
    })
}

// ── Upstream formats ────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq)]
enum FlatKind {
    Generic,
    Maven,
    Pypi,
    Composer,
    Npm,
    Docker,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ListStyle {
    Array,
    Tables,
}

#[derive(Default, Clone, PartialEq, Eq)]
struct EntryData {
    url: String,
    auth: Option<String>,
    name: Option<String>,
    ignore_version: bool,
    explicit: bool,
    scopes: Vec<String>,
    auth_bearer_env: Option<String>,
    prefix: Option<String>,
    namespace: Option<String>,
    namespaces: Vec<String>,
    metadata_ttl: Option<i64>,
}

fn format_table_key(format: RegistryType) -> Option<&'static str> {
    match format {
        RegistryType::Docker => Some("docker"),
        RegistryType::Maven => Some("maven"),
        RegistryType::Npm => Some("npm"),
        RegistryType::Cargo => Some("cargo"),
        RegistryType::PyPI => Some("pypi"),
        RegistryType::Go => Some("go"),
        RegistryType::Raw => None,
        RegistryType::Gems => Some("gems"),
        RegistryType::Terraform => Some("terraform"),
        RegistryType::Ansible => Some("ansible"),
        RegistryType::Nuget => Some("nuget"),
        RegistryType::PubDart => Some("pub_dart"),
        RegistryType::Conan => Some("conan"),
        RegistryType::Rpm => Some("rpm"),
        RegistryType::Deb => Some("deb"),
        RegistryType::Apk => Some("apk"),
        RegistryType::Openwrt => Some("openwrt"),
        RegistryType::Cpan => Some("cpan"),
        RegistryType::Composer => Some("composer"),
        RegistryType::HuggingFace => Some("hf"),
    }
}

fn flat_kind(format: RegistryType) -> Option<FlatKind> {
    match format {
        RegistryType::Maven => Some(FlatKind::Maven),
        RegistryType::PyPI => Some(FlatKind::Pypi),
        RegistryType::Composer => Some(FlatKind::Composer),
        RegistryType::Npm => Some(FlatKind::Npm),
        RegistryType::Docker => Some(FlatKind::Docker),
        RegistryType::Raw
        | RegistryType::Rpm
        | RegistryType::Deb
        | RegistryType::Apk
        | RegistryType::Openwrt => None,
        _ => Some(FlatKind::Generic),
    }
}

fn flat_list_key(format: RegistryType) -> Option<&'static str> {
    match format {
        RegistryType::Raw => None,
        RegistryType::Docker => Some("upstreams"),
        RegistryType::Rpm | RegistryType::Deb | RegistryType::Apk | RegistryType::Openwrt => None,
        _ => Some("proxies"),
    }
}

fn is_repo_map(format: RegistryType) -> bool {
    matches!(
        format,
        RegistryType::Rpm | RegistryType::Deb | RegistryType::Apk | RegistryType::Openwrt
    )
}

fn proxies_env_vars(format: RegistryType) -> &'static [&'static str] {
    match format {
        RegistryType::Docker => &["NORA_DOCKER_PROXIES", "NORA_DOCKER_UPSTREAMS"],
        RegistryType::Maven => &["NORA_MAVEN_PROXIES"],
        RegistryType::Npm => &[],
        RegistryType::Cargo => &["NORA_CARGO_PROXIES"],
        RegistryType::PyPI => &["NORA_PYPI_PROXIES"],
        RegistryType::Go => &["NORA_GO_PROXIES"],
        RegistryType::Raw => &[],
        RegistryType::Gems => &["NORA_GEMS_PROXIES"],
        RegistryType::Terraform => &["NORA_TF_PROXIES"],
        RegistryType::Ansible => &["NORA_ANSIBLE_PROXIES"],
        RegistryType::Nuget => &["NORA_NUGET_PROXIES"],
        RegistryType::PubDart => &["NORA_PUB_PROXIES"],
        RegistryType::Conan => &["NORA_CONAN_PROXIES"],
        RegistryType::Rpm => &["NORA_RPM_PROXIES"],
        RegistryType::Deb => &["NORA_DEB_PROXIES"],
        RegistryType::Apk => &["NORA_APK_PROXIES"],
        RegistryType::Openwrt => &["NORA_OPENWRT_PROXIES"],
        RegistryType::Cpan => &["NORA_CPAN_PROXIES"],
        RegistryType::Composer => &["NORA_COMPOSER_PROXIES"],
        RegistryType::HuggingFace => &["NORA_HF_PROXIES"],
    }
}

fn legacy_proxy_env(format: RegistryType) -> (Option<&'static str>, Option<&'static str>) {
    match format {
        RegistryType::Cargo => (Some("NORA_CARGO_PROXY"), Some("NORA_CARGO_PROXY_AUTH")),
        RegistryType::Go => (Some("NORA_GO_PROXY"), Some("NORA_GO_PROXY_AUTH")),
        RegistryType::Gems => (Some("NORA_GEMS_PROXY"), Some("NORA_GEMS_PROXY_AUTH")),
        RegistryType::Terraform => (Some("NORA_TF_PROXY"), Some("NORA_TF_PROXY_AUTH")),
        RegistryType::Ansible => (Some("NORA_ANSIBLE_PROXY"), Some("NORA_ANSIBLE_PROXY_AUTH")),
        RegistryType::Nuget => (Some("NORA_NUGET_PROXY"), Some("NORA_NUGET_PROXY_AUTH")),
        RegistryType::PubDart => (Some("NORA_PUB_PROXY"), Some("NORA_PUB_PROXY_AUTH")),
        RegistryType::Conan => (Some("NORA_CONAN_PROXY"), Some("NORA_CONAN_PROXY_AUTH")),
        RegistryType::Cpan => (Some("NORA_CPAN_PROXY"), Some("NORA_CPAN_PROXY_AUTH")),
        RegistryType::HuggingFace => (Some("NORA_HF_PROXY"), None),
        RegistryType::PyPI => (Some("NORA_PYPI_PROXY"), Some("NORA_PYPI_PROXY_AUTH")),
        RegistryType::Composer => (
            Some("NORA_COMPOSER_PROXY"),
            Some("NORA_COMPOSER_PROXY_AUTH"),
        ),
        RegistryType::Npm => (Some("NORA_NPM_PROXY"), Some("NORA_NPM_PROXY_AUTH")),
        _ => (None, None),
    }
}

fn proxy_entry_data(entry: &crate::config::ProxyEntry) -> EntryData {
    EntryData {
        url: entry.url().to_string(),
        auth: entry.auth().map(str::to_string),
        name: entry.name().map(str::to_string),
        ignore_version: entry.ignore_version(),
        explicit: entry.explicit(),
        ..EntryData::default()
    }
}

fn flat_entries(cfg: &Config, format: RegistryType) -> Vec<EntryData> {
    match format {
        RegistryType::Cargo => cfg.cargo.upstreams().iter().map(proxy_entry_data).collect(),
        RegistryType::Go => cfg.go.upstreams().iter().map(proxy_entry_data).collect(),
        RegistryType::Gems => cfg.gems.upstreams().iter().map(proxy_entry_data).collect(),
        RegistryType::Terraform => cfg
            .terraform
            .upstreams()
            .iter()
            .map(proxy_entry_data)
            .collect(),
        RegistryType::Ansible => cfg
            .ansible
            .upstreams()
            .iter()
            .map(proxy_entry_data)
            .collect(),
        RegistryType::Nuget => cfg.nuget.upstreams().iter().map(proxy_entry_data).collect(),
        RegistryType::PubDart => cfg
            .pub_dart
            .upstreams()
            .iter()
            .map(proxy_entry_data)
            .collect(),
        RegistryType::Conan => cfg.conan.upstreams().iter().map(proxy_entry_data).collect(),
        RegistryType::Cpan => cfg.cpan.upstreams().iter().map(proxy_entry_data).collect(),
        RegistryType::HuggingFace => cfg.hf.upstreams().iter().map(proxy_entry_data).collect(),
        RegistryType::Maven => cfg
            .maven
            .proxies
            .iter()
            .map(|proxy| EntryData {
                url: proxy.url().to_string(),
                auth: proxy.auth().map(str::to_string),
                name: proxy.name().map(str::to_string),
                ignore_version: proxy.ignore_version(),
                explicit: proxy.explicit(),
                ..EntryData::default()
            })
            .collect(),
        RegistryType::PyPI => cfg
            .pypi
            .upstreams()
            .iter()
            .map(|proxy| EntryData {
                url: proxy.url().to_string(),
                auth: proxy.auth().map(str::to_string),
                name: proxy.name().map(str::to_string),
                ignore_version: proxy.ignore_version(),
                explicit: proxy.explicit(),
                ..EntryData::default()
            })
            .collect(),
        RegistryType::Composer => cfg
            .composer
            .upstreams()
            .iter()
            .map(|proxy| EntryData {
                url: proxy.url().to_string(),
                auth: proxy.auth().map(str::to_string),
                name: proxy.name().map(str::to_string),
                ignore_version: proxy.ignore_version(),
                explicit: proxy.explicit(),
                ..EntryData::default()
            })
            .collect(),
        RegistryType::Npm => {
            if cfg.npm.proxies.is_empty() {
                let Some(url) = cfg.npm.proxy.as_deref() else {
                    return Vec::new();
                };
                vec![EntryData {
                    url: url.to_string(),
                    auth: crate::secrets::expose_opt(&cfg.npm.proxy_auth).map(str::to_string),
                    ..EntryData::default()
                }]
            } else {
                cfg.npm
                    .proxies
                    .iter()
                    .map(|entry| match entry {
                        crate::config::NpmProxyEntry::Simple(url) => EntryData {
                            url: url.clone(),
                            ..EntryData::default()
                        },
                        crate::config::NpmProxyEntry::Full(proxy) => EntryData {
                            url: proxy.url.clone(),
                            auth: crate::secrets::expose_opt(&proxy.auth).map(str::to_string),
                            name: proxy.name.clone(),
                            ignore_version: proxy.ignore_version,
                            explicit: proxy.explicit,
                            scopes: proxy.scopes.clone(),
                            auth_bearer_env: proxy.auth_bearer_env.clone(),
                            ..EntryData::default()
                        },
                    })
                    .collect()
            }
        }
        RegistryType::Docker => cfg
            .docker
            .upstreams
            .iter()
            .map(|upstream| EntryData {
                url: upstream.url.clone(),
                auth: crate::secrets::expose_opt(&upstream.auth).map(str::to_string),
                name: upstream.name.clone(),
                ignore_version: upstream.ignore_version,
                explicit: upstream.explicit,
                prefix: upstream.prefix.clone(),
                namespace: upstream.namespace.clone(),
                namespaces: upstream.namespaces.clone(),
                metadata_ttl: upstream.metadata_ttl,
                ..EntryData::default()
            })
            .collect(),
        RegistryType::Raw
        | RegistryType::Rpm
        | RegistryType::Deb
        | RegistryType::Apk
        | RegistryType::Openwrt => Vec::new(),
    }
}

fn repo_entries(cfg: &Config, format: RegistryType) -> Vec<(String, Vec<EntryData>)> {
    let map = match format {
        RegistryType::Rpm => &cfg.rpm.proxies,
        RegistryType::Deb => &cfg.deb.proxies,
        RegistryType::Apk => &cfg.apk.proxies,
        RegistryType::Openwrt => &cfg.openwrt.proxies,
        _ => return Vec::new(),
    };
    map.iter()
        .map(|(repo, entry)| {
            let entries = entry
                .entries()
                .into_iter()
                .map(|upstream| EntryData {
                    url: upstream.url.to_string(),
                    auth: upstream.auth.map(str::to_string),
                    name: upstream.name.map(str::to_string),
                    ignore_version: upstream.ignore_version,
                    explicit: upstream.explicit,
                    ..EntryData::default()
                })
                .collect();
            (repo.clone(), entries)
        })
        .collect()
}

fn upstream_extra(format: RegistryType, entry: &EntryData) -> Value {
    match format {
        RegistryType::Npm => {
            let mut map = Map::new();
            map.insert(
                "scopes".to_string(),
                Value::Array(entry.scopes.iter().cloned().map(Value::String).collect()),
            );
            map.insert(
                "auth_bearer_env".to_string(),
                match &entry.auth_bearer_env {
                    Some(name) => Value::String(name.clone()),
                    None => Value::Null,
                },
            );
            Value::Object(map)
        }
        RegistryType::Docker => {
            let mut map = Map::new();
            map.insert(
                "prefix".to_string(),
                entry.prefix.clone().map_or(Value::Null, Value::String),
            );
            map.insert(
                "namespace".to_string(),
                entry.namespace.clone().map_or(Value::Null, Value::String),
            );
            map.insert(
                "namespaces".to_string(),
                Value::Array(
                    entry
                        .namespaces
                        .iter()
                        .cloned()
                        .map(Value::String)
                        .collect(),
                ),
            );
            map.insert(
                "metadata_ttl".to_string(),
                entry.metadata_ttl.map_or(Value::Null, Value::from),
            );
            Value::Object(map)
        }
        _ => Value::Object(Map::new()),
    }
}

fn build_entry(
    format: RegistryType,
    index: usize,
    name: String,
    entry: &EntryData,
) -> UpstreamEntry {
    let has_credential =
        entry.auth.is_some() || (format == RegistryType::Npm && entry.auth_bearer_env.is_some());
    UpstreamEntry {
        index,
        name,
        url: crate::url_userinfo::masked(&entry.url).into_owned(),
        auth: has_credential.then(|| CREDENTIAL_MASK.to_string()),
        ignore_version: entry.ignore_version,
        explicit: entry.explicit,
        extra: upstream_extra(format, entry),
        share_percent: 0.0,
    }
}

fn add_field(key: &str, kind: FieldKind, value: Value, secret: bool) -> Field {
    Field {
        key: key.to_string(),
        kind,
        value,
        options: Vec::new(),
        env: Vec::new(),
        overridden: false,
        pending_restart: false,
        apply: Apply::Restart,
        read_only: false,
        secret,
    }
}

fn add_fields(format: RegistryType) -> Vec<Field> {
    let mut fields = Vec::new();
    if is_repo_map(format) {
        fields.push(add_field("group", FieldKind::Text, Value::Null, false));
    }
    fields.push(add_field("url", FieldKind::Text, Value::Null, false));
    fields.push(add_field("auth", FieldKind::Text, Value::Null, true));
    fields.push(add_field("name", FieldKind::Text, Value::Null, false));
    fields.push(add_field(
        "ignore_version",
        FieldKind::Bool,
        Value::Bool(false),
        false,
    ));
    fields.push(add_field(
        "explicit",
        FieldKind::Bool,
        Value::Bool(false),
        false,
    ));
    match format {
        RegistryType::Npm => {
            fields.push(add_field(
                "scopes",
                FieldKind::Json,
                Value::Array(Vec::new()),
                false,
            ));
            fields.push(add_field(
                "auth_bearer_env",
                FieldKind::Text,
                Value::Null,
                false,
            ));
        }
        RegistryType::Docker => {
            fields.push(add_field("prefix", FieldKind::Text, Value::Null, false));
            fields.push(add_field("namespace", FieldKind::Text, Value::Null, false));
            fields.push(add_field(
                "namespaces",
                FieldKind::Json,
                Value::Array(Vec::new()),
                false,
            ));
            fields.push(add_field(
                "metadata_ttl",
                FieldKind::Number,
                Value::Null,
                false,
            ));
        }
        _ => {}
    }
    fields
}

fn package_sources_of(cfg: &Config, format: RegistryType) -> &[PackageSourceRule] {
    match format {
        RegistryType::Docker => &cfg.docker.package_sources,
        RegistryType::Maven => &cfg.maven.package_sources,
        RegistryType::Npm => &cfg.npm.package_sources,
        RegistryType::Cargo => &cfg.cargo.package_sources,
        RegistryType::PyPI => &cfg.pypi.package_sources,
        RegistryType::Go => &cfg.go.package_sources,
        RegistryType::Gems => &cfg.gems.package_sources,
        RegistryType::Terraform => &cfg.terraform.package_sources,
        RegistryType::Ansible => &cfg.ansible.package_sources,
        RegistryType::Nuget => &cfg.nuget.package_sources,
        RegistryType::PubDart => &cfg.pub_dart.package_sources,
        RegistryType::Conan => &cfg.conan.package_sources,
        RegistryType::Cpan => &cfg.cpan.package_sources,
        RegistryType::Composer => &cfg.composer.package_sources,
        RegistryType::HuggingFace => &cfg.hf.package_sources,
        RegistryType::Rpm
        | RegistryType::Deb
        | RegistryType::Apk
        | RegistryType::Openwrt
        | RegistryType::Raw => &[],
    }
}

fn source_order_of(cfg: &Config, format: RegistryType) -> Option<&[String]> {
    match format {
        RegistryType::Docker => cfg.docker.source_order.as_deref(),
        RegistryType::Maven => cfg.maven.source_order.as_deref(),
        RegistryType::Npm => cfg.npm.source_order.as_deref(),
        RegistryType::Cargo => cfg.cargo.source_order.as_deref(),
        RegistryType::PyPI => cfg.pypi.source_order.as_deref(),
        RegistryType::Go => cfg.go.source_order.as_deref(),
        RegistryType::Gems => cfg.gems.source_order.as_deref(),
        RegistryType::Terraform => cfg.terraform.source_order.as_deref(),
        RegistryType::Ansible => cfg.ansible.source_order.as_deref(),
        RegistryType::Nuget => cfg.nuget.source_order.as_deref(),
        RegistryType::PubDart => cfg.pub_dart.source_order.as_deref(),
        RegistryType::Conan => cfg.conan.source_order.as_deref(),
        RegistryType::Cpan => cfg.cpan.source_order.as_deref(),
        RegistryType::Composer => cfg.composer.source_order.as_deref(),
        RegistryType::HuggingFace => cfg.hf.source_order.as_deref(),
        RegistryType::Rpm
        | RegistryType::Deb
        | RegistryType::Apk
        | RegistryType::Openwrt
        | RegistryType::Raw => None,
    }
}

fn source_model_pending(format: RegistryType, running: &Config, saved: &Config) -> bool {
    if is_repo_map(format) {
        return repo_entries(running, format) != repo_entries(saved, format);
    }
    flat_entries(running, format) != flat_entries(saved, format)
        || crate::sources::effective_source_names_for_config(running, format)
            != crate::sources::effective_source_names_for_config(saved, format)
        || package_sources_of(running, format) != package_sources_of(saved, format)
}

fn build_source_view(
    format: RegistryType,
    source: crate::sources::Source,
    entry: Option<&EntryData>,
) -> UpstreamSource {
    if source.local {
        return UpstreamSource {
            name: source.name,
            local: true,
            url: None,
            auth: None,
            ignore_version: true,
            explicit: false,
            upstream_index: None,
            extra: Value::Object(Map::new()),
            share_percent: 0.0,
        };
    }
    let has_credential = entry.is_some_and(|entry| {
        entry.auth.is_some() || (format == RegistryType::Npm && entry.auth_bearer_env.is_some())
    });
    UpstreamSource {
        name: source.name,
        local: false,
        url: entry.map(|entry| crate::url_userinfo::masked(&entry.url).into_owned()),
        auth: has_credential.then(|| CREDENTIAL_MASK.to_string()),
        ignore_version: source.ignore_version,
        explicit: source.explicit,
        upstream_index: source.upstream_index,
        extra: entry
            .map(|entry| upstream_extra(format, entry))
            .unwrap_or_else(|| Value::Object(Map::new())),
        share_percent: 0.0,
    }
}

/// The upstream panel view for one format. It shows the saved configuration file when it
/// can be read (so a change that still needs a restart is visible), and falls back to the
/// running configuration when the list is overridden by its environment variable or the
/// file cannot be read. Credentials are always masked.
pub(crate) fn upstreams_view(
    state: &AppState,
    format: RegistryType,
) -> Result<UpstreamsView, SettingsError> {
    if let Some(path) = resolve_config_path() {
        record_seen_current(&path);
    }
    let supported = !matches!(format, RegistryType::Raw);
    let env: Vec<String> = proxies_env_vars(format)
        .iter()
        .map(|name| (*name).to_string())
        .collect();
    let overridden = env.iter().any(|name| env_is_set(name));
    let saved_file = if supported { load_saved_file() } else { None };
    let entries_config: &Config = if overridden {
        &state.config
    } else {
        saved_file
            .as_ref()
            .map(|file| &file.cfg)
            .unwrap_or_else(|| state.config.as_ref())
    };
    let pending_restart = if !supported {
        false
    } else {
        match &saved_file {
            Some(file) if !overridden => source_model_pending(format, &state.config, &file.cfg),
            _ => false,
        }
    };
    let flat_entries_for_view = if supported && !is_repo_map(format) {
        flat_entries(entries_config, format)
    } else {
        Vec::new()
    };
    let mut sources: Vec<UpstreamSource> = if supported && !is_repo_map(format) {
        crate::sources::sources_for_config(entries_config, format)
            .into_iter()
            .map(|source| {
                let entry = source
                    .upstream_index
                    .and_then(|index| flat_entries_for_view.get(index));
                build_source_view(format, source, entry)
            })
            .collect()
    } else {
        Vec::new()
    };
    let source_names: Vec<String> = sources.iter().map(|source| source.name.clone()).collect();
    let rules: Vec<PackageRuleView> = if supported && !is_repo_map(format) {
        package_sources_of(entries_config, format)
            .iter()
            .enumerate()
            .map(|(index, rule)| PackageRuleView {
                index,
                pattern: rule.pattern.clone(),
                sources: rule.sources.clone(),
            })
            .collect()
    } else {
        Vec::new()
    };
    let mut groups = if !supported {
        Vec::new()
    } else if is_repo_map(format) {
        let repo_sources = crate::sources::sources_for_config(entries_config, format);
        let mut offset = 0usize;
        repo_entries(entries_config, format)
            .into_iter()
            .map(|(repo, entries)| {
                let group_entries = entries
                    .iter()
                    .enumerate()
                    .map(|(index, entry)| {
                        let name = repo_sources
                            .get(offset + index)
                            .map(|source| source.name.clone())
                            .unwrap_or_else(|| default_entry_name(entry, offset + index));
                        build_entry(format, index, name, entry)
                    })
                    .collect();
                offset += entries.len();
                UpstreamGroup {
                    name: Some(repo),
                    entries: group_entries,
                }
            })
            .collect()
    } else {
        Vec::new()
    };
    // Activity shares (since restart): per registry for flat formats, per repository for the
    // repository-routed formats, and for Docker per prefix group (the local source belongs to
    // the default repository).
    let counts = state.activity.source_counts(format.as_str());
    let share = |count: u64, total: u64| -> f64 {
        if total == 0 {
            0.0
        } else {
            count as f64 / total as f64 * 100.0
        }
    };
    if format == RegistryType::Docker {
        let prefix_of = |source: &UpstreamSource| -> Option<String> {
            if source.local {
                return None;
            }
            source
                .extra
                .get("prefix")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|prefix| !prefix.is_empty())
                .map(str::to_string)
        };
        let mut keys: Vec<Option<String>> = Vec::new();
        for source in &sources {
            let key = prefix_of(source);
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
        for key in keys {
            let total: u64 = sources
                .iter()
                .filter(|source| prefix_of(source) == key)
                .map(|source| counts.get(&source.name).copied().unwrap_or(0))
                .sum();
            for source in sources.iter_mut().filter(|source| prefix_of(source) == key) {
                source.share_percent = share(counts.get(&source.name).copied().unwrap_or(0), total);
            }
        }
    } else if is_repo_map(format) {
        for group in groups.iter_mut() {
            let total: u64 = group
                .entries
                .iter()
                .map(|entry| counts.get(&entry.name).copied().unwrap_or(0))
                .sum();
            for entry in group.entries.iter_mut() {
                entry.share_percent = share(counts.get(&entry.name).copied().unwrap_or(0), total);
            }
        }
    } else {
        let total: u64 = sources
            .iter()
            .map(|source| counts.get(&source.name).copied().unwrap_or(0))
            .sum();
        for source in sources.iter_mut() {
            source.share_percent = share(counts.get(&source.name).copied().unwrap_or(0), total);
        }
    }
    Ok(UpstreamsView {
        format: format.as_str().to_string(),
        supported,
        sources,
        source_names,
        rules,
        env,
        overridden,
        groups,
        add_fields: if supported {
            add_fields(format)
        } else {
            Vec::new()
        },
        apply: Apply::Restart,
        pending_restart,
    })
}

fn default_entry_name(entry: &EntryData, index: usize) -> String {
    match entry
        .name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
    {
        Some(name) => name.to_string(),
        None => {
            let base = crate::sources::default_source_name(&entry.url);
            if base == "upstream" {
                format!("upstream-{}", index + 1)
            } else {
                base
            }
        }
    }
}

fn unsupported_upstreams(format: RegistryType) -> SettingsError {
    SettingsError::Invalid(vec![format!(
        "{} has no configurable upstreams",
        format.as_str()
    )])
}

fn upstream_list_key(format: RegistryType) -> String {
    let table = format_table_key(format).unwrap_or(format.as_str());
    let field = flat_list_key(format).unwrap_or("proxies");
    format!("{table}.{field}")
}

fn reject_env_override(key: String, vars: &[&str]) -> Result<(), SettingsError> {
    if let Some(env_name) = vars.iter().find(|name| env_is_set(name)) {
        return Err(SettingsError::EnvOverridden {
            key,
            env: (*env_name).to_string(),
        });
    }
    Ok(())
}

fn read_for_upstream_write(
    format: RegistryType,
) -> Result<(PathBuf, ExistingConfig, DocumentMut), SettingsError> {
    let path = resolve_config_path().ok_or(SettingsError::NoConfigFile)?;
    let existing = read_config_for_write(&path)?;
    check_and_record_seen(&path, &existing.fingerprint())?;
    let doc = parse_doc(&existing.content)?;
    let _ = format;
    Ok((path, existing, doc))
}

fn finish_upstream_write(
    path: &Path,
    existing: &ExistingConfig,
    doc: &DocumentMut,
) -> Result<Applied, SettingsError> {
    let new_content = doc.to_string();
    let warnings = validate_candidate(&new_content)?;
    atomic_write_config(path, &new_content, existing.meta.as_ref())?;
    last_seen().insert(
        path.to_path_buf(),
        fingerprint_bytes(new_content.as_bytes()),
    );
    Ok(Applied {
        restart_required: true,
        curation_reloaded: false,
        warnings,
        message: applied_message(true, false),
    })
}

struct AddPayload {
    group: Option<String>,
    entry: EntryData,
}

struct UpdatePayload {
    group: Option<String>,
    /// None keeps the current name, Some(None) clears the explicit name, Some(Some(name)) sets it.
    name: Option<Option<String>>,
    /// Some(auth) replaces the credential; None keeps the stored one.
    auth: Option<String>,
    ignore_version: Option<bool>,
    explicit: Option<bool>,
}

fn body_trimmed_string(
    body: &Map<String, Value>,
    key: &str,
    errors: &mut Vec<String>,
) -> Option<String> {
    match body.get(key) {
        None => None,
        Some(Value::Null) => None,
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Some(_) => {
            errors.push(format!("{key} must be a string"));
            None
        }
    }
}

fn body_string_list(body: &Map<String, Value>, key: &str, errors: &mut Vec<String>) -> Vec<String> {
    match body.get(key) {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(text)) => text
            .split([',', ';'])
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(str::to_string)
            .collect(),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::String(text) => {
                        let trimmed = text.trim();
                        if !trimmed.is_empty() {
                            out.push(trimmed.to_string());
                        }
                    }
                    _ => {
                        errors.push(format!("{key} must be a list of strings"));
                        return Vec::new();
                    }
                }
            }
            out
        }
        Some(_) => {
            errors.push(format!("{key} must be a list of strings"));
            Vec::new()
        }
    }
}

fn body_optional_i64(
    body: &Map<String, Value>,
    key: &str,
    errors: &mut Vec<String>,
) -> Option<i64> {
    match body.get(key) {
        None | Some(Value::Null) => None,
        Some(Value::Number(number)) => match number.as_i64() {
            Some(value) => Some(value),
            None => {
                errors.push(format!("{key} must be an integer"));
                None
            }
        },
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return None;
            }
            match trimmed.parse::<i64>() {
                Ok(value) => Some(value),
                Err(_) => {
                    errors.push(format!("{key} must be an integer"));
                    None
                }
            }
        }
        Some(_) => {
            errors.push(format!("{key} must be an integer"));
            None
        }
    }
}

fn body_bool(body: &Map<String, Value>, key: &str, errors: &mut Vec<String>) -> Option<bool> {
    match body.get(key) {
        None | Some(Value::Null) => None,
        Some(Value::Bool(value)) => Some(*value),
        Some(_) => {
            errors.push(format!("{key} must be a boolean"));
            None
        }
    }
}

fn parse_add_payload(
    format: RegistryType,
    group: Option<&str>,
    body: &Map<String, Value>,
) -> Result<AddPayload, SettingsError> {
    let mut errors = Vec::new();
    let mut allowed: Vec<&str> = vec!["group", "url", "auth", "name", "ignore_version", "explicit"];
    match format {
        RegistryType::Npm => allowed.extend(["scopes", "auth_bearer_env"]),
        RegistryType::Docker => {
            allowed.extend(["prefix", "namespace", "namespaces", "metadata_ttl"])
        }
        _ => {}
    }
    for key in body.keys() {
        if !allowed.contains(&key.as_str()) {
            errors.push(format!("unknown field: {key}"));
        }
    }
    let group_param = group
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let group_body = body_trimmed_string(body, "group", &mut errors);
    if let (Some(left), Some(right)) = (&group_param, &group_body) {
        if left != right {
            errors.push("group is given twice with different values".to_string());
        }
    }
    let effective_group = group_param.or(group_body);
    let url = match body.get("url") {
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                errors.push("url must not be empty".to_string());
                String::new()
            } else {
                trimmed.to_string()
            }
        }
        Some(_) => {
            errors.push("url must be a string".to_string());
            String::new()
        }
        None => {
            errors.push("url is required".to_string());
            String::new()
        }
    };
    let auth = body_trimmed_string(body, "auth", &mut errors);
    let name = body_trimmed_string(body, "name", &mut errors);
    let ignore_version = body_bool(body, "ignore_version", &mut errors).unwrap_or(false);
    let explicit = body_bool(body, "explicit", &mut errors).unwrap_or(false);
    let mut entry = EntryData {
        url,
        auth,
        name,
        ignore_version,
        explicit,
        ..EntryData::default()
    };
    match format {
        RegistryType::Npm => {
            entry.scopes = body_string_list(body, "scopes", &mut errors);
            entry.auth_bearer_env = body_trimmed_string(body, "auth_bearer_env", &mut errors);
        }
        RegistryType::Docker => {
            entry.prefix = body_trimmed_string(body, "prefix", &mut errors);
            entry.namespace = body_trimmed_string(body, "namespace", &mut errors);
            entry.namespaces = body_string_list(body, "namespaces", &mut errors);
            entry.metadata_ttl = body_optional_i64(body, "metadata_ttl", &mut errors);
        }
        _ => {}
    }
    let group = if is_repo_map(format) {
        match effective_group {
            Some(repo) => Some(repo),
            None => {
                errors.push("group (repository name) is required".to_string());
                None
            }
        }
    } else {
        if effective_group.is_some() {
            errors.push("this format has no repository groups".to_string());
        }
        None
    };
    if !errors.is_empty() {
        return Err(SettingsError::Invalid(errors));
    }
    Ok(AddPayload { group, entry })
}

fn parse_update_payload(
    format: RegistryType,
    group: Option<&str>,
    body: &Map<String, Value>,
) -> Result<UpdatePayload, SettingsError> {
    let mut errors = Vec::new();
    let allowed: Vec<&str> = vec!["group", "name", "auth", "ignore_version", "explicit"];
    for key in body.keys() {
        if !allowed.contains(&key.as_str()) {
            errors.push(format!("unknown field: {key}"));
        }
    }
    let group_param = group
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let group_body = body_trimmed_string(body, "group", &mut errors);
    if let (Some(left), Some(right)) = (&group_param, &group_body) {
        if left != right {
            errors.push("group is given twice with different values".to_string());
        }
    }
    let effective_group = group_param.or(group_body);
    let name = match body.get("name") {
        None => None,
        Some(Value::Null) => Some(None),
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            Some((!trimmed.is_empty()).then(|| trimmed.to_string()))
        }
        Some(_) => {
            errors.push("name must be a string".to_string());
            None
        }
    };
    let auth = body_trimmed_string(body, "auth", &mut errors);
    let ignore_version = body_bool(body, "ignore_version", &mut errors);
    let explicit = body_bool(body, "explicit", &mut errors);
    let group = if is_repo_map(format) {
        match effective_group {
            Some(repo) => Some(repo),
            None => {
                errors.push("group (repository name) is required".to_string());
                None
            }
        }
    } else {
        if effective_group.is_some() {
            errors.push("this format has no repository groups".to_string());
        }
        None
    };
    if !errors.is_empty() {
        return Err(SettingsError::Invalid(errors));
    }
    Ok(UpdatePayload {
        group,
        name,
        auth,
        ignore_version,
        explicit,
    })
}

fn string_array_toml(items: &[String]) -> TomlValue {
    string_array(items)
}

fn insert_entry_meta<F: FnMut(&str, TomlValue)>(mut insert: F, entry: &EntryData) {
    if let Some(name) = &entry.name {
        insert("name", TomlValue::from(name.clone()));
    }
    if entry.ignore_version {
        insert("ignore_version", TomlValue::from(true));
    }
    if entry.explicit {
        insert("explicit", TomlValue::from(true));
    }
}

fn insert_docker_fields<F: FnMut(&str, TomlValue)>(mut insert: F, entry: &EntryData) {
    insert("url", TomlValue::from(entry.url.clone()));
    if let Some(auth) = &entry.auth {
        insert("auth", TomlValue::from(auth.clone()));
    }
    if let Some(prefix) = &entry.prefix {
        insert("prefix", TomlValue::from(prefix.clone()));
    }
    if let Some(namespace) = &entry.namespace {
        insert("namespace", TomlValue::from(namespace.clone()));
    }
    if !entry.namespaces.is_empty() {
        insert("namespaces", string_array_toml(&entry.namespaces));
    }
    if let Some(ttl) = entry.metadata_ttl {
        insert("metadata_ttl", TomlValue::from(ttl));
    }
    insert_entry_meta(insert, entry);
}

fn entry_to_value(format: RegistryType, entry: &EntryData) -> TomlValue {
    match format {
        RegistryType::Npm => {
            if entry.auth.is_none()
                && entry.auth_bearer_env.is_none()
                && entry.scopes.is_empty()
                && entry.name.is_none()
                && !entry.ignore_version
                && !entry.explicit
            {
                TomlValue::from(entry.url.clone())
            } else {
                let mut table = InlineTable::new();
                table.insert("url".to_string(), TomlValue::from(entry.url.clone()));
                if !entry.scopes.is_empty() {
                    table.insert("scopes".to_string(), string_array(&entry.scopes));
                }
                if let Some(auth) = &entry.auth {
                    table.insert("auth".to_string(), TomlValue::from(auth.clone()));
                }
                if let Some(env_name) = &entry.auth_bearer_env {
                    table.insert(
                        "auth_bearer_env".to_string(),
                        TomlValue::from(env_name.clone()),
                    );
                }
                insert_entry_meta(
                    |key, value| {
                        table.insert(key.to_string(), value);
                    },
                    entry,
                );
                TomlValue::InlineTable(table)
            }
        }
        RegistryType::Docker => {
            let mut table = InlineTable::new();
            insert_docker_fields(
                |key, value| {
                    table.insert(key.to_string(), value);
                },
                entry,
            );
            TomlValue::InlineTable(table)
        }
        _ => {
            if entry.auth.is_some()
                || entry.name.is_some()
                || entry.ignore_version
                || entry.explicit
            {
                let mut table = InlineTable::new();
                table.insert("url".to_string(), TomlValue::from(entry.url.clone()));
                if let Some(auth) = &entry.auth {
                    table.insert("auth".to_string(), TomlValue::from(auth.clone()));
                }
                insert_entry_meta(
                    |key, value| {
                        table.insert(key.to_string(), value);
                    },
                    entry,
                );
                TomlValue::InlineTable(table)
            } else {
                TomlValue::from(entry.url.clone())
            }
        }
    }
}

fn entry_to_table(format: RegistryType, entry: &EntryData) -> Table {
    let mut table = Table::new();
    match format {
        RegistryType::Docker => insert_docker_fields(
            |key, value| {
                table.insert(key, Item::Value(value));
            },
            entry,
        ),
        RegistryType::Npm => {
            table.insert("url", Item::Value(TomlValue::from(entry.url.clone())));
            if !entry.scopes.is_empty() {
                table.insert("scopes", Item::Value(string_array(&entry.scopes)));
            }
            if let Some(auth) = &entry.auth {
                table.insert("auth", Item::Value(TomlValue::from(auth.clone())));
            }
            if let Some(env_name) = &entry.auth_bearer_env {
                table.insert(
                    "auth_bearer_env",
                    Item::Value(TomlValue::from(env_name.clone())),
                );
            }
            if let Some(name) = &entry.name {
                table.insert("name", Item::Value(TomlValue::from(name.clone())));
            }
            if entry.ignore_version {
                table.insert("ignore_version", Item::Value(TomlValue::from(true)));
            }
            if entry.explicit {
                table.insert("explicit", Item::Value(TomlValue::from(true)));
            }
        }
        _ => {
            table.insert("url", Item::Value(TomlValue::from(entry.url.clone())));
            if let Some(auth) = &entry.auth {
                table.insert("auth", Item::Value(TomlValue::from(auth.clone())));
            }
            if let Some(name) = &entry.name {
                table.insert("name", Item::Value(TomlValue::from(name.clone())));
            }
            if entry.ignore_version {
                table.insert("ignore_version", Item::Value(TomlValue::from(true)));
            }
            if entry.explicit {
                table.insert("explicit", Item::Value(TomlValue::from(true)));
            }
        }
    }
    table
}

fn build_flat_item(format: RegistryType, style: ListStyle, entries: &[EntryData]) -> Item {
    match style {
        ListStyle::Array => {
            let mut array = Array::new();
            for entry in entries {
                array.push(entry_to_value(format, entry));
            }
            Item::Value(TomlValue::Array(array))
        }
        ListStyle::Tables => {
            let mut tables = ArrayOfTables::new();
            for entry in entries {
                tables.push(entry_to_table(format, entry));
            }
            Item::ArrayOfTables(tables)
        }
    }
}

fn invalid_list_shape(format: RegistryType) -> SettingsError {
    SettingsError::Invalid(vec![format!(
        "{} upstreams in the configuration file are not a list",
        format.as_str()
    )])
}

fn parse_config_from_doc(doc: &DocumentMut) -> Result<Config, SettingsError> {
    let content = doc.to_string();
    toml::from_str::<Config>(&content).map_err(|error| {
        SettingsError::Invalid(vec![masked_toml_error(
            &content,
            error.message(),
            error.span(),
        )])
    })
}

fn source_names_by_index(cfg: &Config, format: RegistryType) -> HashMap<usize, String> {
    crate::sources::sources_for_config(cfg, format)
        .into_iter()
        .filter_map(|source| source.upstream_index.map(|index| (index, source.name)))
        .collect()
}

/// Translate old effective source names into new ones. The index map says where each old
/// upstream index went (None: removed); names at unchanged indexes may still change when
/// an explicit name shadows a derived one, so the mapping is by upstream identity, not by
/// string equality.
fn source_name_map(
    old_cfg: &Config,
    new_cfg: &Config,
    format: RegistryType,
    index_map: &HashMap<usize, Option<usize>>,
) -> HashMap<String, Option<String>> {
    let old_sources = crate::sources::sources_for_config(old_cfg, format);
    let new_names = source_names_by_index(new_cfg, format);
    let mut map = HashMap::new();
    map.insert(
        LOCAL_SOURCE_NAME.to_string(),
        Some(LOCAL_SOURCE_NAME.to_string()),
    );
    for source in old_sources {
        let mapped = match source.upstream_index {
            None => Some(LOCAL_SOURCE_NAME.to_string()),
            Some(index) => index_map
                .get(&index)
                .copied()
                .flatten()
                .and_then(|new_index| new_names.get(&new_index).cloned()),
        };
        map.insert(source.name, mapped);
    }
    map
}

fn translate_source_order(
    doc: &mut DocumentMut,
    format: RegistryType,
    map: &HashMap<String, Option<String>>,
    append: Option<&str>,
) -> Result<bool, SettingsError> {
    let Some(table_key) = format_table_key(format) else {
        return Ok(false);
    };
    let Some(table) = doc
        .as_table_mut()
        .get_mut(table_key)
        .and_then(|item| match item {
            Item::Table(table) => Some(table),
            _ => None,
        })
    else {
        return Ok(false);
    };
    let Some(Item::Value(TomlValue::Array(array))) = table.get_mut("source_order") else {
        return Ok(false);
    };
    let old: Vec<String> = array
        .iter()
        .filter_map(|value| value.as_str().map(str::to_string))
        .collect();
    let mut new_names: Vec<String> = Vec::with_capacity(old.len() + usize::from(append.is_some()));
    for name in &old {
        match map.get(name) {
            Some(Some(new_name)) => new_names.push(new_name.clone()),
            Some(None) => {}
            None => new_names.push(name.clone()),
        }
    }
    if let Some(extra) = append {
        new_names.push(extra.to_string());
    }
    if new_names == old {
        return Ok(false);
    }
    let mut new_array = Array::new();
    for name in new_names {
        new_array.push(TomlValue::from(name));
    }
    *array = new_array;
    Ok(true)
}

fn translate_rule_sources(sources: &mut Array, map: &HashMap<String, Option<String>>) -> bool {
    let old: Vec<String> = sources
        .iter()
        .filter_map(|value| value.as_str().map(str::to_string))
        .collect();
    let mut new_names: Vec<String> = Vec::with_capacity(old.len());
    for name in &old {
        match map.get(name) {
            Some(Some(new_name)) => new_names.push(new_name.clone()),
            Some(None) => {}
            None => new_names.push(name.clone()),
        }
    }
    if new_names == old {
        return false;
    }
    let mut new_array = Array::new();
    for name in new_names {
        new_array.push(TomlValue::from(name));
    }
    *sources = new_array;
    true
}

fn translate_package_rules(
    doc: &mut DocumentMut,
    format: RegistryType,
    map: &HashMap<String, Option<String>>,
) -> Result<bool, SettingsError> {
    let Some(table_key) = format_table_key(format) else {
        return Ok(false);
    };
    let Some(table) = doc
        .as_table_mut()
        .get_mut(table_key)
        .and_then(|item| match item {
            Item::Table(table) => Some(table),
            _ => None,
        })
    else {
        return Ok(false);
    };
    let mut changed = false;
    let mut remove_key = false;
    {
        let Some(item) = table.get_mut("package_sources") else {
            return Ok(false);
        };
        match item {
            Item::ArrayOfTables(tables) => {
                let mut drop_indices = Vec::new();
                for (index, rule) in tables.iter_mut().enumerate() {
                    let Some(Item::Value(TomlValue::Array(sources))) = rule.get_mut("sources")
                    else {
                        continue;
                    };
                    if translate_rule_sources(sources, map) {
                        changed = true;
                    }
                    if sources.is_empty() {
                        drop_indices.push(index);
                    }
                }
                for index in drop_indices.into_iter().rev() {
                    let _ = tables.remove(index);
                    changed = true;
                }
                if tables.is_empty() {
                    remove_key = true;
                }
            }
            Item::Value(TomlValue::Array(array)) => {
                let old: Vec<TomlValue> = array.iter().cloned().collect();
                let mut new_array = Array::new();
                for mut rule in old {
                    let mut drop_rule = false;
                    if let TomlValue::InlineTable(inline) = &mut rule {
                        if let Some(TomlValue::Array(sources)) = inline.get_mut("sources") {
                            if translate_rule_sources(sources, map) {
                                changed = true;
                            }
                            if sources.is_empty() {
                                drop_rule = true;
                            }
                        }
                    }
                    if drop_rule {
                        changed = true;
                    } else {
                        new_array.push(rule);
                    }
                }
                if changed {
                    *array = new_array;
                }
                if array.is_empty() {
                    remove_key = true;
                }
            }
            _ => {}
        }
    }
    if remove_key {
        table.remove("package_sources");
        changed = true;
    }
    Ok(changed)
}

fn write_source_order(
    doc: &mut DocumentMut,
    format: RegistryType,
    names: &[String],
) -> Result<(), SettingsError> {
    let Some(table_key) = format_table_key(format) else {
        return Err(unsupported_upstreams(format));
    };
    let table = ensure_table(doc.as_table_mut(), table_key)?;
    set_table_entry(table, "source_order", Item::Value(string_array(names)));
    Ok(())
}

fn package_rule_table(pattern: &str, sources: &[String]) -> Table {
    let mut table = Table::new();
    table.insert("pattern", Item::Value(TomlValue::from(pattern.to_string())));
    table.insert("sources", Item::Value(string_array(sources)));
    table
}

fn write_package_rules(
    doc: &mut DocumentMut,
    format: RegistryType,
    rules: &[PackageSourceRule],
) -> Result<(), SettingsError> {
    let Some(table_key) = format_table_key(format) else {
        return Err(unsupported_upstreams(format));
    };
    let table = ensure_table(doc.as_table_mut(), table_key)?;
    if rules.is_empty() {
        table.remove("package_sources");
        return Ok(());
    }
    let mut tables = ArrayOfTables::new();
    for rule in rules {
        tables.push(package_rule_table(&rule.pattern, &rule.sources));
    }
    set_table_entry(table, "package_sources", Item::ArrayOfTables(tables));
    Ok(())
}

fn replace_flat_entry(
    doc: &mut DocumentMut,
    format: RegistryType,
    index: usize,
    entry: &EntryData,
) -> Result<(), SettingsError> {
    let Some(table_key) = format_table_key(format) else {
        return Err(unsupported_upstreams(format));
    };
    let Some(list_key) = flat_list_key(format) else {
        return Err(unsupported_upstreams(format));
    };
    let table = ensure_table(doc.as_table_mut(), table_key)?;
    match table.get_mut(list_key) {
        Some(Item::Value(TomlValue::Array(array))) => {
            if index >= array.len() {
                return Err(SettingsError::NotFound(format!(
                    "upstream index {index} is out of range (the list has {} entries)",
                    array.len()
                )));
            }
            if let Some(slot) = array.get_mut(index) {
                let decor = slot.decor().clone();
                let mut new_value = entry_to_value(format, entry);
                *new_value.decor_mut() = decor;
                *slot = new_value;
            }
        }
        Some(Item::ArrayOfTables(tables)) => {
            if index >= tables.len() {
                return Err(SettingsError::NotFound(format!(
                    "upstream index {index} is out of range (the list has {} entries)",
                    tables.len()
                )));
            }
            let position = tables.get(index).and_then(Table::position);
            if let Some(slot) = tables.get_mut(index) {
                let mut new_table = entry_to_table(format, entry);
                new_table.set_position(position);
                *slot = new_table;
            }
        }
        Some(Item::None) | None => {
            return Err(SettingsError::NotFound(format!(
                "upstream index {index} is out of range (the list has 0 entries)"
            )));
        }
        Some(_) => return Err(invalid_list_shape(format)),
    }
    Ok(())
}

fn replace_repo_entry(
    doc: &mut DocumentMut,
    format: RegistryType,
    group: &str,
    index: usize,
    entry: &EntryData,
) -> Result<(), SettingsError> {
    let proxies = ensure_repo_proxies(doc, format)?;
    let Some(item) = proxies.get_mut(group) else {
        return Err(SettingsError::NotFound(format!(
            "repository group not found: {group}"
        )));
    };
    match item {
        Item::Value(TomlValue::Array(array)) => {
            if index >= array.len() {
                return Err(SettingsError::NotFound(format!(
                    "upstream index {index} is out of range for repository {group}"
                )));
            }
            if let Some(slot) = array.get_mut(index) {
                let decor = slot.decor().clone();
                let mut new_value = entry_to_value(format, entry);
                *new_value.decor_mut() = decor;
                *slot = new_value;
            }
        }
        Item::ArrayOfTables(tables) => {
            if index >= tables.len() {
                return Err(SettingsError::NotFound(format!(
                    "upstream index {index} is out of range for repository {group}"
                )));
            }
            let position = tables.get(index).and_then(Table::position);
            if let Some(slot) = tables.get_mut(index) {
                let mut new_table = entry_to_table(format, entry);
                new_table.set_position(position);
                *slot = new_table;
            }
        }
        Item::Value(TomlValue::String(_))
        | Item::Value(TomlValue::InlineTable(_))
        | Item::Table(_) => {
            if index != 0 {
                return Err(SettingsError::NotFound(format!(
                    "upstream index {index} is out of range for repository {group}"
                )));
            }
            let is_table = matches!(item, Item::Table(_));
            let position = match item {
                Item::Table(table) => table.position(),
                _ => None,
            };
            *item = if is_table {
                let mut new_table = entry_to_table(format, entry);
                new_table.set_position(position);
                Item::Table(new_table)
            } else {
                Item::Value(entry_to_value(format, entry))
            };
        }
        _ => {
            return Err(SettingsError::Invalid(vec![format!(
                "{} repository entry is not a valid upstream",
                format.as_str()
            )]));
        }
    }
    Ok(())
}

fn sanitize_materialized_entries(
    format: RegistryType,
    mut entries: Vec<EntryData>,
) -> Vec<EntryData> {
    let (proxy_env, auth_env) = legacy_proxy_env(format);
    let proxy_from_env = proxy_env.is_some_and(env_is_set);
    let auth_from_env = auth_env.is_some_and(env_is_set);
    if !proxy_from_env && !auth_from_env {
        return entries;
    }
    if auth_from_env {
        for entry in &mut entries {
            entry.auth = None;
        }
    }
    if proxy_from_env {
        entries = entries
            .into_iter()
            .filter_map(
                |mut entry| match crate::url_userinfo::without_userinfo(&entry.url) {
                    Some(clean) => {
                        entry.url = clean.into_owned();
                        Some(entry)
                    }
                    None => None,
                },
            )
            .collect();
    }
    entries
}

fn clear_legacy_keys(table: &mut Table, format: RegistryType) -> Result<(), SettingsError> {
    match flat_kind(format) {
        Some(FlatKind::Generic) => {
            set_table_entry(table, "proxy", Item::Value(TomlValue::from(String::new())));
            table.remove("proxy_auth");
        }
        Some(FlatKind::Pypi | FlatKind::Composer | FlatKind::Npm) => {
            table.remove("proxy");
            table.remove("proxy_auth");
        }
        Some(FlatKind::Maven | FlatKind::Docker) | None => {}
    }
    Ok(())
}

fn ensure_flat_list(
    doc: &mut DocumentMut,
    state: &AppState,
    format: RegistryType,
) -> Result<(), SettingsError> {
    let Some(table_key) = format_table_key(format) else {
        return Err(unsupported_upstreams(format));
    };
    let Some(list_key) = flat_list_key(format) else {
        return Err(unsupported_upstreams(format));
    };
    let existing = match doc.as_table().get(table_key) {
        Some(Item::Table(table)) => match table.get(list_key) {
            Some(Item::Value(TomlValue::Array(array))) => Some((ListStyle::Array, array.len())),
            Some(Item::ArrayOfTables(tables)) => Some((ListStyle::Tables, tables.len())),
            Some(Item::None) | None => None,
            Some(_) => return Err(invalid_list_shape(format)),
        },
        Some(Item::None) | None => None,
        Some(_) => {
            return Err(SettingsError::Invalid(vec![format!(
                "{} is not a table in the configuration file",
                format.as_str()
            )]));
        }
    };
    let materialize = match flat_kind(format) {
        Some(FlatKind::Maven | FlatKind::Docker) => existing.is_none(),
        _ => existing.as_ref().is_none_or(|(_, len)| *len == 0),
    };
    if !materialize {
        return Ok(());
    }
    let entries = sanitize_materialized_entries(format, flat_entries(&state.config, format));
    let style = existing
        .map(|(style, _)| style)
        .unwrap_or(if format == RegistryType::Docker {
            ListStyle::Tables
        } else {
            ListStyle::Array
        });
    let item = build_flat_item(format, style, &entries);
    let table = ensure_table(doc.as_table_mut(), table_key)?;
    set_table_entry(table, list_key, item);
    clear_legacy_keys(table, format)
}

fn append_flat_entry(
    doc: &mut DocumentMut,
    state: &AppState,
    format: RegistryType,
    entry: &EntryData,
) -> Result<(), SettingsError> {
    ensure_flat_list(doc, state, format)?;
    let Some(table_key) = format_table_key(format) else {
        return Err(unsupported_upstreams(format));
    };
    let Some(list_key) = flat_list_key(format) else {
        return Err(unsupported_upstreams(format));
    };
    let table = ensure_table(doc.as_table_mut(), table_key)?;
    match table.get_mut(list_key) {
        Some(Item::Value(TomlValue::Array(array))) => {
            array.push(entry_to_value(format, entry));
        }
        Some(Item::ArrayOfTables(tables)) => {
            tables.push(entry_to_table(format, entry));
        }
        Some(Item::None) | None => {
            let style = if format == RegistryType::Docker {
                ListStyle::Tables
            } else {
                ListStyle::Array
            };
            let item = build_flat_item(format, style, std::slice::from_ref(entry));
            set_table_entry(table, list_key, item);
        }
        Some(_) => return Err(invalid_list_shape(format)),
    }
    Ok(())
}

fn flat_list_len(item: Option<&mut Item>, format: RegistryType) -> Result<usize, SettingsError> {
    match item {
        Some(Item::Value(TomlValue::Array(array))) => Ok(array.len()),
        Some(Item::ArrayOfTables(tables)) => Ok(tables.len()),
        Some(Item::None) | None => Ok(0),
        Some(_) => Err(invalid_list_shape(format)),
    }
}

fn remove_flat_entry(
    doc: &mut DocumentMut,
    state: &AppState,
    format: RegistryType,
    index: usize,
) -> Result<bool, SettingsError> {
    ensure_flat_list(doc, state, format)?;
    let Some(table_key) = format_table_key(format) else {
        return Err(unsupported_upstreams(format));
    };
    let Some(list_key) = flat_list_key(format) else {
        return Err(unsupported_upstreams(format));
    };
    let table = ensure_table(doc.as_table_mut(), table_key)?;
    let len = flat_list_len(table.get_mut(list_key), format)?;
    if index >= len {
        return Err(SettingsError::NotFound(format!(
            "upstream index {index} is out of range (the list has {len} entries)"
        )));
    }
    if len == 1
        && matches!(
            flat_kind(format),
            Some(FlatKind::Pypi | FlatKind::Composer | FlatKind::Npm)
        )
    {
        return Err(SettingsError::Invalid(vec![format!(
            "Cannot remove the last {} upstream: with an empty proxies list the legacy proxy setting would take over. Replace it with another upstream or remove it from the configuration file.",
            format.as_str()
        )]));
    }
    let Some(item) = table.get_mut(list_key) else {
        return Err(invalid_list_shape(format));
    };
    match item {
        Item::Value(TomlValue::Array(array)) => {
            array.remove(index);
        }
        Item::ArrayOfTables(tables) => {
            tables.remove(index);
        }
        _ => return Err(invalid_list_shape(format)),
    }
    if len == 1 {
        clear_legacy_keys(table, format)?;
    }
    Ok(true)
}

fn validate_order(order: &[usize], len: usize) -> Result<(), SettingsError> {
    if order.len() != len {
        return Err(SettingsError::Invalid(vec![format!(
            "order must list each of the {len} upstream indexes exactly once"
        )]));
    }
    let mut seen = vec![false; len];
    for &index in order {
        if index >= len || seen[index] {
            return Err(SettingsError::Invalid(vec![format!(
                "order must list each of the {len} upstream indexes exactly once"
            )]));
        }
        seen[index] = true;
    }
    Ok(())
}

/// Reorder an array of tables, keeping the original position slots so the document
/// serializer emits the tables in the new order (it sorts tables by their stored position).
fn reorder_tables(tables: &ArrayOfTables, order: &[usize]) -> ArrayOfTables {
    let old: Vec<Table> = tables.iter().cloned().collect();
    let slots: Vec<Option<isize>> = old.iter().map(Table::position).collect();
    let mut reordered = ArrayOfTables::new();
    for (slot, &index) in slots.iter().zip(order) {
        let mut table = old[index].clone();
        table.set_position(*slot);
        reordered.push(table);
    }
    reordered
}

fn reorder_flat_entries(
    doc: &mut DocumentMut,
    state: &AppState,
    format: RegistryType,
    order: &[usize],
) -> Result<bool, SettingsError> {
    ensure_flat_list(doc, state, format)?;
    let Some(table_key) = format_table_key(format) else {
        return Err(unsupported_upstreams(format));
    };
    let Some(list_key) = flat_list_key(format) else {
        return Err(unsupported_upstreams(format));
    };
    let table = ensure_table(doc.as_table_mut(), table_key)?;
    let len = flat_list_len(table.get_mut(list_key), format)?;
    validate_order(order, len)?;
    if order
        .iter()
        .enumerate()
        .all(|(index, &value)| index == value)
    {
        return Ok(false);
    }
    let Some(item) = table.get_mut(list_key) else {
        return Err(invalid_list_shape(format));
    };
    match item {
        Item::Value(TomlValue::Array(array)) => {
            let old: Vec<TomlValue> = array.iter().cloned().collect();
            let mut new_array = Array::new();
            for &index in order {
                new_array.push(old[index].clone());
            }
            *array = new_array;
        }
        Item::ArrayOfTables(tables) => {
            *tables = reorder_tables(tables, order);
        }
        _ => return Err(invalid_list_shape(format)),
    }
    Ok(true)
}

fn ensure_repo_proxies(
    doc: &mut DocumentMut,
    format: RegistryType,
) -> Result<&mut Table, SettingsError> {
    let Some(table_key) = format_table_key(format) else {
        return Err(unsupported_upstreams(format));
    };
    let table = ensure_table(doc.as_table_mut(), table_key)?;
    ensure_table(table, "proxies")
}

enum RepoEntryKind {
    Absent,
    Single,
    Array,
    Tables,
    Invalid,
}

fn repo_entry_kind(item: Option<&Item>) -> RepoEntryKind {
    match item {
        None | Some(Item::None) => RepoEntryKind::Absent,
        Some(Item::Value(TomlValue::String(_)))
        | Some(Item::Value(TomlValue::InlineTable(_)))
        | Some(Item::Table(_)) => RepoEntryKind::Single,
        Some(Item::Value(TomlValue::Array(_))) => RepoEntryKind::Array,
        Some(Item::ArrayOfTables(_)) => RepoEntryKind::Tables,
        Some(_) => RepoEntryKind::Invalid,
    }
}

fn add_repo_entry(
    doc: &mut DocumentMut,
    format: RegistryType,
    group: &str,
    entry: &EntryData,
) -> Result<(), SettingsError> {
    let proxies = ensure_repo_proxies(doc, format)?;
    match repo_entry_kind(proxies.get(group)) {
        RepoEntryKind::Absent => {
            proxies.insert(group, Item::Value(entry_to_value(format, entry)));
        }
        RepoEntryKind::Single => {
            let Some(item) = proxies.get_mut(group) else {
                return Err(SettingsError::NotFound(
                    "repository group disappeared".to_string(),
                ));
            };
            let old = std::mem::replace(item, Item::None);
            let replacement = match old {
                Item::Table(table) => {
                    let mut tables = ArrayOfTables::new();
                    tables.push(table);
                    tables.push(entry_to_table(format, entry));
                    Item::ArrayOfTables(tables)
                }
                Item::Value(old_value) => {
                    let mut array = Array::new();
                    match old_value {
                        value @ (TomlValue::String(_) | TomlValue::InlineTable(_)) => {
                            array.push(value)
                        }
                        _ => {
                            return Err(SettingsError::Invalid(vec![format!(
                                "{} repository entry is not a valid upstream",
                                format.as_str()
                            )]));
                        }
                    }
                    array.push(entry_to_value(format, entry));
                    Item::Value(TomlValue::Array(array))
                }
                _ => {
                    return Err(SettingsError::Invalid(vec![format!(
                        "{} repository entry is not a valid upstream",
                        format.as_str()
                    )]));
                }
            };
            *item = replacement;
        }
        RepoEntryKind::Array => {
            let Some(Item::Value(TomlValue::Array(array))) = proxies.get_mut(group) else {
                return Err(SettingsError::Invalid(vec![format!(
                    "{} repository entry is not a valid upstream",
                    format.as_str()
                )]));
            };
            array.push(entry_to_value(format, entry));
        }
        RepoEntryKind::Tables => {
            let Some(Item::ArrayOfTables(tables)) = proxies.get_mut(group) else {
                return Err(SettingsError::Invalid(vec![format!(
                    "{} repository entry is not a valid upstream",
                    format.as_str()
                )]));
            };
            tables.push(entry_to_table(format, entry));
        }
        RepoEntryKind::Invalid => {
            return Err(SettingsError::Invalid(vec![format!(
                "{} repository entry is not a valid upstream",
                format.as_str()
            )]));
        }
    }
    Ok(())
}

fn remove_repo_entry(
    doc: &mut DocumentMut,
    format: RegistryType,
    group: &str,
    index: usize,
) -> Result<(), SettingsError> {
    let proxies = ensure_repo_proxies(doc, format)?;
    if !proxies.contains_key(group) {
        return Err(SettingsError::NotFound(format!(
            "repository group not found: {group}"
        )));
    }
    let remove_group = {
        let Some(item) = proxies.get_mut(group) else {
            return Err(SettingsError::NotFound(format!(
                "repository group not found: {group}"
            )));
        };
        match item {
            Item::Value(TomlValue::Array(array)) => {
                if index >= array.len() {
                    return Err(SettingsError::NotFound(format!(
                        "upstream index {index} is out of range for repository {group}"
                    )));
                }
                let _ = array.remove(index);
                array.is_empty()
            }
            Item::ArrayOfTables(tables) => {
                if index >= tables.len() {
                    return Err(SettingsError::NotFound(format!(
                        "upstream index {index} is out of range for repository {group}"
                    )));
                }
                let _ = tables.remove(index);
                tables.is_empty()
            }
            Item::Value(TomlValue::String(_))
            | Item::Value(TomlValue::InlineTable(_))
            | Item::Table(_) => {
                if index != 0 {
                    return Err(SettingsError::NotFound(format!(
                        "upstream index {index} is out of range for repository {group}"
                    )));
                }
                true
            }
            _ => {
                return Err(SettingsError::Invalid(vec![format!(
                    "{} repository entry is not a valid upstream",
                    format.as_str()
                )]));
            }
        }
    };
    if remove_group {
        proxies.remove(group);
    }
    Ok(())
}

fn reorder_repo_entries(
    doc: &mut DocumentMut,
    format: RegistryType,
    group: &str,
    order: &[usize],
) -> Result<bool, SettingsError> {
    let proxies = ensure_repo_proxies(doc, format)?;
    let Some(item) = proxies.get_mut(group) else {
        return Err(SettingsError::NotFound(format!(
            "repository group not found: {group}"
        )));
    };
    match item {
        Item::Value(TomlValue::Array(array)) => {
            let len = array.len();
            validate_order(order, len)?;
            if order
                .iter()
                .enumerate()
                .all(|(index, &value)| index == value)
            {
                return Ok(false);
            }
            let old: Vec<TomlValue> = array.iter().cloned().collect();
            let mut new_array = Array::new();
            for &index in order {
                new_array.push(old[index].clone());
            }
            *array = new_array;
            Ok(true)
        }
        Item::ArrayOfTables(tables) => {
            let len = tables.len();
            validate_order(order, len)?;
            if order
                .iter()
                .enumerate()
                .all(|(index, &value)| index == value)
            {
                return Ok(false);
            }
            *tables = reorder_tables(tables, order);
            Ok(true)
        }
        Item::Value(TomlValue::String(_))
        | Item::Value(TomlValue::InlineTable(_))
        | Item::Table(_) => {
            validate_order(order, 1)?;
            Ok(false)
        }
        _ => Err(SettingsError::Invalid(vec![format!(
            "{} repository entry is not a valid upstream",
            format.as_str()
        )])),
    }
}

fn check_flat_group(format: RegistryType, group: Option<&str>) -> Result<(), SettingsError> {
    if is_repo_map(format) {
        match group.map(str::trim).filter(|value| !value.is_empty()) {
            Some(_) => Ok(()),
            None => Err(SettingsError::Invalid(vec![
                "group (repository name) is required".to_string(),
            ])),
        }
    } else if group.map(str::trim).is_some_and(|value| !value.is_empty()) {
        Err(SettingsError::Invalid(vec![
            "this format has no repository groups".to_string(),
        ]))
    } else {
        Ok(())
    }
}

/// Add one upstream to `format` (or to repository group `group` for rpm/deb).
pub(crate) async fn add_upstream(
    state: &AppState,
    format: RegistryType,
    group: Option<&str>,
    body: &Map<String, Value>,
) -> Result<Applied, SettingsError> {
    if matches!(format, RegistryType::Raw) {
        return Err(unsupported_upstreams(format));
    }
    let _guard = write_lock();
    reject_env_override(upstream_list_key(format), proxies_env_vars(format))?;
    let payload = parse_add_payload(format, group, body)?;
    let (path, existing, mut doc) = read_for_upstream_write(format)?;
    if is_repo_map(format) {
        let Some(repo) = payload.group.as_deref() else {
            return Err(SettingsError::Invalid(vec![
                "group (repository name) is required".to_string(),
            ]));
        };
        add_repo_entry(&mut doc, format, repo, &payload.entry)?;
    } else {
        ensure_flat_list(&mut doc, state, format)?;
        let old_cfg = parse_config_from_doc(&doc)?;
        let old_len = flat_entries(&old_cfg, format).len();
        append_flat_entry(&mut doc, state, format, &payload.entry)?;
        let new_cfg = parse_config_from_doc(&doc)?;
        let index_map: HashMap<usize, Option<usize>> =
            (0..old_len).map(|index| (index, Some(index))).collect();
        let map = source_name_map(&old_cfg, &new_cfg, format, &index_map);
        let new_names = source_names_by_index(&new_cfg, format);
        let new_name = new_names.get(&old_len).cloned();
        if source_order_of(&new_cfg, format).is_some() {
            translate_source_order(&mut doc, format, &map, new_name.as_deref())?;
        }
        translate_package_rules(&mut doc, format, &map)?;
    }
    finish_upstream_write(&path, &existing, &doc)
}

/// Update one upstream of `format` (within `group` for rpm/deb): its explicit name, source
/// flags and credential. Renaming keeps source_order and package_sources references in sync.
pub(crate) async fn update_upstream(
    state: &AppState,
    format: RegistryType,
    group: Option<&str>,
    index: usize,
    body: &Map<String, Value>,
) -> Result<Applied, SettingsError> {
    let _ = state;
    if matches!(format, RegistryType::Raw) {
        return Err(unsupported_upstreams(format));
    }
    let _guard = write_lock();
    reject_env_override(upstream_list_key(format), proxies_env_vars(format))?;
    let payload = parse_update_payload(format, group, body)?;
    let (path, existing, mut doc) = read_for_upstream_write(format)?;
    let old_cfg = if is_repo_map(format) {
        parse_config_from_doc(&doc)?
    } else {
        ensure_flat_list(&mut doc, state, format)?;
        parse_config_from_doc(&doc)?
    };
    let (old_entry, flat_index) = if is_repo_map(format) {
        let Some(repo) = payload.group.as_deref() else {
            return Err(SettingsError::Invalid(vec![
                "group (repository name) is required".to_string(),
            ]));
        };
        let groups = repo_entries(&old_cfg, format);
        let mut offset = 0usize;
        let mut found = None;
        for (name, entries) in &groups {
            if name == repo {
                let entry = entries.get(index).cloned().ok_or_else(|| {
                    SettingsError::NotFound(format!(
                        "upstream index {index} is out of range for repository {repo}"
                    ))
                })?;
                found = Some((entry, offset + index));
                break;
            }
            offset += entries.len();
        }
        let Some(found) = found else {
            return Err(SettingsError::NotFound(format!(
                "repository group not found: {repo}"
            )));
        };
        found
    } else {
        let entries = flat_entries(&old_cfg, format);
        let entry = entries.get(index).cloned().ok_or_else(|| {
            SettingsError::NotFound(format!(
                "upstream index {index} is out of range (the list has {} entries)",
                entries.len()
            ))
        })?;
        (entry, index)
    };
    let old_sources = crate::sources::sources_for_config(&old_cfg, format);
    let target_name = old_sources
        .iter()
        .find(|source| source.upstream_index == Some(flat_index))
        .map(|source| source.name.clone());
    if let Some(Some(new_name)) = &payload.name {
        if new_name == LOCAL_SOURCE_NAME {
            return Err(SettingsError::Invalid(vec![format!(
                "source name \"{LOCAL_SOURCE_NAME}\" is reserved for the built-in local source"
            )]));
        }
        if old_sources
            .iter()
            .any(|source| Some(&source.name) != target_name.as_ref() && &source.name == new_name)
        {
            return Err(SettingsError::Invalid(vec![format!(
                "duplicate source name \"{new_name}\""
            )]));
        }
    }
    let mut new_entry = old_entry.clone();
    if let Some(name) = &payload.name {
        new_entry.name.clone_from(name);
    }
    if let Some(auth) = &payload.auth {
        new_entry.auth = Some(auth.clone());
    }
    if let Some(ignore_version) = payload.ignore_version {
        new_entry.ignore_version = ignore_version;
    }
    if let Some(explicit) = payload.explicit {
        new_entry.explicit = explicit;
    }
    if new_entry == old_entry {
        return Ok(no_changes());
    }
    if is_repo_map(format) {
        let Some(repo) = payload.group.as_deref() else {
            return Err(SettingsError::Invalid(vec![
                "group (repository name) is required".to_string(),
            ]));
        };
        replace_repo_entry(&mut doc, format, repo, index, &new_entry)?;
    } else {
        replace_flat_entry(&mut doc, format, index, &new_entry)?;
    }
    if !is_repo_map(format) {
        let new_cfg = parse_config_from_doc(&doc)?;
        let old_len = flat_entries(&old_cfg, format).len();
        let index_map: HashMap<usize, Option<usize>> =
            (0..old_len).map(|index| (index, Some(index))).collect();
        let map = source_name_map(&old_cfg, &new_cfg, format, &index_map);
        if source_order_of(&old_cfg, format).is_some() {
            translate_source_order(&mut doc, format, &map, None)?;
        }
        translate_package_rules(&mut doc, format, &map)?;
    }
    finish_upstream_write(&path, &existing, &doc)
}

/// Remove the upstream at `index` of `format` (within `group` for rpm/deb).
pub(crate) async fn remove_upstream(
    state: &AppState,
    format: RegistryType,
    group: Option<&str>,
    index: usize,
) -> Result<Applied, SettingsError> {
    if matches!(format, RegistryType::Raw) {
        return Err(unsupported_upstreams(format));
    }
    let _guard = write_lock();
    reject_env_override(upstream_list_key(format), proxies_env_vars(format))?;
    check_flat_group(format, group)?;
    let (path, existing, mut doc) = read_for_upstream_write(format)?;
    if is_repo_map(format) {
        let Some(repo) = group.map(str::trim).filter(|value| !value.is_empty()) else {
            return Err(SettingsError::Invalid(vec![
                "group (repository name) is required".to_string(),
            ]));
        };
        remove_repo_entry(&mut doc, format, repo, index)?;
    } else {
        ensure_flat_list(&mut doc, state, format)?;
        let old_cfg = parse_config_from_doc(&doc)?;
        let old_len = flat_entries(&old_cfg, format).len();
        remove_flat_entry(&mut doc, state, format, index)?;
        let new_cfg = parse_config_from_doc(&doc)?;
        let index_map: HashMap<usize, Option<usize>> = (0..old_len)
            .map(|old_index| {
                let mapped = if old_index == index {
                    None
                } else if old_index < index {
                    Some(old_index)
                } else {
                    Some(old_index - 1)
                };
                (old_index, mapped)
            })
            .collect();
        let map = source_name_map(&old_cfg, &new_cfg, format, &index_map);
        if source_order_of(&old_cfg, format).is_some() {
            translate_source_order(&mut doc, format, &map, None)?;
        }
        translate_package_rules(&mut doc, format, &map)?;
    }
    finish_upstream_write(&path, &existing, &doc)
}

/// Reorder the upstreams of `format` (within `group` for rpm/deb) to `order`,
/// which must be a permutation of every 0-based index. For flat formats this also writes
/// `source_order`: the local source keeps its position in the effective order and the
/// upstreams follow the new written order.
pub(crate) async fn reorder_upstreams(
    state: &AppState,
    format: RegistryType,
    group: Option<&str>,
    order: &[usize],
) -> Result<Applied, SettingsError> {
    if matches!(format, RegistryType::Raw) {
        return Err(unsupported_upstreams(format));
    }
    let _guard = write_lock();
    reject_env_override(upstream_list_key(format), proxies_env_vars(format))?;
    check_flat_group(format, group)?;
    let (path, existing, mut doc) = read_for_upstream_write(format)?;
    if is_repo_map(format) {
        let Some(repo) = group.map(str::trim).filter(|value| !value.is_empty()) else {
            return Err(SettingsError::Invalid(vec![
                "group (repository name) is required".to_string(),
            ]));
        };
        let changed = reorder_repo_entries(&mut doc, format, repo, order)?;
        if !changed {
            return Ok(no_changes());
        }
        return finish_upstream_write(&path, &existing, &doc);
    }
    ensure_flat_list(&mut doc, state, format)?;
    let original = doc.to_string();
    let old_cfg = parse_config_from_doc(&doc)?;
    let old_len = flat_entries(&old_cfg, format).len();
    validate_order(order, old_len)?;
    let old_sources = crate::sources::sources_for_config(&old_cfg, format);
    let old_effective_names: Vec<String> = old_sources
        .iter()
        .map(|source| source.name.clone())
        .collect();
    reorder_flat_entries(&mut doc, state, format, order)?;
    let new_cfg = parse_config_from_doc(&doc)?;
    let new_names = source_names_by_index(&new_cfg, format);
    let new_written_names: Vec<String> = (0..old_len)
        .filter_map(|index| new_names.get(&index).cloned())
        .collect();
    let mut desired_order = Vec::with_capacity(old_effective_names.len());
    let mut upstreams = new_written_names.iter();
    for name in &old_effective_names {
        if name == LOCAL_SOURCE_NAME {
            desired_order.push(name.clone());
        } else if let Some(next) = upstreams.next() {
            desired_order.push(next.clone());
        }
    }
    let mut index_map: HashMap<usize, Option<usize>> = HashMap::new();
    for (new_index, &old_index) in order.iter().enumerate() {
        index_map.insert(old_index, Some(new_index));
    }
    let map = source_name_map(&old_cfg, &new_cfg, format, &index_map);
    translate_package_rules(&mut doc, format, &map)?;
    let old_order = source_order_of(&old_cfg, format).map(|order| order.to_vec());
    let write_order = match &old_order {
        Some(existing) => existing != &desired_order,
        None => desired_order != old_effective_names,
    };
    if write_order {
        write_source_order(&mut doc, format, &desired_order)?;
    }
    if doc.to_string() == original {
        return Ok(no_changes());
    }
    finish_upstream_write(&path, &existing, &doc)
}

/// Set the effective source order of a flat format to `names`, which must list every
/// effective source (the built-in local source included) exactly once.
pub(crate) async fn reorder_sources(
    state: &AppState,
    format: RegistryType,
    names: &[String],
) -> Result<Applied, SettingsError> {
    let _ = state;
    if matches!(format, RegistryType::Raw) {
        return Err(unsupported_upstreams(format));
    }
    if is_repo_map(format) {
        return Err(SettingsError::Invalid(vec![
            "reorder_sources is not supported for rpm/deb repositories; reorder the repository's upstreams instead".to_string(),
        ]));
    }
    let _guard = write_lock();
    reject_env_override(upstream_list_key(format), proxies_env_vars(format))?;
    let (path, existing, mut doc) = read_for_upstream_write(format)?;
    let cfg = parse_config_from_doc(&doc)?;
    let current: Vec<String> = crate::sources::sources_for_config(&cfg, format)
        .into_iter()
        .map(|source| source.name)
        .collect();
    let mut expected = current.clone();
    expected.sort();
    let mut given = names.to_vec();
    given.sort();
    if given != expected {
        return Err(SettingsError::Invalid(vec![format!(
            "names must list each source exactly once: {}",
            current.join(", ")
        )]));
    }
    if names == current.as_slice() {
        return Ok(no_changes());
    }
    write_source_order(&mut doc, format, names)?;
    finish_upstream_write(&path, &existing, &doc)
}

fn ensure_rule_format(format: RegistryType) -> Result<(), SettingsError> {
    if matches!(format, RegistryType::Raw) {
        return Err(unsupported_upstreams(format));
    }
    if is_repo_map(format) {
        return Err(SettingsError::Invalid(vec![format!(
            "{} has no package_sources rules",
            format.as_str()
        )]));
    }
    Ok(())
}

/// Append a package_sources rule: packages matching `pattern` may use only `sources`.
pub(crate) async fn add_package_rule(
    state: &AppState,
    format: RegistryType,
    pattern: &str,
    sources: &[String],
) -> Result<Applied, SettingsError> {
    let _ = state;
    ensure_rule_format(format)?;
    let _guard = write_lock();
    reject_env_override(upstream_list_key(format), proxies_env_vars(format))?;
    let (pattern, sources) = normalize_rule_inputs(pattern, sources)?;
    let (path, existing, mut doc) = read_for_upstream_write(format)?;
    let Some(table_key) = format_table_key(format) else {
        return Err(unsupported_upstreams(format));
    };
    let old_cfg = parse_config_from_doc(&doc)?;
    let existing_is_tables = doc
        .as_table()
        .get(table_key)
        .and_then(|item| match item {
            Item::Table(table) => table.get("package_sources"),
            _ => None,
        })
        .is_some_and(|item| matches!(item, Item::ArrayOfTables(_)));
    let pushed = if existing_is_tables {
        let table = ensure_table(doc.as_table_mut(), table_key)?;
        match table.get_mut("package_sources") {
            Some(Item::ArrayOfTables(tables)) => {
                tables.push(package_rule_table(&pattern, &sources));
                true
            }
            _ => false,
        }
    } else {
        false
    };
    if !pushed {
        let mut rules = package_sources_of(&old_cfg, format).to_vec();
        rules.push(PackageSourceRule { pattern, sources });
        write_package_rules(&mut doc, format, &rules)?;
    }
    finish_upstream_write(&path, &existing, &doc)
}

fn normalize_rule_inputs(
    pattern: &str,
    sources: &[String],
) -> Result<(String, Vec<String>), SettingsError> {
    let pattern = pattern.trim().to_string();
    let sources: Vec<String> = sources.iter().map(|name| name.trim().to_string()).collect();
    if pattern.is_empty() {
        return Err(SettingsError::Invalid(vec![
            "pattern must not be empty".to_string()
        ]));
    }
    if sources.is_empty() {
        return Err(SettingsError::Invalid(vec![
            "sources must not be empty".to_string()
        ]));
    }
    if sources.iter().any(String::is_empty) {
        return Err(SettingsError::Invalid(vec![
            "sources must not contain empty source names".to_string(),
        ]));
    }
    Ok((pattern, sources))
}

fn set_inline_rule_value(inline: &mut InlineTable, key: &str, value: TomlValue) {
    if let Some(existing) = inline.get_mut(key) {
        let decor = existing.decor().clone();
        let mut new_value = value;
        *new_value.decor_mut() = decor;
        *existing = new_value;
    } else {
        inline.insert(key.to_string(), value);
    }
}

/// Replace the package_sources rule at `index` with `pattern` and `sources`, keeping
/// comments, layout and any unknown keys of the surrounding configuration and rule entries.
pub(crate) async fn update_package_rule(
    state: &AppState,
    format: RegistryType,
    index: usize,
    pattern: &str,
    sources: &[String],
) -> Result<Applied, SettingsError> {
    let _ = state;
    ensure_rule_format(format)?;
    let _guard = write_lock();
    reject_env_override(upstream_list_key(format), proxies_env_vars(format))?;
    let (pattern, sources) = normalize_rule_inputs(pattern, sources)?;
    let (path, existing, mut doc) = read_for_upstream_write(format)?;
    let old_cfg = parse_config_from_doc(&doc)?;
    let len = package_sources_of(&old_cfg, format).len();
    if index >= len {
        return Err(SettingsError::NotFound(format!(
            "package rule index {index} is out of range (there are {len} rules)"
        )));
    }
    let Some(table_key) = format_table_key(format) else {
        return Err(unsupported_upstreams(format));
    };
    {
        let Some(table) = doc
            .as_table_mut()
            .get_mut(table_key)
            .and_then(|item| match item {
                Item::Table(table) => Some(table),
                _ => None,
            })
        else {
            return Err(SettingsError::NotFound(format!(
                "package rule index {index} is out of range (there are {len} rules)"
            )));
        };
        let Some(item) = table.get_mut("package_sources") else {
            return Err(SettingsError::NotFound(format!(
                "package rule index {index} is out of range (there are {len} rules)"
            )));
        };
        match item {
            Item::ArrayOfTables(tables) => {
                if index >= tables.len() {
                    return Err(SettingsError::NotFound(format!(
                        "package rule index {index} is out of range (there are {} rules)",
                        tables.len()
                    )));
                }
                if let Some(rule) = tables.get_mut(index) {
                    set_table_entry(rule, "pattern", Item::Value(TomlValue::from(pattern)));
                    set_table_entry(rule, "sources", Item::Value(string_array(&sources)));
                }
            }
            Item::Value(TomlValue::Array(array)) => {
                if index >= array.len() {
                    return Err(SettingsError::NotFound(format!(
                        "package rule index {index} is out of range (there are {} rules)",
                        array.len()
                    )));
                }
                if let Some(slot) = array.get_mut(index) {
                    match slot {
                        TomlValue::InlineTable(inline) => {
                            set_inline_rule_value(inline, "pattern", TomlValue::from(pattern));
                            set_inline_rule_value(inline, "sources", string_array(&sources));
                        }
                        _ => {
                            return Err(SettingsError::Invalid(vec![
                                "package_sources entry is not a valid rule".to_string(),
                            ]));
                        }
                    }
                }
            }
            _ => {
                return Err(SettingsError::Invalid(vec![
                    "package_sources in the configuration file is not a list".to_string(),
                ]));
            }
        }
    }
    finish_upstream_write(&path, &existing, &doc)
}

/// Remove the package_sources rule at `index`.
pub(crate) async fn remove_package_rule(
    state: &AppState,
    format: RegistryType,
    index: usize,
) -> Result<Applied, SettingsError> {
    let _ = state;
    ensure_rule_format(format)?;
    let _guard = write_lock();
    reject_env_override(upstream_list_key(format), proxies_env_vars(format))?;
    let (path, existing, mut doc) = read_for_upstream_write(format)?;
    let old_cfg = parse_config_from_doc(&doc)?;
    let len = package_sources_of(&old_cfg, format).len();
    if index >= len {
        return Err(SettingsError::NotFound(format!(
            "package rule index {index} is out of range (there are {len} rules)"
        )));
    }
    let Some(table_key) = format_table_key(format) else {
        return Err(unsupported_upstreams(format));
    };
    let mut remove_key = false;
    {
        let Some(table) = doc
            .as_table_mut()
            .get_mut(table_key)
            .and_then(|item| match item {
                Item::Table(table) => Some(table),
                _ => None,
            })
        else {
            return Err(SettingsError::NotFound(format!(
                "package rule index {index} is out of range (there are {len} rules)"
            )));
        };
        let Some(item) = table.get_mut("package_sources") else {
            return Err(SettingsError::NotFound(format!(
                "package rule index {index} is out of range (there are {len} rules)"
            )));
        };
        match item {
            Item::ArrayOfTables(tables) => {
                if index < tables.len() {
                    let _ = tables.remove(index);
                }
                if tables.is_empty() {
                    remove_key = true;
                }
            }
            Item::Value(TomlValue::Array(array)) => {
                if index < array.len() {
                    let _ = array.remove(index);
                }
                if array.is_empty() {
                    remove_key = true;
                }
            }
            _ => {
                return Err(SettingsError::Invalid(vec![
                    "package_sources in the configuration file is not a list".to_string(),
                ]));
            }
        }
    }
    if remove_key {
        if let Some(table) = doc
            .as_table_mut()
            .get_mut(table_key)
            .and_then(|item| match item {
                Item::Table(table) => Some(table),
                _ => None,
            })
        {
            table.remove("package_sources");
        }
    }
    finish_upstream_write(&path, &existing, &doc)
}

#[cfg(test)]
#[allow(clippy::await_holding_lock)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::test_helpers::{create_test_context, create_test_context_with_config, TestContext};
    use std::fs;
    use std::path::PathBuf;
    use tempfile::TempDir;

    struct EnvGuard {
        key: &'static str,
        old: Option<std::ffi::OsString>,
    }

    impl EnvGuard {
        fn set(key: &'static str, value: &str) -> Self {
            let old = std::env::var_os(key);
            std::env::set_var(key, value);
            Self { key, old }
        }

        fn unset(key: &'static str) -> Self {
            let old = std::env::var_os(key);
            std::env::remove_var(key);
            Self { key, old }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match &self.old {
                Some(value) => std::env::set_var(self.key, value),
                None => std::env::remove_var(self.key),
            }
        }
    }

    fn config_dir(content: &str) -> (TempDir, PathBuf) {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("config.toml");
        fs::write(&path, content).expect("write config");
        (dir, path)
    }

    fn path_string(path: &Path) -> String {
        path.display().to_string()
    }

    fn context_for_file(path: &Path) -> TestContext {
        let loaded = Config::try_load_from(Some(path_string(path))).expect("test config loads");
        create_test_context_with_config(|cfg| *cfg = loaded)
    }

    fn saved_config(path: &Path) -> Config {
        Config::try_load_from(Some(path_string(path))).expect("saved config loads")
    }

    fn find_field<'a>(view: &'a SettingsView, key: &str) -> &'a Field {
        view.sections
            .iter()
            .flat_map(|section| section.fields.iter())
            .find(|field| field.key == key)
            .unwrap_or_else(|| panic!("field {key} missing"))
    }

    fn patch(entries: &[(&str, Value)]) -> Map<String, Value> {
        let mut map = Map::new();
        for (key, value) in entries {
            map.insert((*key).to_string(), value.clone());
        }
        map
    }

    fn new_value_for(key: &str) -> Value {
        match key {
            "registries.enable" => serde_json::json!(["docker", "npm"]),
            "server.public_url" => Value::String("https://registry.example.com".to_string()),
            "server.dashboard_show_upstreams" => Value::Bool(true),
            "storage.mode" => Value::String("s3".to_string()),
            "storage.path" => Value::String("/var/lib/nora/storage".to_string()),
            "storage.bucket" => Value::String("artifacts-bucket".to_string()),
            "storage.s3_url" => Value::String("http://s3.example.com:9000".to_string()),
            "storage.s3_region" => Value::String("eu-west-1".to_string()),
            "storage.s3_virtual_hosted" => Value::Bool(true),
            "storage.s3_access_key" => Value::String("test-access-key".to_string()),
            "storage.s3_secret_key" => Value::String("test-secret-key".to_string()),
            "storage.gcs_service_account_path" => {
                Value::String("/etc/nora/gcs-sa.json".to_string())
            }
            "storage.gcs_base_url" => Value::String("http://127.0.0.1:4443".to_string()),
            "storage.answer_timeout_secs" => Value::from(25u64),
            "auth.enabled" | "auth.anonymous_read" | "auth.docker_anon_pull" => Value::Bool(true),
            "curation.mode" => Value::String("audit".to_string()),
            "curation.min_release_age" => Value::String("7d".to_string()),
            "curation.quarantine" => Value::String("enforce".to_string()),
            "retention.enabled" | "retention.dry_run" => Value::Bool(true),
            "retention.interval" => Value::from(3600u64),
            "retention.rules" => serde_json::json!([{
                "registry": "docker",
                "name_glob": "team-*",
                "keep_last": 2,
                "older_than_days": 30,
                "include_tags": ["v*"],
                "exclude_tags": ["keep-*"]
            }]),
            "gc.enabled" | "gc.dry_run" => Value::Bool(true),
            "gc.interval" => Value::from(3600u64),
            "gc.grace_secs" => Value::from(86_400u64),
            "gc.proxy_cache_max_bytes" => Value::from(1_048_576u64),
            "rate_limit.enabled" => Value::Bool(false),
            "rate_limit.auth_rps" => Value::from(2u64),
            "rate_limit.auth_burst" => Value::from(10u64),
            "rate_limit.upload_rps" => Value::from(100u64),
            "rate_limit.upload_burst" => Value::from(200u64),
            "rate_limit.general_rps" => Value::from(1000u64),
            "rate_limit.general_burst" => Value::from(2000u64),
            "circuit_breaker.enabled" => Value::Bool(true),
            "circuit_breaker.failure_threshold" => Value::from(7u64),
            "circuit_breaker.reset_timeout" => Value::from(42u64),
            _ => panic!("no test value for {key}"),
        }
    }

    #[tokio::test]
    async fn view_shows_sections_saved_values_and_pending_restart() {
        let _lock = crate::test_env::env_lock();
        let _path_env = EnvGuard::unset("NORA_CONFIG_PATH");
        let _host_env = EnvGuard::unset("NORA_HOST");
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("config.toml");
        fs::write(
            &path,
            "[server]\nhost = \"saved.host\"\npublic_url = \"https://saved.example\"\n",
        )
        .expect("write config");
        let _path = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        let ctx = create_test_context_with_config(|cfg| {
            cfg.server.public_url = None;
            cfg.server.host = "127.0.0.1".to_string();
        });
        let view = settings_view(&ctx.state);
        assert_eq!(
            view.config_path.as_deref(),
            Some(path_string(&path).as_str())
        );
        assert!(view.writable);
        assert!(!view.auth_enabled);
        let section_ids: Vec<&str> = view.sections.iter().map(|section| section.id).collect();
        assert_eq!(
            section_ids,
            vec![
                "registries",
                "server",
                "storage",
                "auth",
                "curation",
                "retention",
                "gc",
                "rate_limit",
                "circuit_breaker"
            ]
        );
        let public_url = find_field(&view, "server.public_url");
        assert_eq!(
            public_url.value,
            Value::String("https://saved.example".to_string())
        );
        assert!(public_url.pending_restart);
        assert_eq!(public_url.env, vec!["NORA_PUBLIC_URL"]);
        assert!(!public_url.overridden);
        assert_eq!(public_url.apply, Apply::Restart);
        let host = find_field(&view, "server.host");
        assert_eq!(host.value, Value::String("saved.host".to_string()));
        assert!(host.pending_restart);
        assert!(host.read_only);
        assert_eq!(find_field(&view, "curation.mode").apply, Apply::Sighup);
        assert_eq!(
            find_field(&view, "curation.min_release_age").apply,
            Apply::Sighup
        );
        assert_eq!(
            find_field(&view, "curation.quarantine").apply,
            Apply::Restart
        );
        assert_eq!(find_field(&view, "retention.rules").kind, FieldKind::Json);
        assert!(!find_field(&view, "storage.mode").read_only);

        let _override = EnvGuard::set("NORA_HOST", "0.0.0.0");
        let view = settings_view(&ctx.state);
        let host = find_field(&view, "server.host");
        assert!(host.overridden);
        assert_eq!(host.value, Value::String("127.0.0.1".to_string()));
        assert!(!host.pending_restart);
    }

    #[test]
    fn raw_has_no_upstreams_and_npm_has_no_list_env() {
        let _lock = crate::test_env::env_lock();
        let ctx = create_test_context();
        let raw = upstreams_view(&ctx.state, RegistryType::Raw).expect("raw view");
        assert!(!raw.supported);
        assert!(raw.sources.is_empty());
        assert!(raw.source_names.is_empty());
        assert!(raw.rules.is_empty());
        assert!(raw.groups.is_empty());
        assert!(raw.add_fields.is_empty());
        assert!(raw.env.is_empty());
        let npm = upstreams_view(&ctx.state, RegistryType::Npm).expect("npm view");
        assert!(npm.env.is_empty());
        assert!(!npm.overridden);
        assert_eq!(npm.apply, Apply::Restart);
    }

    #[tokio::test]
    async fn comments_and_unknown_keys_survive_writes() {
        let _lock = crate::test_env::env_lock();
        let content = [
            "# top comment survives",
            "[server]",
            "# public url comment",
            "public_url = \"https://old.example\"",
            "unknown_setting = \"keep me\"",
            "",
            "# trailing comment",
            "[storage]",
            "path = \"/data/storage\"",
        ]
        .join("\n");
        let (_dir, path) = config_dir(&content);
        let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        let _strict = EnvGuard::unset("NORA_CONFIG_STRICT");
        let ctx = create_test_context();
        let _view = settings_view(&ctx.state);
        let applied = apply_settings(
            &ctx.state,
            &patch(&[(
                "server.public_url",
                Value::String("https://new.example".to_string()),
            )]),
        )
        .await
        .expect("write");
        assert!(applied.restart_required);
        assert!(!applied.curation_reloaded);
        let written = fs::read_to_string(&path).expect("read back");
        assert!(written.contains("# top comment survives"), "{written}");
        assert!(written.contains("# public url comment"), "{written}");
        assert!(written.contains("# trailing comment"), "{written}");
        assert!(
            written.contains("unknown_setting = \"keep me\""),
            "{written}"
        );
        assert!(written.contains("https://new.example"), "{written}");
        assert_eq!(
            saved_config(&path).server.public_url.as_deref(),
            Some("https://new.example")
        );

        let _strict = EnvGuard::set("NORA_CONFIG_STRICT", "true");
        let before = fs::read_to_string(&path).expect("read back");
        let err = apply_settings(
            &ctx.state,
            &patch(&[(
                "server.public_url",
                Value::String("https://third.example".to_string()),
            )]),
        )
        .await
        .expect_err("unknown key refused in strict mode");
        assert_eq!(err.status(), 422);
        assert!(
            err.errors()
                .iter()
                .any(|error| error.contains("unknown config key")),
            "{:?}",
            err.errors()
        );
        assert_eq!(fs::read_to_string(&path).expect("read back"), before);
    }

    #[tokio::test]
    async fn every_v1_key_round_trips() {
        let _lock = crate::test_env::env_lock();
        let (_dir, path) = config_dir("[curation]\nquarantine = \"observe\"\n");
        let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        let ctx = context_for_file(&path);
        let mut expected: Vec<(&'static str, Value)> = Vec::new();
        for spec in ALL_FIELD_SPECS {
            if spec.read_only {
                continue;
            }
            let value = new_value_for(spec.key);
            let applied = apply_settings(&ctx.state, &patch(&[(spec.key, value.clone())]))
                .await
                .unwrap_or_else(|error| panic!("{}: {error:?}", spec.key));
            if matches!(spec.key, "curation.mode" | "curation.min_release_age") {
                assert!(applied.curation_reloaded, "{}", spec.key);
                assert!(!applied.restart_required, "{}", spec.key);
            } else {
                assert!(applied.restart_required, "{}", spec.key);
                assert!(!applied.curation_reloaded, "{}", spec.key);
            }
            // Secret fields never echo their value back through field_value, so compare
            // the write-only view (null) rather than the submitted credential.
            let expected_value = if spec.secret { Value::Null } else { value };
            expected.push((spec.key, expected_value));
        }
        let saved = saved_config(&path);
        let enabled = saved.enabled_registries();
        for (key, want) in expected {
            let got = field_value(&saved, &enabled, key);
            assert_eq!(
                normalize_json_for_compare(&got),
                normalize_json_for_compare(&want),
                "key {key}"
            );
        }
    }

    #[tokio::test]
    async fn read_only_fields_are_rejected() {
        let _lock = crate::test_env::env_lock();
        let (_dir, path) = config_dir("[server]\npublic_url = \"https://x.example\"\n");
        let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        let ctx = context_for_file(&path);
        let before = fs::read_to_string(&path).expect("read");
        let mut rejected = 0;
        for spec in ALL_FIELD_SPECS.iter().filter(|spec| spec.read_only) {
            let err = apply_settings(
                &ctx.state,
                &patch(&[(spec.key, Value::String("x".to_string()))]),
            )
            .await
            .expect_err("read-only field");
            assert_eq!(err.status(), 422);
            assert_eq!(err.errors().len(), 1);
            assert!(err.errors()[0].contains("read-only"), "{:?}", err.errors());
            rejected += 1;
        }
        assert!(rejected >= 4);
        assert_eq!(fs::read_to_string(&path).expect("read"), before);
    }

    #[tokio::test]
    async fn invalid_patch_returns_all_errors_and_keeps_file() {
        let _lock = crate::test_env::env_lock();
        let (_dir, path) = config_dir("[server]\npublic_url = \"https://keep.example\"\n");
        let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        let ctx = context_for_file(&path);
        let before = fs::read_to_string(&path).expect("read");
        let map = patch(&[
            ("storage.path", Value::String(String::new())),
            ("server.public_url", Value::String("not a url".to_string())),
        ]);
        let err = apply_settings(&ctx.state, &map)
            .await
            .expect_err("validation errors");
        assert_eq!(err.status(), 422);
        assert!(err.errors().len() >= 2, "{:?}", err.errors());
        assert!(err
            .errors()
            .iter()
            .any(|error| error.contains("storage.path")));
        assert!(err
            .errors()
            .iter()
            .any(|error| error.contains("NORA_PUBLIC_URL")));
        assert_eq!(fs::read_to_string(&path).expect("read"), before);

        let map = patch(&[
            ("retention.interval", Value::String("abc".to_string())),
            ("gc.grace_secs", Value::from(-1)),
            ("not.a.setting", Value::Bool(true)),
        ]);
        let err = apply_settings(&ctx.state, &map)
            .await
            .expect_err("patch errors");
        assert_eq!(err.status(), 422);
        assert_eq!(err.errors().len(), 3, "{:?}", err.errors());
        assert_eq!(fs::read_to_string(&path).expect("read"), before);
    }

    #[tokio::test]
    async fn env_overridden_keys_are_read_only_and_reject_writes() {
        let _lock = crate::test_env::env_lock();
        let content = [
            "[server]",
            "public_url = \"https://file.example\"",
            "[cargo]",
            "proxies = [\"https://file-up.example\"]",
        ]
        .join("\n");
        let (_dir, path) = config_dir(&content);
        let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        let ctx = create_test_context_with_config(|cfg| {
            cfg.server.public_url = Some("https://env.example".to_string());
        });
        let _url_env = EnvGuard::set("NORA_PUBLIC_URL", "https://env.example");
        let view = settings_view(&ctx.state);
        let field = find_field(&view, "server.public_url");
        assert!(field.overridden);
        assert_eq!(
            field.value,
            Value::String("https://env.example".to_string())
        );
        assert!(!field.pending_restart);
        let before = fs::read_to_string(&path).expect("read");
        let err = apply_settings(
            &ctx.state,
            &patch(&[(
                "server.public_url",
                Value::String("https://new.example".to_string()),
            )]),
        )
        .await
        .expect_err("env override");
        assert!(matches!(
            err,
            SettingsError::EnvOverridden { ref key, ref env }
                if key == "server.public_url" && env == "NORA_PUBLIC_URL"
        ));
        assert_eq!(err.status(), 409);
        assert_eq!(fs::read_to_string(&path).expect("read"), before);

        let _list_env = EnvGuard::set("NORA_CARGO_PROXIES", "https://env-up.example");
        let up = upstreams_view(&ctx.state, RegistryType::Cargo).expect("view");
        assert!(up.overridden);
        assert!(up.env.iter().any(|name| name == "NORA_CARGO_PROXIES"));
        let body = patch(&[("url", Value::String("https://new.example".to_string()))]);
        let err = add_upstream(&ctx.state, RegistryType::Cargo, None, &body)
            .await
            .expect_err("env override");
        assert!(matches!(
            err,
            SettingsError::EnvOverridden { ref key, ref env }
                if key == "cargo.proxies" && env == "NORA_CARGO_PROXIES"
        ));
        let err = reorder_sources(
            &ctx.state,
            RegistryType::Cargo,
            &["local".to_string(), "env-up.example".to_string()],
        )
        .await
        .expect_err("env override");
        assert!(matches!(
            err,
            SettingsError::EnvOverridden { ref key, ref env }
                if key == "cargo.proxies" && env == "NORA_CARGO_PROXIES"
        ));
        let err = add_package_rule(&ctx.state, RegistryType::Cargo, "*", &["local".to_string()])
            .await
            .expect_err("env override");
        assert!(matches!(
            err,
            SettingsError::EnvOverridden { ref key, ref env }
                if key == "cargo.proxies" && env == "NORA_CARGO_PROXIES"
        ));
        let err = update_package_rule(
            &ctx.state,
            RegistryType::Cargo,
            0,
            "*",
            &["local".to_string()],
        )
        .await
        .expect_err("env override");
        assert!(matches!(
            err,
            SettingsError::EnvOverridden { ref key, ref env }
                if key == "cargo.proxies" && env == "NORA_CARGO_PROXIES"
        ));
    }

    #[tokio::test]
    async fn external_file_change_conflicts_then_recovers_after_reload() {
        let _lock = crate::test_env::env_lock();
        let (_dir, path) = config_dir("[server]\npublic_url = \"https://one.example\"\n");
        let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        let ctx = context_for_file(&path);
        let _view = settings_view(&ctx.state);
        let external = "[server]\npublic_url = \"https://two.example\"\n";
        fs::write(&path, external).expect("external write");
        let err = apply_settings(
            &ctx.state,
            &patch(&[(
                "server.public_url",
                Value::String("https://three.example".to_string()),
            )]),
        )
        .await
        .expect_err("conflict");
        assert!(matches!(err, SettingsError::Conflict(_)));
        assert_eq!(err.status(), 409);
        assert_eq!(fs::read_to_string(&path).expect("read"), external);
        let _view = settings_view(&ctx.state);
        let applied = apply_settings(
            &ctx.state,
            &patch(&[(
                "server.public_url",
                Value::String("https://three.example".to_string()),
            )]),
        )
        .await
        .expect("write after reload");
        assert!(applied.restart_required);
        assert!(fs::read_to_string(&path)
            .expect("read")
            .contains("https://three.example"));
    }

    #[tokio::test]
    async fn credentials_are_masked_and_never_in_errors() {
        let _lock = crate::test_env::env_lock();
        let content = [
            "[npm]",
            "proxies = [",
            "  { url = \"https://npmuser:urlsecret@npm.example\", auth = \"authuser:authsecret\", scopes = [\"@vendor\"] },",
            "]",
        ]
        .join("\n");
        let (_dir, path) = config_dir(&content);
        let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        let ctx = context_for_file(&path);
        let view = upstreams_view(&ctx.state, RegistryType::Npm).expect("view");
        assert!(view.groups.is_empty());
        assert_eq!(view.sources.len(), 2);
        let entry = &view.sources[1];
        assert_eq!(entry.auth.as_deref(), Some(CREDENTIAL_MASK));
        assert!(
            entry.url.as_deref().is_some_and(|url| url.contains("***@")),
            "{:?}",
            entry.url
        );
        let serialized = serde_json::to_string(&view).expect("serialize view");
        for secret in ["urlsecret", "npmuser", "authsecret", "authuser"] {
            assert!(
                !serialized.contains(secret),
                "{secret} leaked: {serialized}"
            );
        }
        let before = fs::read_to_string(&path).expect("read");
        let body = patch(&[(
            "url",
            Value::String("ftp://baduser:badsecret@bad.example".to_string()),
        )]);
        let err = add_upstream(&ctx.state, RegistryType::Npm, None, &body)
            .await
            .expect_err("invalid url");
        let message = err.message();
        assert!(!message.contains("badsecret"));
        assert!(!message.contains("baduser"));
        assert!(!format!("{err:?}").contains("badsecret"));
        assert_eq!(fs::read_to_string(&path).expect("read"), before);
    }

    #[tokio::test]
    async fn curation_only_changes_reload_via_sighup() {
        let _lock = crate::test_env::env_lock();
        let (_dir, path) = config_dir("[curation]\nquarantine = \"observe\"\n");
        let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        let ctx = context_for_file(&path);
        let before = sighup_count();
        let applied = apply_settings(
            &ctx.state,
            &patch(&[("curation.mode", Value::String("audit".to_string()))]),
        )
        .await
        .expect("mode");
        assert!(applied.curation_reloaded);
        assert!(!applied.restart_required);
        assert_eq!(sighup_count(), before + 1);

        let applied = apply_settings(&ctx.state, &patch(&[("gc.enabled", Value::Bool(true))]))
            .await
            .expect("gc");
        assert!(applied.restart_required);
        assert!(!applied.curation_reloaded);
        assert_eq!(sighup_count(), before + 1);

        let applied = apply_settings(
            &ctx.state,
            &patch(&[("curation.quarantine", Value::String("enforce".to_string()))]),
        )
        .await
        .expect("quarantine");
        assert!(applied.restart_required);
        assert!(!applied.curation_reloaded);
        assert_eq!(sighup_count(), before + 2);

        let applied = apply_settings(
            &ctx.state,
            &patch(&[("curation.min_release_age", Value::String("7d".to_string()))]),
        )
        .await
        .expect("age");
        assert!(!applied.restart_required);
        assert!(applied.curation_reloaded);
        assert_eq!(sighup_count(), before + 3);
    }

    #[tokio::test]
    async fn generic_upstreams_add_reorder_remove_and_source_order() {
        let _lock = crate::test_env::env_lock();
        let content = [
            "# keep me",
            "[cargo]",
            "proxies = [",
            "  \"https://a.example\",",
            "  { url = \"https://b.example\", auth = \"user:pass\" },",
            "]",
        ]
        .join("\n");
        let (_dir, path) = config_dir(&content);
        let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        let ctx = context_for_file(&path);
        let view = upstreams_view(&ctx.state, RegistryType::Cargo).expect("view");
        assert!(view.supported);
        assert_eq!(view.env, vec!["NORA_CARGO_PROXIES"]);
        assert_eq!(view.apply, Apply::Restart);
        assert!(!view.pending_restart);
        assert!(view.groups.is_empty());
        assert_eq!(view.sources.len(), 3);
        let local = &view.sources[0];
        assert_eq!(local.name, "local");
        assert!(local.local);
        assert!(local.url.is_none());
        assert!(local.auth.is_none());
        assert!(local.ignore_version);
        assert!(!local.explicit);
        assert_eq!(local.upstream_index, None);
        assert_eq!(local.extra, Value::Object(Map::new()));
        assert_eq!(view.sources[1].name, "a.example");
        assert!(!view.sources[1].local);
        assert_eq!(view.sources[1].url.as_deref(), Some("https://a.example"));
        assert!(view.sources[1].auth.is_none());
        assert!(!view.sources[1].ignore_version);
        assert!(!view.sources[1].explicit);
        assert_eq!(view.sources[1].upstream_index, Some(0));
        assert_eq!(view.sources[2].name, "b.example");
        assert_eq!(view.sources[2].url.as_deref(), Some("https://b.example"));
        assert_eq!(view.sources[2].auth.as_deref(), Some(CREDENTIAL_MASK));
        assert_eq!(view.sources[2].upstream_index, Some(1));
        assert_eq!(view.sources[1].extra, Value::Object(Map::new()));
        assert_eq!(view.source_names, vec!["local", "a.example", "b.example"]);
        assert!(view.rules.is_empty());

        let body = patch(&[
            ("url", Value::String("https://c.example".to_string())),
            ("auth", Value::String("u:p".to_string())),
        ]);
        let applied = add_upstream(&ctx.state, RegistryType::Cargo, None, &body)
            .await
            .expect("add");
        assert!(applied.restart_required);
        let file = fs::read_to_string(&path).expect("read");
        assert!(file.contains("# keep me"), "{file}");
        let saved = saved_config(&path);
        let entries = saved.cargo.upstreams();
        let urls: Vec<&str> = entries.iter().map(|entry| entry.url()).collect();
        assert_eq!(
            urls,
            vec![
                "https://a.example",
                "https://b.example",
                "https://c.example"
            ]
        );
        assert_eq!(entries[1].auth(), Some("user:pass"));
        assert_eq!(entries[2].auth(), Some("u:p"));
        let view = upstreams_view(&ctx.state, RegistryType::Cargo).expect("view");
        assert!(view.pending_restart);
        assert_eq!(view.sources.len(), 4);
        assert_eq!(view.sources[3].auth.as_deref(), Some(CREDENTIAL_MASK));
        assert_eq!(view.sources[3].name, "c.example");

        let applied = reorder_upstreams(&ctx.state, RegistryType::Cargo, None, &[2, 0, 1])
            .await
            .expect("reorder");
        assert!(applied.restart_required);
        let saved = saved_config(&path);
        let entries = saved.cargo.upstreams();
        let urls: Vec<&str> = entries.iter().map(|entry| entry.url()).collect();
        assert_eq!(
            urls,
            vec![
                "https://c.example",
                "https://a.example",
                "https://b.example"
            ]
        );
        assert_eq!(
            saved.cargo.source_order.as_deref(),
            Some(
                ["local", "c.example", "a.example", "b.example"]
                    .map(str::to_string)
                    .as_slice()
            )
        );
        assert!(fs::read_to_string(&path)
            .expect("read")
            .contains("# keep me"));
        let view = upstreams_view(&ctx.state, RegistryType::Cargo).expect("view");
        assert_eq!(
            view.sources
                .iter()
                .map(|source| source.name.as_str())
                .collect::<Vec<_>>(),
            vec!["local", "c.example", "a.example", "b.example"]
        );

        remove_upstream(&ctx.state, RegistryType::Cargo, None, 1)
            .await
            .expect("remove");
        let saved = saved_config(&path);
        let entries = saved.cargo.upstreams();
        let urls: Vec<&str> = entries.iter().map(|entry| entry.url()).collect();
        assert_eq!(urls, vec!["https://c.example", "https://b.example"]);
        assert_eq!(entries[1].auth(), Some("user:pass"));
        assert_eq!(
            saved.cargo.source_order.as_deref(),
            Some(
                ["local", "c.example", "b.example"]
                    .map(str::to_string)
                    .as_slice()
            )
        );
        let err = remove_upstream(&ctx.state, RegistryType::Cargo, None, 9)
            .await
            .expect_err("out of range");
        assert_eq!(err.status(), 404);

        let err = reorder_upstreams(&ctx.state, RegistryType::Cargo, None, &[0, 0])
            .await
            .expect_err("not a permutation");
        assert_eq!(err.status(), 422);
    }

    #[tokio::test]
    async fn legacy_upstream_materializes_and_removing_last_clears_fallback() {
        let _lock = crate::test_env::env_lock();
        let content = [
            "[cargo]",
            "proxy = \"https://legacy.example\"",
            "proxy_auth = \"user:pass\"",
        ]
        .join("\n");
        let (_dir, path) = config_dir(&content);
        let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        let ctx = context_for_file(&path);
        let view = upstreams_view(&ctx.state, RegistryType::Cargo).expect("view");
        assert_eq!(view.sources.len(), 2);
        assert_eq!(
            view.sources[1].url.as_deref(),
            Some("https://legacy.example")
        );
        assert_eq!(view.sources[1].auth.as_deref(), Some(CREDENTIAL_MASK));
        let body = patch(&[("url", Value::String("https://new.example".to_string()))]);
        add_upstream(&ctx.state, RegistryType::Cargo, None, &body)
            .await
            .expect("add");
        let saved = saved_config(&path);
        let entries = saved.cargo.upstreams();
        let urls: Vec<&str> = entries.iter().map(|entry| entry.url()).collect();
        assert_eq!(urls, vec!["https://legacy.example", "https://new.example"]);
        assert_eq!(entries[0].auth(), Some("user:pass"));
        assert!(saved.cargo.source_order.is_none());
        remove_upstream(&ctx.state, RegistryType::Cargo, None, 1)
            .await
            .expect("remove new");
        remove_upstream(&ctx.state, RegistryType::Cargo, None, 0)
            .await
            .expect("remove last");
        let saved = saved_config(&path);
        assert!(saved.cargo.upstreams().is_empty());
    }

    #[tokio::test]
    async fn npm_and_docker_upstream_fields() {
        let _lock = crate::test_env::env_lock();
        let (_dir, path) = config_dir("[npm]\nproxies = [\"https://registry.npmjs.org\"]\n");
        let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        let ctx = context_for_file(&path);
        let view = upstreams_view(&ctx.state, RegistryType::Npm).expect("npm view");
        assert_eq!(view.add_fields.len(), 7);
        let keys: Vec<&str> = view.add_fields.iter().map(|f| f.key.as_str()).collect();
        assert_eq!(
            keys,
            vec![
                "url",
                "auth",
                "name",
                "ignore_version",
                "explicit",
                "scopes",
                "auth_bearer_env"
            ]
        );
        assert!(view.add_fields[1].secret);
        assert_eq!(view.add_fields[3].kind, FieldKind::Bool);
        assert_eq!(view.add_fields[4].kind, FieldKind::Bool);
        assert_eq!(view.source_names, vec!["local", "registry.npmjs.org"]);
        let body = patch(&[
            ("url", Value::String("https://vendor.example".to_string())),
            ("scopes", serde_json::json!(["@vendor"])),
            ("auth", Value::String("user:pass".to_string())),
        ]);
        add_upstream(&ctx.state, RegistryType::Npm, None, &body)
            .await
            .expect("add npm");
        let saved = saved_config(&path);
        assert_eq!(saved.npm.proxies.len(), 2);
        let view = upstreams_view(&ctx.state, RegistryType::Npm).expect("npm view");
        assert_eq!(view.sources.len(), 3);
        let entry = &view.sources[2];
        assert_eq!(entry.name, "vendor.example");
        assert_eq!(entry.url.as_deref(), Some("https://vendor.example"));
        assert_eq!(entry.auth.as_deref(), Some(CREDENTIAL_MASK));
        assert_eq!(entry.extra["scopes"], serde_json::json!(["@vendor"]));
        assert_eq!(entry.extra["auth_bearer_env"], Value::Null);

        let _token = EnvGuard::set("NORA_NPM_VENDOR_TOKEN", "super-secret-token-value");
        let body = patch(&[
            ("url", Value::String("https://vendor2.example".to_string())),
            ("scopes", Value::String("@other".to_string())),
            (
                "auth_bearer_env",
                Value::String("NORA_NPM_VENDOR_TOKEN".to_string()),
            ),
        ]);
        add_upstream(&ctx.state, RegistryType::Npm, None, &body)
            .await
            .expect("add npm bearer");
        let view = upstreams_view(&ctx.state, RegistryType::Npm).expect("npm view");
        let entry = &view.sources[3];
        assert_eq!(entry.name, "vendor2.example");
        assert_eq!(
            entry.extra["auth_bearer_env"],
            Value::String("NORA_NPM_VENDOR_TOKEN".to_string())
        );
        assert_eq!(entry.auth.as_deref(), Some(CREDENTIAL_MASK));
        let serialized = serde_json::to_string(&view).expect("serialize");
        assert!(!serialized.contains("super-secret-token-value"));
        let before = fs::read_to_string(&path).expect("read");
        let dup = patch(&[
            ("url", Value::String("https://vendor3.example".to_string())),
            ("scopes", serde_json::json!(["@vendor"])),
        ]);
        let err = add_upstream(&ctx.state, RegistryType::Npm, None, &dup)
            .await
            .expect_err("duplicate scope");
        assert_eq!(err.status(), 422);
        assert_eq!(fs::read_to_string(&path).expect("read"), before);

        let (_docker_dir, docker_path) = config_dir("");
        let _docker_path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&docker_path));
        let docker_ctx = context_for_file(&docker_path);
        let view = upstreams_view(&docker_ctx.state, RegistryType::Docker).expect("docker view");
        let add_keys: Vec<&str> = view.add_fields.iter().map(|f| f.key.as_str()).collect();
        assert_eq!(
            add_keys,
            vec![
                "url",
                "auth",
                "name",
                "ignore_version",
                "explicit",
                "prefix",
                "namespace",
                "namespaces",
                "metadata_ttl"
            ]
        );
        assert_eq!(view.sources.len(), 2);
        assert_eq!(view.sources[0].name, "local");
        let body = patch(&[
            ("url", Value::String("https://ghcr.io".to_string())),
            ("auth", Value::String("user:pass".to_string())),
            ("prefix", Value::String("ghcr".to_string())),
            ("namespace", Value::String("ghcr-io".to_string())),
            ("namespaces", serde_json::json!(["team-*"])),
            ("metadata_ttl", Value::from(120)),
        ]);
        add_upstream(&docker_ctx.state, RegistryType::Docker, None, &body)
            .await
            .expect("add docker");
        let saved = saved_config(&docker_path);
        assert_eq!(saved.docker.upstreams.len(), 2);
        let added = &saved.docker.upstreams[1];
        assert_eq!(added.url, "https://ghcr.io");
        assert_eq!(added.prefix.as_deref(), Some("ghcr"));
        assert_eq!(added.namespace.as_deref(), Some("ghcr-io"));
        assert_eq!(added.namespaces, vec!["team-*"]);
        assert_eq!(added.metadata_ttl, Some(120));
        assert!(added.auth.is_some());
        let view = upstreams_view(&docker_ctx.state, RegistryType::Docker).expect("docker view");
        assert_eq!(view.sources.len(), 3);
        let entries = &view.sources[2..];
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].extra["prefix"],
            Value::String("ghcr".to_string())
        );
        assert_eq!(
            entries[0].extra["namespace"],
            Value::String("ghcr-io".to_string())
        );
        assert_eq!(
            entries[0].extra["namespaces"],
            serde_json::json!(["team-*"])
        );
        assert_eq!(entries[0].extra["metadata_ttl"], Value::from(120));
        assert_eq!(entries[0].auth.as_deref(), Some(CREDENTIAL_MASK));
    }

    #[tokio::test]
    async fn rpm_and_deb_repository_groups() {
        let _lock = crate::test_env::env_lock();
        let (_dir, path) = config_dir("");
        let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        let ctx = context_for_file(&path);
        let view = upstreams_view(&ctx.state, RegistryType::Rpm).expect("rpm view");
        let add_keys: Vec<&str> = view.add_fields.iter().map(|f| f.key.as_str()).collect();
        assert_eq!(
            add_keys,
            vec!["group", "url", "auth", "name", "ignore_version", "explicit"]
        );
        let body = patch(&[
            ("group", Value::String("fedora".to_string())),
            (
                "url",
                Value::String("https://rpm.example/fedora".to_string()),
            ),
        ]);
        add_upstream(&ctx.state, RegistryType::Rpm, Some("fedora"), &body)
            .await
            .expect("add first rpm");
        let body = patch(&[
            ("group", Value::String("fedora".to_string())),
            (
                "url",
                Value::String("https://mirror.example/fedora".to_string()),
            ),
            ("auth", Value::String("user:pass".to_string())),
        ]);
        add_upstream(&ctx.state, RegistryType::Rpm, Some("fedora"), &body)
            .await
            .expect("add second rpm");
        let saved = saved_config(&path);
        let fedora = saved.rpm.proxies.get("fedora").expect("fedora repo");
        assert_eq!(fedora.entries().len(), 2);
        assert_eq!(fedora.entries()[1].url(), "https://mirror.example/fedora");
        assert_eq!(fedora.entries()[1].auth(), Some("user:pass"));
        let view = upstreams_view(&ctx.state, RegistryType::Rpm).expect("rpm view");
        assert_eq!(view.groups.len(), 1);
        assert_eq!(view.groups[0].name.as_deref(), Some("fedora"));
        assert_eq!(view.groups[0].entries.len(), 2);
        assert!(view.sources.is_empty());
        assert!(view.source_names.is_empty());
        assert!(view.rules.is_empty());
        assert_eq!(view.groups[0].entries[0].name, "rpm.example");
        assert_eq!(view.groups[0].entries[1].name, "mirror.example");
        assert!(!view.groups[0].entries[0].ignore_version);
        assert!(!view.groups[0].entries[0].explicit);
        assert_eq!(
            view.groups[0].entries[1].auth.as_deref(),
            Some(CREDENTIAL_MASK)
        );
        update_upstream(
            &ctx.state,
            RegistryType::Rpm,
            Some("fedora"),
            1,
            &patch(&[
                ("name", Value::String("mirror".to_string())),
                ("ignore_version", Value::Bool(true)),
                ("explicit", Value::Bool(true)),
            ]),
        )
        .await
        .expect("update rpm flags");
        let saved = saved_config(&path);
        let fedora = saved.rpm.proxies.get("fedora").expect("fedora repo");
        assert_eq!(fedora.entries()[1].name(), Some("mirror"));
        assert!(fedora.entries()[1].ignore_version());
        assert!(fedora.entries()[1].explicit());
        let view = upstreams_view(&ctx.state, RegistryType::Rpm).expect("rpm view");
        assert_eq!(view.groups[0].entries[1].name, "mirror");
        assert!(view.groups[0].entries[1].ignore_version);
        assert!(view.groups[0].entries[1].explicit);
        reorder_upstreams(&ctx.state, RegistryType::Rpm, Some("fedora"), &[1, 0])
            .await
            .expect("reorder rpm");
        let saved = saved_config(&path);
        let fedora = saved.rpm.proxies.get("fedora").expect("fedora repo");
        assert_eq!(fedora.entries()[0].url(), "https://mirror.example/fedora");
        assert_eq!(fedora.entries()[1].url(), "https://rpm.example/fedora");
        remove_upstream(&ctx.state, RegistryType::Rpm, Some("fedora"), 0)
            .await
            .expect("remove rpm");
        let saved = saved_config(&path);
        assert_eq!(
            saved
                .rpm
                .proxies
                .get("fedora")
                .expect("fedora")
                .entries()
                .len(),
            1
        );
        let missing = patch(&[("url", Value::String("https://x.example".to_string()))]);
        let err = add_upstream(&ctx.state, RegistryType::Rpm, None, &missing)
            .await
            .expect_err("group required");
        assert_eq!(err.status(), 422);
        let flat_body = patch(&[
            ("group", Value::String("repo".to_string())),
            ("url", Value::String("https://x.example".to_string())),
        ]);
        let err = add_upstream(&ctx.state, RegistryType::Cargo, None, &flat_body)
            .await
            .expect_err("flat has no groups");
        assert_eq!(err.status(), 422);
        let body = patch(&[
            ("group", Value::String("debian".to_string())),
            (
                "url",
                Value::String("https://deb.example/debian".to_string()),
            ),
        ]);
        add_upstream(&ctx.state, RegistryType::Deb, Some("debian"), &body)
            .await
            .expect("add deb");
        let view = upstreams_view(&ctx.state, RegistryType::Deb).expect("deb view");
        assert_eq!(view.groups.len(), 1);
        assert_eq!(view.groups[0].name.as_deref(), Some("debian"));
        assert_eq!(view.groups[0].entries.len(), 1);
        assert_eq!(view.groups[0].entries[0].name, "deb.example");
        assert!(!view.groups[0].entries[0].ignore_version);
        assert!(!view.groups[0].entries[0].explicit);
        remove_upstream(&ctx.state, RegistryType::Deb, Some("debian"), 0)
            .await
            .expect("remove deb");
        let saved = saved_config(&path);
        assert!(saved.deb.proxies.is_empty());
    }

    #[tokio::test]
    async fn new_repository_groups_are_added_and_read_back() {
        let _lock = crate::test_env::env_lock();
        let (_dir, path) = config_dir("");
        let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        let ctx = context_for_file(&path);
        let cases = [
            (
                RegistryType::Rpm,
                "kubernetes",
                "https://k8s.example/rpm",
                "ubuntu",
                "https://ubuntu.example/rpm",
            ),
            (
                RegistryType::Deb,
                "kubernetes",
                "https://k8s.example/deb",
                "ubuntu",
                "https://ubuntu.example/deb",
            ),
        ];
        for (format, repo, url, second_repo, second_url) in cases {
            let body = patch(&[
                ("group", Value::String(repo.to_string())),
                ("url", Value::String(url.to_string())),
            ]);
            add_upstream(&ctx.state, format, None, &body)
                .await
                .expect("new repository from a body group");
            let body = patch(&[
                ("group", Value::String(second_repo.to_string())),
                ("url", Value::String(second_url.to_string())),
            ]);
            add_upstream(&ctx.state, format, Some(second_repo), &body)
                .await
                .expect("second new repository from a group parameter");
            let body = patch(&[
                ("group", Value::String(repo.to_string())),
                ("url", Value::String(format!("{url}/mirror"))),
            ]);
            add_upstream(&ctx.state, format, Some(repo), &body)
                .await
                .expect("second source in the new repository");

            let view = upstreams_view(&ctx.state, format).expect("view");
            let names: Vec<&str> = view
                .groups
                .iter()
                .filter_map(|group| group.name.as_deref())
                .collect();
            assert!(names.contains(&repo), "{format:?}: {names:?}");
            assert!(names.contains(&second_repo), "{format:?}: {names:?}");
            let group = view
                .groups
                .iter()
                .find(|group| group.name.as_deref() == Some(repo))
                .expect("new repository group");
            assert_eq!(group.entries.len(), 2);
            let saved = saved_config(&path);
            match format {
                RegistryType::Rpm => {
                    assert_eq!(
                        saved
                            .rpm
                            .proxies
                            .get(repo)
                            .expect("rpm repo")
                            .entries()
                            .len(),
                        2
                    );
                    assert!(saved.rpm.proxies.contains_key(second_repo));
                }
                RegistryType::Deb => {
                    assert_eq!(
                        saved
                            .deb
                            .proxies
                            .get(repo)
                            .expect("deb repo")
                            .entries()
                            .len(),
                        2
                    );
                    assert!(saved.deb.proxies.contains_key(second_repo));
                }
                _ => unreachable!(),
            }
        }
    }

    #[tokio::test]
    async fn no_config_file_is_reported() {
        let _lock = crate::test_env::env_lock();
        let _path_env = EnvGuard::unset("NORA_CONFIG_PATH");
        let ctx = create_test_context();
        let view = settings_view(&ctx.state);
        assert!(view.config_path.is_none());
        assert!(!view.writable);
        let err = apply_settings(
            &ctx.state,
            &patch(&[(
                "server.public_url",
                Value::String("https://x.example".to_string()),
            )]),
        )
        .await
        .expect_err("no config");
        assert!(matches!(err, SettingsError::NoConfigFile));
        assert_eq!(err.status(), 409);
    }

    #[tokio::test]
    async fn unwritable_targets_are_reported() {
        let _lock = crate::test_env::env_lock();
        let _none = EnvGuard::unset("NORA_CONFIG_PATH");
        let ctx = create_test_context();
        let dir = TempDir::new().expect("tempdir");
        let blocker = dir.path().join("not-a-dir");
        fs::write(&blocker, "x").expect("write blocker");
        let blocked_path = blocker.join("config.toml");
        let _blocked_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&blocked_path));
        let view = settings_view(&ctx.state);
        assert_eq!(
            view.config_path.as_deref(),
            Some(path_string(&blocked_path).as_str())
        );
        assert!(!view.writable);
        let err = apply_settings(
            &ctx.state,
            &patch(&[(
                "server.public_url",
                Value::String("https://x.example".to_string()),
            )]),
        )
        .await
        .expect_err("unwritable");
        assert!(matches!(err, SettingsError::Unwritable(_)));
        assert_eq!(err.status(), 500);
        assert!(err.message().contains("chown"));
        assert!(err.message().contains("chmod"));
        let target_dir = dir.path().join("configdir");
        fs::create_dir(&target_dir).expect("mkdir");
        let _dir_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&target_dir));
        let err = apply_settings(
            &ctx.state,
            &patch(&[(
                "server.public_url",
                Value::String("https://x.example".to_string()),
            )]),
        )
        .await
        .expect_err("directory target");
        assert!(matches!(err, SettingsError::Unwritable(_)));
        assert!(err.message().contains("directory"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlink_config_target_is_refused() {
        let _lock = crate::test_env::env_lock();
        let dir = TempDir::new().expect("tempdir");
        let target = dir.path().join("real.toml");
        fs::write(&target, "[server]\npublic_url = \"https://keep.example\"\n").expect("write");
        let link = dir.path().join("link.toml");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        let _link_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&link));
        let ctx = create_test_context();
        let before = fs::read_to_string(&target).expect("read");
        let view = settings_view(&ctx.state);
        assert!(!view.writable);
        let err = apply_settings(
            &ctx.state,
            &patch(&[(
                "server.public_url",
                Value::String("https://x.example".to_string()),
            )]),
        )
        .await
        .expect_err("symlink");
        match err {
            SettingsError::Unwritable(message) => assert!(message.contains("symbolic link")),
            other => panic!("unexpected error: {other:?}"),
        }
        assert_eq!(fs::read_to_string(&target).expect("read"), before);
    }

    #[tokio::test]
    async fn array_of_tables_upstreams_reorder() {
        let _lock = crate::test_env::env_lock();
        let content = [
            "[npm]",
            "",
            "[[npm.proxies]]",
            "url = \"https://a.example/npm\"",
            "",
            "[[npm.proxies]]",
            "url = \"https://b.example/npm\"",
        ]
        .join("\n");
        let (_dir, path) = config_dir(&content);
        let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        let ctx = context_for_file(&path);
        let applied = reorder_upstreams(&ctx.state, RegistryType::Npm, None, &[1, 0])
            .await
            .expect("reorder table entries");
        assert!(applied.restart_required);
        let written = fs::read_to_string(&path).expect("read");
        let b_at = written.find("b.example").expect("b present");
        let a_at = written.find("a.example").expect("a present");
        assert!(b_at < a_at, "reordered in file: {written}");
        let saved = saved_config(&path);
        let urls: Vec<&str> = saved.npm.proxies.iter().map(|entry| entry.url()).collect();
        assert_eq!(urls, vec!["https://b.example/npm", "https://a.example/npm"]);
        assert_eq!(
            saved.npm.source_order.as_deref(),
            Some(
                ["local", "b.example", "a.example"]
                    .map(str::to_string)
                    .as_slice()
            )
        );
        let view = upstreams_view(&ctx.state, RegistryType::Npm).expect("view");
        assert_eq!(view.source_names, vec!["local", "b.example", "a.example"]);
    }

    #[tokio::test]
    async fn storage_fields_are_exposed_and_editable() {
        let _lock = crate::test_env::env_lock();
        let (_dir, path) = config_dir("[storage]\nmode = \"local\"\npath = \"/data/storage\"\n");
        let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        let ctx = create_test_context();
        let view = settings_view(&ctx.state);
        let storage = view
            .sections
            .iter()
            .find(|section| section.id == "storage")
            .expect("storage section");
        let keys: Vec<&str> = storage
            .fields
            .iter()
            .map(|field| field.key.as_str())
            .collect();
        assert_eq!(
            keys,
            vec![
                "storage.mode",
                "storage.path",
                "storage.bucket",
                "storage.s3_url",
                "storage.s3_region",
                "storage.s3_virtual_hosted",
                "storage.s3_access_key",
                "storage.s3_secret_key",
                "storage.gcs_service_account_path",
                "storage.gcs_base_url",
                "storage.answer_timeout_secs",
            ]
        );
        for key in [
            "storage.mode",
            "storage.path",
            "storage.bucket",
            "storage.s3_url",
            "storage.s3_region",
            "storage.s3_virtual_hosted",
            "storage.s3_access_key",
            "storage.s3_secret_key",
            "storage.gcs_service_account_path",
            "storage.gcs_base_url",
            "storage.answer_timeout_secs",
        ] {
            let field = find_field(&view, key);
            assert!(!field.read_only, "{key} must be editable");
            assert_eq!(field.apply, Apply::Restart, "{key}");
        }
        let mode = find_field(&view, "storage.mode");
        assert_eq!(mode.kind, FieldKind::Select);
        assert_eq!(mode.env, vec!["NORA_STORAGE_MODE"]);
        let option_values: Vec<&str> = mode
            .options
            .iter()
            .map(|option| option.value.as_str())
            .collect();
        assert_eq!(option_values, vec!["local", "s3", "gcs"]);
        assert_eq!(
            find_field(&view, "storage.bucket").env,
            vec!["NORA_STORAGE_BUCKET"]
        );
        assert_eq!(
            find_field(&view, "storage.s3_url").env,
            vec!["NORA_STORAGE_S3_URL"]
        );
        assert_eq!(
            find_field(&view, "storage.s3_region").env,
            vec!["NORA_STORAGE_S3_REGION"]
        );
        assert_eq!(
            find_field(&view, "storage.s3_virtual_hosted").env,
            vec!["NORA_STORAGE_S3_VIRTUAL_HOSTED"]
        );
        assert_eq!(
            find_field(&view, "storage.answer_timeout_secs").env,
            vec!["NORA_STORAGE_ANSWER_TIMEOUT_SECS"]
        );
        assert_eq!(
            find_field(&view, "storage.s3_virtual_hosted").kind,
            FieldKind::Bool
        );
        assert_eq!(
            find_field(&view, "storage.answer_timeout_secs").kind,
            FieldKind::Number
        );
        for (key, env) in [
            ("storage.s3_access_key", "NORA_STORAGE_S3_ACCESS_KEY"),
            ("storage.s3_secret_key", "NORA_STORAGE_S3_SECRET_KEY"),
        ] {
            let field = find_field(&view, key);
            assert_eq!(field.kind, FieldKind::Text, "{key}");
            assert!(field.secret, "{key}");
            assert!(field.value.is_null(), "{key} value must not be exposed");
            assert_eq!(field.env, vec![env]);
        }
        for (key, env) in [
            (
                "storage.gcs_service_account_path",
                "NORA_STORAGE_GCS_SERVICE_ACCOUNT_PATH",
            ),
            ("storage.gcs_base_url", "NORA_STORAGE_GCS_BASE_URL"),
        ] {
            let field = find_field(&view, key);
            assert_eq!(field.kind, FieldKind::Text, "{key}");
            assert!(!field.secret, "{key}");
            assert_eq!(field.env, vec![env]);
        }
    }

    #[tokio::test]
    async fn storage_fields_write_round_trip_and_clear_nullable_keys() {
        let _lock = crate::test_env::env_lock();
        let content = [
            "# storage comment",
            "[storage]",
            "# mode comment",
            "mode = \"local\"",
            "path = \"/data/storage\"",
            "# trailing storage comment",
        ]
        .join("\n");
        let (_dir, path) = config_dir(&content);
        let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        let ctx = context_for_file(&path);
        let _view = settings_view(&ctx.state);
        let applied = apply_settings(
            &ctx.state,
            &patch(&[
                ("storage.mode", Value::String("s3".to_string())),
                ("storage.bucket", Value::String("artifacts".to_string())),
                (
                    "storage.s3_url",
                    Value::String("http://s3.example.com:9000".to_string()),
                ),
                ("storage.s3_region", Value::String("eu-west-1".to_string())),
                ("storage.s3_virtual_hosted", Value::Bool(true)),
                (
                    "storage.gcs_service_account_path",
                    Value::String("/etc/nora/sa.json".to_string()),
                ),
                (
                    "storage.gcs_base_url",
                    Value::String("http://127.0.0.1:4443".to_string()),
                ),
                ("storage.answer_timeout_secs", Value::from(30u64)),
            ]),
        )
        .await
        .expect("write storage settings");
        assert!(applied.restart_required);
        let written = fs::read_to_string(&path).expect("read back");
        for marker in [
            "# storage comment",
            "# mode comment",
            "# trailing storage comment",
        ] {
            assert!(written.contains(marker), "missing {marker}: {written}");
        }
        for expected in [
            "mode = \"s3\"",
            "bucket = \"artifacts\"",
            "s3_url = \"http://s3.example.com:9000\"",
            "s3_region = \"eu-west-1\"",
            "s3_virtual_hosted = true",
            "gcs_service_account_path = \"/etc/nora/sa.json\"",
            "gcs_base_url = \"http://127.0.0.1:4443\"",
            "answer_timeout_secs = 30",
        ] {
            assert!(written.contains(expected), "missing {expected}: {written}");
        }
        let saved = saved_config(&path);
        assert_eq!(saved.storage.mode, crate::config::StorageMode::S3);
        assert_eq!(saved.storage.bucket, "artifacts");
        assert_eq!(saved.storage.s3_url, "http://s3.example.com:9000");
        assert_eq!(saved.storage.s3_region, "eu-west-1");
        assert!(saved.storage.s3_virtual_hosted);
        assert_eq!(
            saved.storage.gcs_service_account_path.as_deref(),
            Some("/etc/nora/sa.json")
        );
        assert_eq!(
            saved.storage.gcs_base_url.as_deref(),
            Some("http://127.0.0.1:4443")
        );
        assert_eq!(saved.storage.answer_timeout_secs, 30);

        // Reload so the running configuration carries the nullable values, then clear them
        // with empty strings: each key is removed from the file.
        let ctx = context_for_file(&path);
        let applied = apply_settings(
            &ctx.state,
            &patch(&[
                (
                    "storage.gcs_service_account_path",
                    Value::String(String::new()),
                ),
                ("storage.gcs_base_url", Value::String(String::new())),
            ]),
        )
        .await
        .expect("clear nullable storage keys");
        assert!(applied.restart_required);
        let written = fs::read_to_string(&path).expect("read back");
        assert!(!written.contains("gcs_service_account_path"), "{written}");
        assert!(!written.contains("gcs_base_url"), "{written}");
        assert!(written.contains("# trailing storage comment"), "{written}");
        let saved = saved_config(&path);
        assert_eq!(saved.storage.gcs_service_account_path, None);
        assert_eq!(saved.storage.gcs_base_url, None);
    }

    #[tokio::test]
    async fn storage_secret_fields_are_write_only_and_blank_is_a_noop() {
        let _lock = crate::test_env::env_lock();
        let (_dir, path) = config_dir("[storage]\nmode = \"s3\"\nbucket = \"artifacts\"\n");
        let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        let ctx = context_for_file(&path);
        let view = settings_view(&ctx.state);
        for key in ["storage.s3_access_key", "storage.s3_secret_key"] {
            let field = find_field(&view, key);
            assert!(field.secret, "{key}");
            assert!(field.value.is_null(), "{key}");
            assert!(!field.read_only, "{key}");
            assert_eq!(field.kind, FieldKind::Text, "{key}");
        }
        let applied = apply_settings(
            &ctx.state,
            &patch(&[
                (
                    "storage.s3_access_key",
                    Value::String("access-key-123".to_string()),
                ),
                (
                    "storage.s3_secret_key",
                    Value::String("secret-key-456".to_string()),
                ),
            ]),
        )
        .await
        .expect("write secrets");
        assert!(applied.restart_required);
        let written = fs::read_to_string(&path).expect("read back");
        assert!(
            written.contains("s3_access_key = \"access-key-123\""),
            "{written}"
        );
        assert!(
            written.contains("s3_secret_key = \"secret-key-456\""),
            "{written}"
        );

        // Reload so the running configuration carries the credentials, then check that the
        // view, its serialization and field_value never expose them.
        let ctx = context_for_file(&path);
        let saved = saved_config(&path);
        assert_eq!(
            crate::secrets::expose_opt(&saved.storage.s3_access_key),
            Some("access-key-123")
        );
        assert_eq!(
            crate::secrets::expose_opt(&saved.storage.s3_secret_key),
            Some("secret-key-456")
        );
        let view = settings_view(&ctx.state);
        let serialized = serde_json::to_string(&view).expect("serialize view");
        for secret in ["access-key-123", "secret-key-456"] {
            assert!(
                !serialized.contains(secret),
                "{secret} leaked: {serialized}"
            );
        }
        for key in ["storage.s3_access_key", "storage.s3_secret_key"] {
            assert!(find_field(&view, key).value.is_null(), "{key}");
            assert!(
                field_value(&saved, &saved.enabled_registries(), key).is_null(),
                "{key}"
            );
        }

        // Empty strings and null keep the file untouched and never report a change.
        let before = fs::read_to_string(&path).expect("read");
        for value in [Value::String(String::new()), Value::Null] {
            let applied = apply_settings(
                &ctx.state,
                &patch(&[
                    ("storage.s3_access_key", value.clone()),
                    ("storage.s3_secret_key", value),
                ]),
            )
            .await
            .expect("blank secret");
            assert!(!applied.restart_required);
            assert_eq!(applied.message, "No changes.");
            assert_eq!(fs::read_to_string(&path).expect("read"), before);
        }
        // Re-submitting the stored credential is also a no-op.
        let applied = apply_settings(
            &ctx.state,
            &patch(&[(
                "storage.s3_access_key",
                Value::String("access-key-123".to_string()),
            )]),
        )
        .await
        .expect("unchanged secret");
        assert!(!applied.restart_required);
        assert_eq!(fs::read_to_string(&path).expect("read"), before);
    }

    #[tokio::test]
    async fn storage_s3_mode_requires_a_bucket() {
        let _lock = crate::test_env::env_lock();
        let (_dir, path) = config_dir("[storage]\nmode = \"local\"\npath = \"/data/storage\"\n");
        let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        let ctx = context_for_file(&path);
        let before = fs::read_to_string(&path).expect("read");
        let err = apply_settings(
            &ctx.state,
            &patch(&[
                ("storage.mode", Value::String("s3".to_string())),
                ("storage.bucket", Value::String(String::new())),
            ]),
        )
        .await
        .expect_err("s3 mode without bucket");
        assert_eq!(err.status(), 422);
        assert!(
            err.errors()
                .iter()
                .any(|error| error.contains("storage.bucket")),
            "{:?}",
            err.errors()
        );
        assert_eq!(fs::read_to_string(&path).expect("read"), before);

        let applied = apply_settings(
            &ctx.state,
            &patch(&[
                ("storage.mode", Value::String("s3".to_string())),
                ("storage.bucket", Value::String("artifacts".to_string())),
            ]),
        )
        .await
        .expect("s3 mode with bucket");
        assert!(applied.restart_required);
        let saved = saved_config(&path);
        assert_eq!(saved.storage.mode, crate::config::StorageMode::S3);
        assert_eq!(saved.storage.bucket, "artifacts");
    }

    #[tokio::test]
    async fn storage_env_overrides_are_read_only_and_reject_writes() {
        let _lock = crate::test_env::env_lock();
        let content = [
            "[storage]",
            "mode = \"local\"",
            "path = \"/data/storage\"",
            "s3_url = \"http://127.0.0.1:9000\"",
        ]
        .join("\n");
        let (_dir, path) = config_dir(&content);
        let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        let ctx = context_for_file(&path);
        let before = fs::read_to_string(&path).expect("read");

        let _mode_env = EnvGuard::set("NORA_STORAGE_MODE", "s3");
        let view = settings_view(&ctx.state);
        assert!(find_field(&view, "storage.mode").overridden);
        let err = apply_settings(
            &ctx.state,
            &patch(&[("storage.mode", Value::String("s3".to_string()))]),
        )
        .await
        .expect_err("storage.mode env override");
        assert!(
            matches!(
                err,
                SettingsError::EnvOverridden { ref key, ref env }
                    if key == "storage.mode" && env == "NORA_STORAGE_MODE"
            ),
            "{err:?}"
        );
        assert_eq!(err.status(), 409);
        assert_eq!(fs::read_to_string(&path).expect("read"), before);

        let _url_env = EnvGuard::set("NORA_STORAGE_S3_URL", "http://env-s3.example:9000");
        let view = settings_view(&ctx.state);
        assert!(find_field(&view, "storage.s3_url").overridden);
        let err = apply_settings(
            &ctx.state,
            &patch(&[(
                "storage.s3_url",
                Value::String("http://file-s3.example:9000".to_string()),
            )]),
        )
        .await
        .expect_err("storage.s3_url env override");
        assert!(
            matches!(
                err,
                SettingsError::EnvOverridden { ref key, ref env }
                    if key == "storage.s3_url" && env == "NORA_STORAGE_S3_URL"
            ),
            "{err:?}"
        );
        assert_eq!(err.status(), 409);
        assert_eq!(fs::read_to_string(&path).expect("read"), before);
    }

    #[tokio::test]
    async fn registry_options_omit_all_and_list_every_format() {
        let _lock = crate::test_env::env_lock();
        let (_dir, path) = config_dir("[registries]\nenable = [\"docker\", \"npm\"]\n");
        let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        let ctx = context_for_file(&path);
        let view = settings_view(&ctx.state);
        let field = find_field(&view, "registries.enable");
        let values: Vec<&str> = field
            .options
            .iter()
            .map(|option| option.value.as_str())
            .collect();
        let expected: Vec<&str> = RegistryType::all()
            .iter()
            .map(RegistryType::as_str)
            .collect();
        assert_eq!(values, expected);
        assert_eq!(values.len(), 20);
        assert!(!values.contains(&"all"), "{values:?}");
    }

    #[tokio::test]
    async fn registry_enable_all_forms_expand_on_read() {
        let _lock = crate::test_env::env_lock();
        let _enable_env = EnvGuard::unset("NORA_REGISTRIES_ENABLE");
        let all_covered: Vec<String> = RegistryType::all()
            .iter()
            .filter(|rt| rt.in_all())
            .map(|rt| rt.as_str().to_string())
            .collect();
        let all_but_maven: Vec<String> = all_covered
            .iter()
            .filter(|name| name.as_str() != "maven")
            .cloned()
            .collect();
        for (content, want) in [
            ("[registries]\nenable = \"all\"\n", all_covered.clone()),
            (
                "[registries]\nenable = [\"all\", \"-maven\"]\n",
                all_but_maven,
            ),
        ] {
            let (_dir, path) = config_dir(content);
            let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
            let ctx = context_for_file(&path);
            let view = settings_view(&ctx.state);
            let field = find_field(&view, "registries.enable");
            let got: Vec<String> = field
                .value
                .as_array()
                .expect("enable value is an array")
                .iter()
                .map(|value| value.as_str().expect("format name").to_string())
                .collect();
            assert_eq!(got, want, "{content}");
            assert!(!got.iter().any(|name| name == "all"), "{content}");
            assert!(!field.pending_restart, "{content}");
        }
    }

    #[tokio::test]
    async fn registry_enable_all_patch_writes_explicit_formats() {
        let _lock = crate::test_env::env_lock();
        let content = [
            "[registries]",
            "# keep this comment",
            "enable = [\"docker\", \"npm\"]",
        ]
        .join("\n");
        let (_dir, path) = config_dir(&content);
        let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        let _enable_env = EnvGuard::unset("NORA_REGISTRIES_ENABLE");
        let ctx = context_for_file(&path);
        let _view = settings_view(&ctx.state);
        let applied = apply_settings(
            &ctx.state,
            &patch(&[(
                "registries.enable",
                serde_json::json!(["all", "docker", "npm"]),
            )]),
        )
        .await
        .expect("combined all selection");
        assert!(applied.restart_required);
        let written = fs::read_to_string(&path).expect("read back");
        assert!(written.contains("# keep this comment"), "{written}");
        assert!(!written.contains("\"all\""), "{written}");
        let expected: Vec<String> = RegistryType::all()
            .iter()
            .filter(|rt| rt.in_all())
            .map(|rt| rt.as_str().to_string())
            .collect();
        let table: toml::Table = written.parse().expect("written config parses");
        let file_items: Vec<String> = table
            .get("registries")
            .and_then(toml::Value::as_table)
            .and_then(|table| table.get("enable"))
            .and_then(toml::Value::as_array)
            .expect("explicit enable array")
            .iter()
            .map(|value| value.as_str().expect("format name").to_string())
            .collect();
        assert_eq!(file_items, expected);
        let saved = saved_config(&path);
        let enabled = saved.enabled_registries();
        let saved_names: Vec<String> = RegistryType::all()
            .iter()
            .filter(|rt| enabled.contains(rt))
            .map(|rt| rt.as_str().to_string())
            .collect();
        assert_eq!(saved_names, expected);

        // A fresh view reads the same explicit format list without pending work.
        let fresh = context_for_file(&path);
        let view = settings_view(&fresh.state);
        let field = find_field(&view, "registries.enable");
        let reread: Vec<String> = field
            .value
            .as_array()
            .expect("enable value is an array")
            .iter()
            .map(|value| value.as_str().expect("format name").to_string())
            .collect();
        assert_eq!(reread, expected);
        assert!(!field.pending_restart);

        // Exclusions from an API caller also expand into an explicit list.
        let applied = apply_settings(
            &fresh.state,
            &patch(&[("registries.enable", serde_json::json!(["all", "-maven"]))]),
        )
        .await
        .expect("exclusion list");
        assert!(applied.restart_required);
        let written = fs::read_to_string(&path).expect("read back");
        assert!(!written.contains("\"-maven\""), "{written}");
        assert!(!written.contains("\"all\""), "{written}");
        let want_without_maven: Vec<String> = expected
            .iter()
            .filter(|name| name.as_str() != "maven")
            .cloned()
            .collect();
        let saved = saved_config(&path);
        let enabled = saved.enabled_registries();
        let saved_names: Vec<String> = RegistryType::all()
            .iter()
            .filter(|rt| enabled.contains(rt))
            .map(|rt| rt.as_str().to_string())
            .collect();
        assert_eq!(saved_names, want_without_maven);

        // Empty, exclusion-only and unknown combinations still fail with 422.
        let before = fs::read_to_string(&path).expect("read");
        for bad in [
            serde_json::json!([]),
            serde_json::json!(["-maven"]),
            serde_json::json!(["all", "bogus"]),
        ] {
            let err = apply_settings(&fresh.state, &patch(&[("registries.enable", bad.clone())]))
                .await
                .expect_err("invalid enable list");
            assert_eq!(err.status(), 422, "{bad}: {err:?}");
            assert_eq!(fs::read_to_string(&path).expect("read"), before);
        }
    }

    #[tokio::test]
    async fn atomic_write_failure_explains_directory_must_be_writable() {
        let _lock = crate::test_env::env_lock();
        // The production failure: the file is writable but its directory is not.
        let parent = Path::new("/etc/nora");
        let permission_denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let reason = temporary_file_error_reason(parent, &permission_denied);
        assert!(
            reason.contains("cannot create a temporary file in /etc/nora"),
            "{reason}"
        );
        assert!(reason.contains(&permission_denied.to_string()), "{reason}");
        assert!(
            reason.contains("the directory must be writable by the NORA process"),
            "{reason}"
        );
        assert!(reason.contains("chown/chmod /etc/nora"), "{reason}");
        assert!(reason.contains("NORA_CONFIG_PATH"), "{reason}");

        // Exercise the real create-temp-file failure path even when tests run as root: a
        // file name that fits NAME_MAX makes the longer temporary file name fail to open.
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("c".repeat(240));
        let content = "[server]\npublic_url = \"https://keep.example\"\n";
        fs::write(&path, content).expect("write config");
        let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        let ctx = context_for_file(&path);
        let _view = settings_view(&ctx.state);
        let err = apply_settings(
            &ctx.state,
            &patch(&[(
                "server.public_url",
                Value::String("https://new.example".to_string()),
            )]),
        )
        .await
        .expect_err("temporary file cannot be created");
        assert!(matches!(err, SettingsError::Unwritable(_)), "{err:?}");
        let message = err.message();
        assert!(
            message.contains("cannot create a temporary file in"),
            "{message}"
        );
        assert!(message.contains(&path_string(dir.path())), "{message}");
        assert!(
            message.contains("the directory must be writable by the NORA process"),
            "{message}"
        );
        assert_eq!(fs::read_to_string(&path).expect("read"), content);
        assert!(!message.contains("https://new.example"), "{message}");
    }

    #[tokio::test]
    async fn source_view_shows_saved_order_flags_and_rules() {
        let _lock = crate::test_env::env_lock();
        let content = [
            "# header comment",
            "[cargo]",
            "# order comment",
            "source_order = [\"beta\", \"local\", \"alpha\"]",
            "",
            "[[cargo.package_sources]]",
            "pattern = \"foo/*\"",
            "sources = [\"alpha\", \"local\"]",
            "",
            "[[cargo.proxies]]",
            "url = \"https://a.example\"",
            "name = \"alpha\"",
            "ignore_version = true",
            "",
            "[[cargo.proxies]]",
            "url = \"https://b.example\"",
            "name = \"beta\"",
            "explicit = true",
        ]
        .join("\n");
        let (_dir, path) = config_dir(&content);
        let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        let ctx = create_test_context_with_config(|cfg| {
            cfg.cargo.proxy = Some("https://crates.io".to_string());
            cfg.cargo.proxies = Vec::new();
            cfg.cargo.source_order = None;
            cfg.cargo.package_sources = Vec::new();
        });
        let view = upstreams_view(&ctx.state, RegistryType::Cargo).expect("view");
        assert!(view.supported);
        assert!(view.pending_restart);
        assert_eq!(view.source_names, vec!["beta", "local", "alpha"]);
        assert_eq!(view.sources.len(), 3);
        let beta = &view.sources[0];
        assert_eq!(beta.name, "beta");
        assert!(!beta.local);
        assert_eq!(beta.url.as_deref(), Some("https://b.example"));
        assert!(beta.auth.is_none());
        assert!(!beta.ignore_version);
        assert!(beta.explicit);
        assert_eq!(beta.upstream_index, Some(1));
        assert_eq!(beta.extra, Value::Object(Map::new()));
        let local = &view.sources[1];
        assert_eq!(local.name, "local");
        assert!(local.local);
        assert!(local.url.is_none());
        assert!(local.ignore_version);
        assert!(!local.explicit);
        assert_eq!(local.upstream_index, None);
        let alpha = &view.sources[2];
        assert_eq!(alpha.name, "alpha");
        assert_eq!(alpha.url.as_deref(), Some("https://a.example"));
        assert!(alpha.ignore_version);
        assert!(!alpha.explicit);
        assert_eq!(alpha.upstream_index, Some(0));
        assert_eq!(view.rules.len(), 1);
        assert_eq!(view.rules[0].index, 0);
        assert_eq!(view.rules[0].pattern, "foo/*");
        assert_eq!(view.rules[0].sources, vec!["alpha", "local"]);
        assert!(view.groups.is_empty());
    }

    #[tokio::test]
    async fn add_update_rename_remove_sync_source_references() {
        let _lock = crate::test_env::env_lock();
        let content = [
            "# keep comment",
            "[cargo]",
            "source_order = [\"beta\", \"local\", \"alpha\"]",
            "",
            "[[cargo.package_sources]]",
            "pattern = \"foo/*\"",
            "sources = [\"alpha\", \"local\"]",
            "",
            "[[cargo.proxies]]",
            "url = \"https://a.example\"",
            "name = \"alpha\"",
            "",
            "[[cargo.proxies]]",
            "url = \"https://b.example\"",
            "name = \"beta\"",
        ]
        .join("\n");
        let (_dir, path) = config_dir(&content);
        let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        let ctx = context_for_file(&path);
        let body = patch(&[
            ("url", Value::String("https://c.example".to_string())),
            ("auth", Value::String("u:p".to_string())),
            ("name", Value::String("gamma".to_string())),
            ("ignore_version", Value::Bool(true)),
            ("explicit", Value::Bool(true)),
        ]);
        let applied = add_upstream(&ctx.state, RegistryType::Cargo, None, &body)
            .await
            .expect("add");
        assert!(applied.restart_required);
        let saved = saved_config(&path);
        assert_eq!(
            saved.cargo.source_order,
            Some(vec![
                "beta".to_string(),
                "local".to_string(),
                "alpha".to_string(),
                "gamma".to_string()
            ])
        );
        let entries = saved.cargo.upstreams();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[2].name(), Some("gamma"));
        assert_eq!(entries[2].auth(), Some("u:p"));
        assert!(entries[2].ignore_version());
        assert!(entries[2].explicit());
        let written = fs::read_to_string(&path).expect("read");
        assert!(written.contains("# keep comment"), "{written}");
        let view = upstreams_view(&ctx.state, RegistryType::Cargo).expect("view");
        assert!(view.pending_restart);
        assert_eq!(view.source_names, vec!["beta", "local", "alpha", "gamma"]);
        let gamma = &view.sources[3];
        assert_eq!(gamma.name, "gamma");
        assert_eq!(gamma.url.as_deref(), Some("https://c.example"));
        assert_eq!(gamma.auth.as_deref(), Some(CREDENTIAL_MASK));
        assert!(gamma.ignore_version);
        assert!(gamma.explicit);
        assert_eq!(gamma.upstream_index, Some(2));

        // Renaming an upstream rewrites source_order and package_sources references.
        update_upstream(
            &ctx.state,
            RegistryType::Cargo,
            None,
            0,
            &patch(&[("name", Value::String("delta".to_string()))]),
        )
        .await
        .expect("rename");
        let saved = saved_config(&path);
        assert_eq!(
            saved.cargo.source_order,
            Some(vec![
                "beta".to_string(),
                "local".to_string(),
                "delta".to_string(),
                "gamma".to_string()
            ])
        );
        assert_eq!(saved.cargo.upstreams()[0].name(), Some("delta"));
        assert_eq!(saved.cargo.package_sources.len(), 1);
        assert_eq!(
            saved.cargo.package_sources[0].sources,
            vec!["delta", "local"]
        );
        let view = upstreams_view(&ctx.state, RegistryType::Cargo).expect("view");
        assert_eq!(view.source_names, vec!["beta", "local", "delta", "gamma"]);

        // Editing the flags keeps the order and rule references untouched.
        update_upstream(
            &ctx.state,
            RegistryType::Cargo,
            None,
            1,
            &patch(&[
                ("ignore_version", Value::Bool(true)),
                ("explicit", Value::Bool(true)),
            ]),
        )
        .await
        .expect("flags");
        let saved = saved_config(&path);
        let entries = saved.cargo.upstreams();
        assert!(entries[1].ignore_version());
        assert!(entries[1].explicit());
        assert_eq!(
            saved.cargo.source_order,
            Some(vec![
                "beta".to_string(),
                "local".to_string(),
                "delta".to_string(),
                "gamma".to_string()
            ])
        );
        let view = upstreams_view(&ctx.state, RegistryType::Cargo).expect("view");
        assert!(view.sources[0].ignore_version);
        assert!(view.sources[0].explicit);
        assert_eq!(view.sources[0].name, "beta");

        // A blank credential keeps the stored one and is not a change.
        let before = fs::read_to_string(&path).expect("read");
        let applied = update_upstream(
            &ctx.state,
            RegistryType::Cargo,
            None,
            1,
            &patch(&[("auth", Value::String("   ".to_string()))]),
        )
        .await
        .expect("blank auth");
        assert!(!applied.restart_required);
        assert_eq!(applied.message, "No changes.");
        assert_eq!(fs::read_to_string(&path).expect("read"), before);
        update_upstream(
            &ctx.state,
            RegistryType::Cargo,
            None,
            0,
            &patch(&[("auth", Value::String("new:pass".to_string()))]),
        )
        .await
        .expect("replace auth");
        let saved = saved_config(&path);
        assert_eq!(saved.cargo.upstreams()[0].auth(), Some("new:pass"));

        // Duplicate and reserved names are refused and leave the file unchanged.
        let before = fs::read_to_string(&path).expect("read");
        let err = update_upstream(
            &ctx.state,
            RegistryType::Cargo,
            None,
            2,
            &patch(&[("name", Value::String("beta".to_string()))]),
        )
        .await
        .expect_err("duplicate name");
        assert_eq!(err.status(), 422);
        assert_eq!(fs::read_to_string(&path).expect("read"), before);
        let err = update_upstream(
            &ctx.state,
            RegistryType::Cargo,
            None,
            2,
            &patch(&[("name", Value::String("local".to_string()))]),
        )
        .await
        .expect_err("reserved local");
        assert_eq!(err.status(), 422);
        assert_eq!(fs::read_to_string(&path).expect("read"), before);

        // Clearing the explicit name returns the source to its derived URL host name.
        update_upstream(
            &ctx.state,
            RegistryType::Cargo,
            None,
            2,
            &patch(&[("name", Value::String(String::new()))]),
        )
        .await
        .expect("clear name");
        let saved = saved_config(&path);
        assert_eq!(saved.cargo.upstreams()[2].name(), None);
        assert_eq!(
            saved.cargo.source_order,
            Some(vec![
                "beta".to_string(),
                "local".to_string(),
                "delta".to_string(),
                "c.example".to_string()
            ])
        );
        let view = upstreams_view(&ctx.state, RegistryType::Cargo).expect("view");
        assert_eq!(view.sources[3].name, "c.example");

        // Removing an upstream drops it from source_order and rules; a rule left with no
        // sources is removed entirely.
        add_package_rule(
            &ctx.state,
            RegistryType::Cargo,
            "bar/*",
            &["delta".to_string()],
        )
        .await
        .expect("rule");
        remove_upstream(&ctx.state, RegistryType::Cargo, None, 0)
            .await
            .expect("remove");
        let saved = saved_config(&path);
        assert_eq!(saved.cargo.upstreams().len(), 2);
        assert_eq!(
            saved.cargo.source_order,
            Some(vec![
                "beta".to_string(),
                "local".to_string(),
                "c.example".to_string()
            ])
        );
        assert_eq!(saved.cargo.package_sources.len(), 1);
        assert_eq!(saved.cargo.package_sources[0].pattern, "foo/*");
        assert_eq!(saved.cargo.package_sources[0].sources, vec!["local"]);
        let written = fs::read_to_string(&path).expect("read");
        assert!(written.contains("# keep comment"), "{written}");
    }

    #[tokio::test]
    async fn reorder_sources_moves_local_and_rejects_bad_names() {
        let _lock = crate::test_env::env_lock();
        let content = [
            "[cargo]",
            "# order comment",
            "source_order = [\"local\", \"a.example\", \"b.example\"]",
            "proxies = [\"https://a.example\", \"https://b.example\"]",
        ]
        .join("\n");
        let (_dir, path) = config_dir(&content);
        let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        let ctx = context_for_file(&path);
        let view = upstreams_view(&ctx.state, RegistryType::Cargo).expect("view");
        assert_eq!(view.source_names, vec!["local", "a.example", "b.example"]);
        assert!(!view.pending_restart);

        let moved = [
            "a.example".to_string(),
            "b.example".to_string(),
            "local".to_string(),
        ];
        let applied = reorder_sources(&ctx.state, RegistryType::Cargo, &moved)
            .await
            .expect("move local");
        assert!(applied.restart_required);
        let saved = saved_config(&path);
        assert_eq!(saved.cargo.source_order, Some(moved.to_vec()));
        let written = fs::read_to_string(&path).expect("read");
        assert!(written.contains("# order comment"), "{written}");
        let view = upstreams_view(&ctx.state, RegistryType::Cargo).expect("view");
        assert_eq!(view.source_names, vec!["a.example", "b.example", "local"]);
        assert!(view.pending_restart);
        assert_eq!(view.sources[2].name, "local");
        assert!(view.sources[2].local);
        assert_eq!(view.sources[2].upstream_index, None);

        let applied = reorder_sources(&ctx.state, RegistryType::Cargo, &moved)
            .await
            .expect("same order");
        assert!(!applied.restart_required);
        let before = fs::read_to_string(&path).expect("read");
        for names in [
            vec!["a.example".to_string(), "b.example".to_string()],
            vec![
                "local".to_string(),
                "a.example".to_string(),
                "b.example".to_string(),
                "ghost".to_string(),
            ],
            vec![
                "local".to_string(),
                "local".to_string(),
                "a.example".to_string(),
            ],
        ] {
            let err = reorder_sources(&ctx.state, RegistryType::Cargo, &names)
                .await
                .expect_err("invalid names");
            assert_eq!(err.status(), 422);
            assert_eq!(fs::read_to_string(&path).expect("read"), before);
        }
        let err = reorder_sources(&ctx.state, RegistryType::Rpm, &["x".to_string()])
            .await
            .expect_err("rpm has no source_order");
        assert_eq!(err.status(), 422);

        // Reordering the written upstream list keeps local at its current source_order slot.
        reorder_upstreams(&ctx.state, RegistryType::Cargo, None, &[1, 0])
            .await
            .expect("reorder upstreams");
        let saved = saved_config(&path);
        let entries = saved.cargo.upstreams();
        let urls: Vec<&str> = entries.iter().map(|e| e.url()).collect();
        assert_eq!(urls, vec!["https://b.example", "https://a.example"]);
        assert_eq!(
            saved.cargo.source_order,
            Some(vec![
                "b.example".to_string(),
                "a.example".to_string(),
                "local".to_string()
            ])
        );
        let applied = reorder_upstreams(&ctx.state, RegistryType::Cargo, None, &[0, 1])
            .await
            .expect("identity reorder");
        assert!(!applied.restart_required);
        assert_eq!(applied.message, "No changes.");
    }

    #[tokio::test]
    async fn package_rules_add_remove_and_validate() {
        let _lock = crate::test_env::env_lock();
        let content = [
            "# rules comment",
            "[cargo]",
            "proxies = [\"https://a.example\"]",
        ]
        .join("\n");
        let (_dir, path) = config_dir(&content);
        let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        let ctx = context_for_file(&path);
        let view = upstreams_view(&ctx.state, RegistryType::Cargo).expect("view");
        assert_eq!(view.source_names, vec!["local", "a.example"]);
        assert!(view.rules.is_empty());

        add_package_rule(
            &ctx.state,
            RegistryType::Cargo,
            "foo/*",
            &["local".to_string(), "a.example".to_string()],
        )
        .await
        .expect("add rule");
        let saved = saved_config(&path);
        assert_eq!(saved.cargo.package_sources.len(), 1);
        assert_eq!(saved.cargo.package_sources[0].pattern, "foo/*");
        assert_eq!(
            saved.cargo.package_sources[0].sources,
            vec!["local", "a.example"]
        );
        let written = fs::read_to_string(&path).expect("read");
        assert!(written.contains("# rules comment"), "{written}");
        assert!(written.contains("[[cargo.package_sources]]"), "{written}");
        let view = upstreams_view(&ctx.state, RegistryType::Cargo).expect("view");
        assert!(view.pending_restart);
        assert_eq!(view.rules.len(), 1);
        assert_eq!(view.rules[0].index, 0);
        assert_eq!(view.rules[0].pattern, "foo/*");
        assert_eq!(view.rules[0].sources, vec!["local", "a.example"]);

        add_package_rule(&ctx.state, RegistryType::Cargo, "*", &["local".to_string()])
            .await
            .expect("second rule");
        let saved = saved_config(&path);
        assert_eq!(saved.cargo.package_sources.len(), 2);
        let view = upstreams_view(&ctx.state, RegistryType::Cargo).expect("view");
        assert_eq!(view.rules.len(), 2);
        assert_eq!(view.rules[1].index, 1);
        assert_eq!(view.rules[1].pattern, "*");

        // Updating an existing array-of-tables rule rewrites it in place and keeps comments.
        let applied = update_package_rule(
            &ctx.state,
            RegistryType::Cargo,
            0,
            "updated/*",
            &["local".to_string()],
        )
        .await
        .expect("update array-of-tables rule");
        assert!(applied.restart_required);
        let saved = saved_config(&path);
        assert_eq!(saved.cargo.package_sources.len(), 2);
        assert_eq!(saved.cargo.package_sources[0].pattern, "updated/*");
        assert_eq!(saved.cargo.package_sources[0].sources, vec!["local"]);
        assert_eq!(saved.cargo.package_sources[1].pattern, "*");
        let written = fs::read_to_string(&path).expect("read");
        assert!(written.contains("# rules comment"), "{written}");
        assert_eq!(
            written.matches("[[cargo.package_sources]]").count(),
            2,
            "{written}"
        );
        let view = upstreams_view(&ctx.state, RegistryType::Cargo).expect("view");
        assert_eq!(view.rules[0].pattern, "updated/*");
        assert_eq!(view.rules[0].sources, vec!["local"]);

        remove_package_rule(&ctx.state, RegistryType::Cargo, 0)
            .await
            .expect("remove rule");
        let saved = saved_config(&path);
        assert_eq!(saved.cargo.package_sources.len(), 1);
        assert_eq!(saved.cargo.package_sources[0].pattern, "*");
        let view = upstreams_view(&ctx.state, RegistryType::Cargo).expect("view");
        assert_eq!(view.rules.len(), 1);
        assert_eq!(view.rules[0].index, 0);
        let err = remove_package_rule(&ctx.state, RegistryType::Cargo, 5)
            .await
            .expect_err("out of range");
        assert_eq!(err.status(), 404);

        let before = fs::read_to_string(&path).expect("read");
        let err = add_package_rule(
            &ctx.state,
            RegistryType::Cargo,
            "   ",
            &["local".to_string()],
        )
        .await
        .expect_err("empty pattern");
        assert_eq!(err.status(), 422);
        assert_eq!(fs::read_to_string(&path).expect("read"), before);
        let err = add_package_rule(
            &ctx.state,
            RegistryType::Cargo,
            "x/*",
            &["ghost".to_string()],
        )
        .await
        .expect_err("unknown source");
        assert_eq!(err.status(), 422);
        assert!(
            err.errors()
                .iter()
                .any(|error| error.contains("unknown source name")),
            "{:?}",
            err.errors()
        );
        assert_eq!(fs::read_to_string(&path).expect("read"), before);
        let err = add_package_rule(&ctx.state, RegistryType::Cargo, "x/*", &[])
            .await
            .expect_err("empty sources");
        assert_eq!(err.status(), 422);
        assert_eq!(fs::read_to_string(&path).expect("read"), before);
        let err = add_package_rule(&ctx.state, RegistryType::Rpm, "*", &["local".to_string()])
            .await
            .expect_err("rpm has no rules");
        assert_eq!(err.status(), 422);

        let before = fs::read_to_string(&path).expect("read");
        let err = update_package_rule(
            &ctx.state,
            RegistryType::Cargo,
            5,
            "x/*",
            &["local".to_string()],
        )
        .await
        .expect_err("update out of range");
        assert_eq!(err.status(), 404);
        assert_eq!(fs::read_to_string(&path).expect("read"), before);
        let err = update_package_rule(
            &ctx.state,
            RegistryType::Cargo,
            0,
            "   ",
            &["local".to_string()],
        )
        .await
        .expect_err("update empty pattern");
        assert_eq!(err.status(), 422);
        assert_eq!(fs::read_to_string(&path).expect("read"), before);
        let err = update_package_rule(
            &ctx.state,
            RegistryType::Cargo,
            0,
            "x/*",
            &["ghost".to_string()],
        )
        .await
        .expect_err("update unknown source");
        assert_eq!(err.status(), 422);
        assert!(
            err.errors()
                .iter()
                .any(|error| error.contains("unknown source name")),
            "{:?}",
            err.errors()
        );
        assert_eq!(fs::read_to_string(&path).expect("read"), before);
        let err = update_package_rule(&ctx.state, RegistryType::Cargo, 0, "x/*", &[])
            .await
            .expect_err("update empty sources");
        assert_eq!(err.status(), 422);
        assert_eq!(fs::read_to_string(&path).expect("read"), before);
        let err = update_package_rule(
            &ctx.state,
            RegistryType::Rpm,
            0,
            "*",
            &["local".to_string()],
        )
        .await
        .expect_err("rpm has no rules");
        assert_eq!(err.status(), 422);
    }

    #[tokio::test]
    async fn update_package_rule_handles_inline_arrays_and_preserves_file() {
        let _lock = crate::test_env::env_lock();
        let _strict = EnvGuard::unset("NORA_CONFIG_STRICT");
        let content = [
            "# inline rules comment",
            "[cargo]",
            "# keep key comment",
            "legacy_note = \"keep me\"",
            "proxies = [\"https://a.example\"]",
            "package_sources = [",
            "  # first inline rule",
            "  { pattern = \"foo/*\", sources = [\"local\"] },",
            "  { pattern = \"bar/*\", sources = [\"a.example\"] },",
            "]",
        ]
        .join("\n");
        let (_dir, path) = config_dir(&content);
        let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        let ctx = context_for_file(&path);
        let applied = update_package_rule(
            &ctx.state,
            RegistryType::Cargo,
            0,
            "foo/**",
            &["local".to_string(), "a.example".to_string()],
        )
        .await
        .expect("update inline rule");
        assert!(applied.restart_required);
        let saved = saved_config(&path);
        assert_eq!(saved.cargo.package_sources.len(), 2);
        assert_eq!(saved.cargo.package_sources[0].pattern, "foo/**");
        assert_eq!(
            saved.cargo.package_sources[0].sources,
            vec!["local", "a.example"]
        );
        assert_eq!(saved.cargo.package_sources[1].pattern, "bar/*");
        let written = fs::read_to_string(&path).expect("read");
        assert!(written.contains("# inline rules comment"), "{written}");
        assert!(written.contains("# keep key comment"), "{written}");
        assert!(written.contains("legacy_note = \"keep me\""), "{written}");
        assert!(written.contains("# first inline rule"), "{written}");
        assert!(written.contains("package_sources = ["), "{written}");
        assert!(!written.contains("[[cargo.package_sources]]"), "{written}");
        let view = upstreams_view(&ctx.state, RegistryType::Cargo).expect("view");
        assert_eq!(view.rules[0].pattern, "foo/**");
        assert_eq!(view.rules[0].sources, vec!["local", "a.example"]);

        let before = fs::read_to_string(&path).expect("read");
        let err = update_package_rule(
            &ctx.state,
            RegistryType::Cargo,
            2,
            "x/*",
            &["local".to_string()],
        )
        .await
        .expect_err("inline out of range");
        assert_eq!(err.status(), 404);
        let err = update_package_rule(
            &ctx.state,
            RegistryType::Cargo,
            1,
            "x/*",
            &["ghost".to_string()],
        )
        .await
        .expect_err("inline unknown source");
        assert_eq!(err.status(), 422);
        assert_eq!(fs::read_to_string(&path).expect("read"), before);
    }

    #[tokio::test]
    async fn legacy_source_mode_key_is_not_exposed_or_rewritten() {
        let _lock = crate::test_env::env_lock();
        let legacy_key = concat!("upstream", "_selection");
        let legacy_line = format!("{legacy_key} = \"highest_version\"");
        let content = [
            "[cargo]",
            legacy_line.as_str(),
            "proxies = [\"https://a.example\"]",
        ]
        .join("\n");
        let (_dir, path) = config_dir(&content);
        let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        let ctx = context_for_file(&path);
        let view = upstreams_view(&ctx.state, RegistryType::Cargo).expect("view");
        assert_eq!(view.source_names, vec!["local", "a.example"]);
        let serialized = serde_json::to_string(&view).expect("serialize");
        assert!(!serialized.contains("selection"), "{serialized}");
        add_package_rule(&ctx.state, RegistryType::Cargo, "*", &["local".to_string()])
            .await
            .expect("rule");
        let written = fs::read_to_string(&path).expect("read");
        assert!(
            written.contains(&format!("{legacy_key} = \"highest_version\"")),
            "{written}"
        );
        assert!(
            !written.contains(&format!("{legacy_key} = \"order\"")),
            "{written}"
        );
    }

    #[tokio::test]
    async fn pending_registries_enable_can_revert_to_running_value() {
        let _lock = crate::test_env::env_lock();
        let _enable_env = EnvGuard::unset("NORA_REGISTRIES_ENABLE");
        let content = "[registries]\nenable = [\"docker\", \"npm\", \"gems\"]\n";
        let (_dir, path) = config_dir(content);
        let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        let ctx = create_test_context_with_config(|cfg| {
            cfg.registries = Some(crate::config::RegistriesSection {
                enable: Some(EnableSpec::List(vec![
                    "docker".to_string(),
                    "npm".to_string(),
                ])),
            });
        });
        let view = settings_view(&ctx.state);
        let field = find_field(&view, "registries.enable");
        assert_eq!(field.value, serde_json::json!(["docker", "npm", "gems"]));
        assert!(field.pending_restart);

        // Saving the value already shown on the page is a no-op.
        let applied = apply_settings(
            &ctx.state,
            &patch(&[(
                "registries.enable",
                serde_json::json!(["docker", "npm", "gems"]),
            )]),
        )
        .await
        .expect("same as displayed");
        assert!(!applied.restart_required);
        assert_eq!(applied.message, "No changes.");
        assert_eq!(fs::read_to_string(&path).expect("read"), content);

        // Reverting to the running set must rewrite the file instead of no-op.
        let applied = apply_settings(
            &ctx.state,
            &patch(&[("registries.enable", serde_json::json!(["docker", "npm"]))]),
        )
        .await
        .expect("revert to running set");
        assert!(applied.restart_required);
        let saved = saved_config(&path);
        let enabled = saved.enabled_registries();
        let saved_names: Vec<String> = RegistryType::all()
            .iter()
            .filter(|rt| enabled.contains(rt))
            .map(|rt| rt.as_str().to_string())
            .collect();
        assert_eq!(saved_names, vec!["docker", "npm"]);
        let view = settings_view(&ctx.state);
        let field = find_field(&view, "registries.enable");
        assert_eq!(field.value, serde_json::json!(["docker", "npm"]));
        assert!(!field.pending_restart);
    }

    #[tokio::test]
    async fn pending_source_order_can_revert_to_running_value() {
        let _lock = crate::test_env::env_lock();
        let _proxies_env = EnvGuard::unset("NORA_CARGO_PROXIES");
        let content = "[cargo]\nsource_order = [\"crates.io\", \"local\"]\n";
        let (_dir, path) = config_dir(content);
        let _path_env = EnvGuard::set("NORA_CONFIG_PATH", &path_string(&path));
        // Match the file's default crates.io upstream so only the order is pending.
        let ctx = create_test_context_with_config(|cfg| {
            cfg.cargo.proxy = Some("https://crates.io".to_string());
            cfg.cargo.source_order = None;
        });
        let view = upstreams_view(&ctx.state, RegistryType::Cargo).expect("view");
        assert_eq!(view.source_names, vec!["crates.io", "local"]);
        assert!(view.pending_restart);

        // Saving the order already shown is a no-op.
        let applied = reorder_sources(
            &ctx.state,
            RegistryType::Cargo,
            &["crates.io".to_string(), "local".to_string()],
        )
        .await
        .expect("same order");
        assert!(!applied.restart_required);
        assert_eq!(applied.message, "No changes.");
        assert_eq!(fs::read_to_string(&path).expect("read"), content);

        // Reverting to the running order writes the file and clears pending_restart.
        let applied = reorder_sources(
            &ctx.state,
            RegistryType::Cargo,
            &["local".to_string(), "crates.io".to_string()],
        )
        .await
        .expect("revert order");
        assert!(applied.restart_required);
        let view = upstreams_view(&ctx.state, RegistryType::Cargo).expect("view");
        assert_eq!(view.source_names, vec!["local", "crates.io"]);
        assert!(!view.pending_restart);
        let saved = saved_config(&path);
        assert_eq!(
            saved.cargo.source_order,
            Some(vec!["local".to_string(), "crates.io".to_string()])
        );
        let written = fs::read_to_string(&path).expect("read");
        assert!(written.contains("source_order"), "{written}");

        // Saving the now-saved order is a no-op again.
        let applied = reorder_sources(
            &ctx.state,
            RegistryType::Cargo,
            &["local".to_string(), "crates.io".to_string()],
        )
        .await
        .expect("same order");
        assert!(!applied.restart_required);
        assert_eq!(fs::read_to_string(&path).expect("read"), written);
    }
}
