// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

use super::{upstream_list_problems, PackageSourceRule};
use crate::secrets::ProtectedString;
use serde::{Deserialize, Serialize};
use std::env;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MavenConfig {
    #[serde(default = "super::super::default_true")]
    pub enabled: bool,
    #[serde(default = "default_maven_proxies")]
    pub proxies: Vec<MavenProxyEntry>,
    /// Per-package source rules (first matching rule wins; package names are normalized by the
    /// handler).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_sources: Vec<PackageSourceRule>,
    /// Effective source order, including the built-in "local" source; unset means "local" first,
    /// then the written upstream order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_order: Option<Vec<String>>,
    #[serde(default = "super::super::default_timeout")]
    pub proxy_timeout: u64,
    /// Verify client-uploaded checksums against server-computed values
    #[serde(default = "super::super::default_true")]
    pub checksum_verify: bool,
    /// Prevent overwriting released (non-SNAPSHOT) artifacts
    #[serde(default = "super::super::default_true")]
    pub immutable_releases: bool,
    /// Staleness window (seconds) for mutable metadata (maven-metadata.xml, SNAPSHOT); a
    /// non-positive value revalidates every pull. Release artifacts are always immutable.
    #[serde(default = "super::super::default_metadata_ttl")]
    pub metadata_ttl: i64,
    /// An upstream `429` on a miss NORA holds no copy for is answered `429` with `Retry-After`,
    /// and the upstream is not asked again until then (#1325); Maven does not retry a `404` and
    /// records it in `*.lastUpdated`. `false` answers `404`, as 1.4.8 did.
    #[serde(default = "super::super::default_true")]
    pub upstream_429_retryable: bool,
}

/// Maven upstream proxy configuration
#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum MavenProxyEntry {
    Simple(String),
    Full(MavenProxy),
}

impl<'de> Deserialize<'de> for MavenProxyEntry {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        super::url_or_table(deserializer, Self::Simple, Self::Full)
    }
}

/// Maven upstream proxy with optional auth
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MavenProxy {
    pub url: String,
    #[serde(default, skip_serializing)]
    pub auth: Option<ProtectedString>,
    /// Source name; blank derives from the URL host name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Anchor source: excluded from version comparison, fixed at its source-order position.
    #[serde(default, skip_serializing_if = "super::is_false")]
    pub ignore_version: bool,
    /// Explicit source: only used when a `package_sources` rule names it.
    #[serde(default, skip_serializing_if = "super::is_false")]
    pub explicit: bool,
}

impl MavenProxyEntry {
    pub fn url(&self) -> &str {
        match self {
            MavenProxyEntry::Simple(s) => s,
            MavenProxyEntry::Full(p) => &p.url,
        }
    }
    pub fn auth(&self) -> Option<&str> {
        use crate::secrets::expose_opt;
        match self {
            MavenProxyEntry::Simple(_) => None,
            MavenProxyEntry::Full(p) => expose_opt(&p.auth),
        }
    }
    pub fn name(&self) -> Option<&str> {
        match self {
            MavenProxyEntry::Simple(_) => None,
            MavenProxyEntry::Full(p) => p.name.as_deref(),
        }
    }
    pub fn ignore_version(&self) -> bool {
        match self {
            MavenProxyEntry::Simple(_) => false,
            MavenProxyEntry::Full(p) => p.ignore_version,
        }
    }
    pub fn explicit(&self) -> bool {
        match self {
            MavenProxyEntry::Simple(_) => false,
            MavenProxyEntry::Full(p) => p.explicit,
        }
    }
}

/// Default Maven upstream. Single source for the serde field-default and the
/// `Default` impl so a present-but-empty `[maven]` table keeps the upstream
/// instead of silently going local-only (the npm/pypi `#[serde(default)]`
/// divergence class — a bare default on a `Vec` yields an empty list).
fn default_maven_proxies() -> Vec<MavenProxyEntry> {
    vec![MavenProxyEntry::Simple(
        "https://repo1.maven.org/maven2".to_string(),
    )]
}

impl Default for MavenConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            proxies: default_maven_proxies(),
            package_sources: Vec::new(),
            source_order: None,
            proxy_timeout: 30,
            checksum_verify: true,
            immutable_releases: true,
            metadata_ttl: 300,
            upstream_429_retryable: true,
        }
    }
}

impl MavenConfig {
    pub(in crate::config) fn proxies_problems(&self) -> (Vec<String>, Vec<String>) {
        let refs: Vec<(&str, Option<&str>)> = self
            .proxies
            .iter()
            .map(|proxy| (proxy.url(), proxy.auth()))
            .collect();
        upstream_list_problems("maven.proxies", &refs, false)
    }

    pub(in crate::config) fn apply_env_overrides(&mut self) {
        if let Ok(val) = env::var("NORA_MAVEN_ENABLED") {
            self.enabled = val.to_lowercase() == "true" || val == "1";
        }
        if let Ok(val) = env::var("NORA_MAVEN_PROXIES") {
            self.proxies = val
                .split(',')
                .filter(|s| !s.is_empty())
                .map(|s| {
                    let parts: Vec<&str> = s.trim().splitn(2, '|').collect();
                    if parts.len() > 1 {
                        MavenProxyEntry::Full(MavenProxy {
                            url: parts[0].to_string(),
                            auth: Some(ProtectedString::from(parts[1])),
                            ..Default::default()
                        })
                    } else {
                        MavenProxyEntry::Simple(parts[0].to_string())
                    }
                })
                .collect();
        }
        if let Ok(val) = env::var("NORA_MAVEN_PROXY_TIMEOUT") {
            super::super::parse_env_warn("NORA_MAVEN_PROXY_TIMEOUT", &val, &mut self.proxy_timeout);
        }
        if let Ok(val) = env::var("NORA_MAVEN_CHECKSUM_VERIFY") {
            self.checksum_verify = val.to_lowercase() == "true" || val == "1";
        }
        if let Ok(val) = env::var("NORA_MAVEN_IMMUTABLE_RELEASES") {
            self.immutable_releases = val.to_lowercase() == "true" || val == "1";
        }
        if let Ok(val) = env::var("NORA_MAVEN_METADATA_TTL") {
            super::super::parse_env_warn("NORA_MAVEN_METADATA_TTL", &val, &mut self.metadata_ttl);
        }
        if let Ok(val) = env::var("NORA_MAVEN_UPSTREAM_429_RETRYABLE") {
            self.upstream_429_retryable = !matches!(val.as_str(), "false" | "0");
        }
    }
}
