// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Per-registry configuration modules.

use crate::secrets::ProtectedString;
use serde::{Deserialize, Serialize};

/// One package-level source rule: a package whose normalized name matches `pattern` may use
/// only the sources named in `sources` (the built-in `local` included). Rules are tried in
/// declaration order and the first matching one wins.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackageSourceRule {
    pub pattern: String,
    pub sources: Vec<String>,
}

/// Serde `skip_serializing_if` for the opt-in source flags: the default `false` is omitted.
pub(in crate::config) fn is_false(value: &bool) -> bool {
    !*value
}

/// A generic upstream entry: a URL string or a table with `url` and optional `auth`.
#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum ProxyEntry {
    Simple(String),
    Full(Proxy),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Proxy {
    pub url: String,
    #[serde(default, skip_serializing)]
    pub auth: Option<ProtectedString>,
    /// Source name; blank derives from the URL host name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Anchor source: excluded from version comparison, fixed at its source-order position.
    #[serde(default, skip_serializing_if = "is_false")]
    pub ignore_version: bool,
    /// Explicit source: only used when a `package_sources` rule names it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub explicit: bool,
}

impl<'de> Deserialize<'de> for ProxyEntry {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        url_or_table(deserializer, Self::Simple, Self::Full)
    }
}

impl ProxyEntry {
    pub fn url(&self) -> &str {
        match self {
            ProxyEntry::Simple(s) => s,
            ProxyEntry::Full(p) => &p.url,
        }
    }
    pub fn auth(&self) -> Option<&str> {
        match self {
            ProxyEntry::Simple(_) => None,
            ProxyEntry::Full(p) => crate::secrets::expose_opt(&p.auth),
        }
    }
    pub fn name(&self) -> Option<&str> {
        match self {
            ProxyEntry::Simple(_) => None,
            ProxyEntry::Full(p) => p.name.as_deref(),
        }
    }
    pub fn ignore_version(&self) -> bool {
        match self {
            ProxyEntry::Simple(_) => false,
            ProxyEntry::Full(p) => p.ignore_version,
        }
    }
    pub fn explicit(&self) -> bool {
        match self {
            ProxyEntry::Simple(_) => false,
            ProxyEntry::Full(p) => p.explicit,
        }
    }
}

/// Parse `url|auth,url2` env form for the generic proxy list.
pub(in crate::config) fn parse_proxy_entries_env(val: &str) -> Vec<ProxyEntry> {
    val.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| match s.split_once('|') {
            Some((url, auth)) => ProxyEntry::Full(Proxy {
                url: url.to_string(),
                auth: Some(ProtectedString::from(auth)),
                ..Proxy::default()
            }),
            None => ProxyEntry::Simple(s.to_string()),
        })
        .collect()
}

/// Fold the legacy single `proxy` (+ `proxy_auth`) into the generic upstream list.
pub(in crate::config) fn fold_legacy_proxy(
    proxy: &Option<String>,
    proxy_auth: &Option<ProtectedString>,
) -> Vec<ProxyEntry> {
    // A blank legacy setting is switched off, as it always was: it names no upstream to ask.
    match crate::config::configured_upstream(proxy) {
        Some(url) => vec![match proxy_auth {
            Some(auth) => ProxyEntry::Full(Proxy {
                url: url.to_string(),
                auth: Some(auth.clone()),
                ..Proxy::default()
            }),
            None => ProxyEntry::Simple(url.to_string()),
        }],
        None => Vec::new(),
    }
}

/// Whether an auth value looks like an HTTP Basic credential (user:pass). A bare token is
/// accepted (many private upstreams use one) and only warned about.
pub(in crate::config) fn valid_basic_auth(auth: &str) -> bool {
    auth.split_once(':')
        .is_some_and(|(user, pass)| !user.is_empty() && !pass.is_empty())
}

/// Whether an auth value contains control characters (which an HTTP header cannot carry).
pub(in crate::config) fn auth_has_control_chars(auth: &str) -> bool {
    auth.bytes().any(|b| b.is_ascii_control())
}

/// Shared validation of an upstream list.
///
/// is_new is true only for lists added by the multi-upstream work (the generic proxies list
/// and rpm/deb array entries). Only new lists produce errors; pre-existing fields (legacy
/// proxy/proxy_auth, pypi/composer/maven/npm/docker lists, rpm/deb single entries) only ever
/// warn, so existing deployments keep starting. An auth that is not user:pass is always only
/// a warning; control characters are an error only on a new list.
pub(in crate::config) fn upstream_list_problems(
    label: &str,
    entries: &[(&str, Option<&str>)],
    is_new: bool,
) -> (Vec<String>, Vec<String>) {
    let mut warnings = Vec::new();
    let mut errors = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut record = |is_error: bool, message: String| {
        if is_error {
            errors.push(message);
        } else {
            warnings.push(message);
        }
    };
    for (index, (url, auth)) in entries.iter().enumerate() {
        let trimmed = url.trim();
        if trimmed.is_empty() {
            record(is_new, format!("{label}[{index}]: url must not be empty"));
        } else {
            let shown = crate::url_userinfo::masked(trimmed);
            if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
                record(
                    is_new,
                    format!(
                        "{label}[{index}]: url \"{shown}\" must start with http:// or https://"
                    ),
                );
            }
            let normalized = trimmed.trim_end_matches('/');
            if !seen.insert(normalized.to_string()) {
                record(
                    is_new,
                    format!(
                        "{label}[{index}]: duplicate upstream url \"{shown}\"; the configured order is ambiguous"
                    ),
                );
            }
        }
        if let Some(auth) = auth {
            if !valid_basic_auth(auth) {
                record(
                    false,
                    format!(
                        "{label}[{index}]: auth is not \"user:pass\" (a bare token or empty user/pass is sent as HTTP Basic as-is)"
                    ),
                );
            }
            if auth_has_control_chars(auth) {
                record(
                    is_new,
                    format!("{label}[{index}]: auth contains control characters"),
                );
            }
        }
    }
    (warnings, errors)
}

/// Validate a format with the generic proxies list: the new proxies list fails closed, the
/// legacy single proxy (used only when proxies is empty) only warns.
pub(in crate::config) fn proxy_entries_problems(
    format: &str,
    proxies: &[ProxyEntry],
    proxy: &Option<String>,
    proxy_auth: &Option<ProtectedString>,
) -> (Vec<String>, Vec<String>) {
    if proxies.is_empty() {
        // The legacy setting as written, blank included: `upstreams()` folds a blank one away
        // (proxying is off), and the operator is told why it asks nobody.
        let refs: Vec<(&str, Option<&str>)> = match proxy.as_deref() {
            Some(url) => vec![(url, crate::secrets::expose_opt(proxy_auth))],
            None => Vec::new(),
        };
        upstream_list_problems(&format!("{format}.proxy"), &refs, false)
    } else {
        let refs: Vec<(&str, Option<&str>)> = proxies
            .iter()
            .map(|entry| (entry.url(), entry.auth()))
            .collect();
        upstream_list_problems(&format!("{format}.proxies"), &refs, true)
    }
}

/// Upstream for one proxied rpm/deb repository: the local repo name maps to a
/// single upstream repo URL (`[rpm.proxies] fedora = "https://…"`), unlike the
/// flat-namespace registries where every upstream serves the same coordinate
/// space. One upstream per repo — mirrors of the same distro repo lag each
/// other, and mixing them within a metadata-TTL window can serve a repomd.xml
/// whose referenced blobs come from a different sync generation.
#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum RepoProxyEntry {
    Simple(String),
    Full(RepoProxy),
    Multiple(Vec<RepoProxyEntry>),
}

impl<'de> Deserialize<'de> for RepoProxyEntry {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct EntryVisitor;

        impl<'de> serde::de::Visitor<'de> for EntryVisitor {
            type Value = RepoProxyEntry;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an upstream URL string, a table with `url`, or an array of them")
            }

            fn visit_str<E: serde::de::Error>(self, url: &str) -> Result<RepoProxyEntry, E> {
                Ok(RepoProxyEntry::Simple(url.to_string()))
            }

            fn visit_string<E: serde::de::Error>(self, url: String) -> Result<RepoProxyEntry, E> {
                Ok(RepoProxyEntry::Simple(url))
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                map: A,
            ) -> Result<RepoProxyEntry, A::Error> {
                RepoProxy::deserialize(serde::de::value::MapAccessDeserializer::new(map))
                    .map(RepoProxyEntry::Full)
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<RepoProxyEntry, A::Error> {
                let mut entries = Vec::new();
                while let Some(entry) = seq.next_element::<RepoProxyEntry>()? {
                    entries.push(entry);
                }
                Ok(RepoProxyEntry::Multiple(entries))
            }
        }

        deserializer.deserialize_any(EntryVisitor)
    }
}

/// Deserializes a proxy entry written as a URL string or as a table.
///
/// Stands in for `#[serde(untagged)]` on the `Deserialize` side: untagged buffers the
/// value before trying each variant, so a typo inside the table (`auht`) never reached
/// the unknown-key tracker of `Config` loading. Here the table's own `MapAccess` is
/// handed to `F`, so its keys are tracked like any other. Serialization stays untagged.
pub(in crate::config) fn url_or_table<'de, D, T, F>(
    deserializer: D,
    simple: fn(String) -> T,
    full: fn(F) -> T,
) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    F: Deserialize<'de>,
{
    struct UrlOrTable<T, F> {
        simple: fn(String) -> T,
        full: fn(F) -> T,
    }

    impl<'de, T, F: Deserialize<'de>> serde::de::Visitor<'de> for UrlOrTable<T, F> {
        type Value = T;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("an upstream URL string or a table with `url`")
        }

        fn visit_str<E: serde::de::Error>(self, url: &str) -> Result<T, E> {
            Ok((self.simple)(url.to_string()))
        }

        fn visit_string<E: serde::de::Error>(self, url: String) -> Result<T, E> {
            Ok((self.simple)(url))
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            F::deserialize(serde::de::value::MapAccessDeserializer::new(map)).map(self.full)
        }
    }

    deserializer.deserialize_any(UrlOrTable { simple, full })
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RepoProxy {
    pub url: String,
    #[serde(default, skip_serializing)]
    pub auth: Option<ProtectedString>,
    /// Source name; blank derives from the URL host name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Anchor source: excluded from version comparison, fixed at its source-order position.
    #[serde(default, skip_serializing_if = "is_false")]
    pub ignore_version: bool,
    /// Explicit source (not used by rpm/deb yet).
    #[serde(default, skip_serializing_if = "is_false")]
    pub explicit: bool,
}

/// One upstream of a proxied rpm/deb repository, as `entries()` yields it.
#[derive(Debug, Clone, Copy)]
pub struct RepoProxyRef<'a> {
    pub url: &'a str,
    pub auth: Option<&'a str>,
    pub name: Option<&'a str>,
    pub ignore_version: bool,
    pub explicit: bool,
}

impl RepoProxyRef<'_> {
    pub fn url(&self) -> &str {
        self.url
    }
    pub fn auth(&self) -> Option<&str> {
        self.auth
    }
    pub fn name(&self) -> Option<&str> {
        self.name
    }
    pub fn ignore_version(&self) -> bool {
        self.ignore_version
    }
    pub fn explicit(&self) -> bool {
        self.explicit
    }
}

impl RepoProxyEntry {
    pub fn url(&self) -> &str {
        match self {
            RepoProxyEntry::Simple(s) => s,
            RepoProxyEntry::Full(p) => &p.url,
            RepoProxyEntry::Multiple(entries) => entries.first().map_or("", |entry| entry.url()),
        }
    }
    pub fn auth(&self) -> Option<&str> {
        match self {
            RepoProxyEntry::Simple(_) => None,
            RepoProxyEntry::Full(p) => crate::secrets::expose_opt(&p.auth),
            RepoProxyEntry::Multiple(entries) => entries.first().and_then(|entry| entry.auth()),
        }
    }

    /// Every upstream of this repo entry, in priority order.
    pub fn entries(&self) -> Vec<RepoProxyRef<'_>> {
        let mut out = Vec::new();
        self.push_entries(&mut out);
        out
    }

    fn push_entries<'a>(&'a self, out: &mut Vec<RepoProxyRef<'a>>) {
        match self {
            RepoProxyEntry::Simple(url) => out.push(RepoProxyRef {
                url,
                auth: None,
                name: None,
                ignore_version: false,
                explicit: false,
            }),
            RepoProxyEntry::Full(proxy) => out.push(RepoProxyRef {
                url: &proxy.url,
                auth: crate::secrets::expose_opt(&proxy.auth),
                name: proxy.name.as_deref(),
                ignore_version: proxy.ignore_version,
                explicit: proxy.explicit,
            }),
            RepoProxyEntry::Multiple(entries) => {
                for entry in entries {
                    entry.push_entries(out);
                }
            }
        }
    }
}

/// Parse `repo=url|auth,repo2=url` env form shared by `NORA_RPM_PROXIES` /
/// `NORA_DEB_PROXIES`.
pub(in crate::config) fn parse_repo_proxies_env(
    val: &str,
) -> std::collections::BTreeMap<String, RepoProxyEntry> {
    val.split(',')
        .filter_map(|s| s.trim().split_once('='))
        .map(|(repo, rest)| {
            let mut entries: Vec<RepoProxyEntry> = rest
                .split(';')
                .map(str::trim)
                .filter(|segment| !segment.is_empty())
                .map(|segment| match segment.split_once('|') {
                    Some((url, auth)) => RepoProxyEntry::Full(RepoProxy {
                        url: url.to_string(),
                        auth: Some(ProtectedString::from(auth)),
                        ..RepoProxy::default()
                    }),
                    None => RepoProxyEntry::Simple(segment.to_string()),
                })
                .collect();
            let entry = if entries.is_empty() {
                RepoProxyEntry::Simple(rest.trim().to_string())
            } else if entries.len() == 1 {
                entries.remove(0)
            } else {
                RepoProxyEntry::Multiple(entries)
            };
            (repo.to_string(), entry)
        })
        .collect()
}

#[cfg(test)]
mod upstream_429_switch_tests {
    /// `NORA_{NUGET,DEB,RPM}_UPSTREAM_429_RETRYABLE` (#1325): on when unset; `false` and `0`
    /// switch it off, anything else keeps it on — a mistyped value does not take the rate limit
    /// away.
    #[test]
    fn the_switch_reads_false_and_0_as_off() {
        let _lock = crate::test_env::env_lock();
        assert!(super::NugetConfig::default().upstream_429_retryable);
        assert!(super::DebConfig::default().upstream_429_retryable);
        assert!(super::RpmConfig::default().upstream_429_retryable);
        assert!(super::ApkConfig::default().upstream_429_retryable);
        assert!(super::OpenwrtConfig::default().upstream_429_retryable);
        for (value, on) in [
            ("false", false),
            ("0", false),
            ("true", true),
            ("yes", true),
            ("off", true),
        ] {
            std::env::set_var("NORA_NUGET_UPSTREAM_429_RETRYABLE", value);
            std::env::set_var("NORA_DEB_UPSTREAM_429_RETRYABLE", value);
            std::env::set_var("NORA_RPM_UPSTREAM_429_RETRYABLE", value);
            std::env::set_var("NORA_APK_UPSTREAM_429_RETRYABLE", value);
            std::env::set_var("NORA_OPENWRT_UPSTREAM_429_RETRYABLE", value);
            let mut nuget = super::NugetConfig::default();
            let mut deb = super::DebConfig::default();
            let mut rpm = super::RpmConfig::default();
            let mut apk = super::ApkConfig::default();
            let mut openwrt = super::OpenwrtConfig::default();
            nuget.apply_env_overrides();
            deb.apply_env_overrides();
            rpm.apply_env_overrides();
            apk.apply_env_overrides();
            openwrt.apply_env_overrides();
            std::env::remove_var("NORA_NUGET_UPSTREAM_429_RETRYABLE");
            std::env::remove_var("NORA_DEB_UPSTREAM_429_RETRYABLE");
            std::env::remove_var("NORA_RPM_UPSTREAM_429_RETRYABLE");
            std::env::remove_var("NORA_APK_UPSTREAM_429_RETRYABLE");
            std::env::remove_var("NORA_OPENWRT_UPSTREAM_429_RETRYABLE");
            assert_eq!(
                (
                    nuget.upstream_429_retryable,
                    deb.upstream_429_retryable,
                    rpm.upstream_429_retryable,
                    apk.upstream_429_retryable,
                    openwrt.upstream_429_retryable
                ),
                (on, on, on, on, on),
                "{value}"
            );
        }
        // TOML: on when the key is absent, off when it says `false` — every format.
        let absent: (
            super::NugetConfig,
            super::DebConfig,
            super::RpmConfig,
            super::ApkConfig,
            super::OpenwrtConfig,
        ) = (
            toml::from_str("").unwrap(),
            toml::from_str("").unwrap(),
            toml::from_str("").unwrap(),
            toml::from_str("").unwrap(),
            toml::from_str("").unwrap(),
        );
        assert!(absent.0.upstream_429_retryable);
        assert!(absent.1.upstream_429_retryable);
        assert!(absent.2.upstream_429_retryable);
        assert!(absent.3.upstream_429_retryable);
        assert!(absent.4.upstream_429_retryable);
        let off = "upstream_429_retryable = false";
        let set: (
            super::NugetConfig,
            super::DebConfig,
            super::RpmConfig,
            super::ApkConfig,
            super::OpenwrtConfig,
        ) = (
            toml::from_str(off).unwrap(),
            toml::from_str(off).unwrap(),
            toml::from_str(off).unwrap(),
            toml::from_str(off).unwrap(),
            toml::from_str(off).unwrap(),
        );
        assert!(!set.0.upstream_429_retryable);
        assert!(!set.1.upstream_429_retryable);
        assert!(!set.2.upstream_429_retryable);
        assert!(!set.3.upstream_429_retryable);
        assert!(!set.4.upstream_429_retryable);
    }
}

#[cfg(test)]
mod repo_proxy_tests {
    use super::*;

    #[test]
    fn parses_env_map_with_auth() {
        let map = parse_repo_proxies_env(
            "fedora=https://dl.fedoraproject.org/pub/fedora, epel=https://internal/epel|user:pass",
        );
        assert_eq!(map.len(), 2);
        assert_eq!(
            map["fedora"].url(),
            "https://dl.fedoraproject.org/pub/fedora"
        );
        assert!(map["fedora"].auth().is_none());
        assert_eq!(map["epel"].url(), "https://internal/epel");
        assert_eq!(map["epel"].auth(), Some("user:pass"));
    }

    #[test]
    fn skips_malformed_entries() {
        let map = parse_repo_proxies_env("no-equals-sign,ok=https://u");
        assert_eq!(map.len(), 1);
        assert_eq!(map["ok"].url(), "https://u");
    }

    #[test]
    fn array_entries_keep_priority_and_compat_accessors_return_the_first() {
        let map: std::collections::BTreeMap<String, RepoProxyEntry> = toml::from_str(
            "fedora = [\"https://a.example\", { url = \"https://b.example\", auth = \"u:p\" }]\n",
        )
        .unwrap();
        let entry = &map["fedora"];
        assert_eq!(entry.url(), "https://a.example");
        assert_eq!(entry.auth(), None);
        let entries = entry.entries();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].url, "https://a.example");
        assert_eq!(entries[0].auth, None);
        assert_eq!(entries[1].url, "https://b.example");
        assert_eq!(entries[1].auth, Some("u:p"));
        let serialized = toml::Value::try_from(entry).unwrap();
        assert!(serialized.is_array(), "{serialized:?}");
    }

    #[test]
    fn env_semicolons_build_an_ordered_upstream_list() {
        let map = parse_repo_proxies_env("fedora=https://a;https://b|u:p");
        let entry = &map["fedora"];
        assert_eq!(entry.url(), "https://a");
        assert_eq!(entry.auth(), None);
        let entries = entry.entries();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].url, "https://b");
        assert_eq!(entries[1].auth, Some("u:p"));
    }
}

#[cfg(test)]
mod proxy_entry_tests {
    use super::*;

    #[test]
    fn generic_proxy_entries_parse_fold_and_validate() {
        let entries = parse_proxy_entries_env("https://a.example,https://b.example|u:p");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].url(), "https://a.example");
        assert_eq!(entries[0].auth(), None);
        assert_eq!(entries[1].url(), "https://b.example");
        assert_eq!(entries[1].auth(), Some("u:p"));

        let folded = fold_legacy_proxy(
            &Some("https://legacy.example".to_string()),
            &Some(ProtectedString::from("u:p")),
        );
        assert_eq!(folded.len(), 1);
        assert_eq!(folded[0].url(), "https://legacy.example");
        assert_eq!(folded[0].auth(), Some("u:p"));

        let refs = [
            ("https://a.example", None),
            ("https://a.example/", Some("u:p")),
            ("ftp://bad.example", Some("not-basic")),
            ("", None),
        ];
        let (new_warnings, new_errors) = upstream_list_problems("x.proxies", &refs, true);
        assert!(
            new_errors.iter().any(|e| e.contains("duplicate")),
            "{new_errors:?}"
        );
        assert!(
            new_errors
                .iter()
                .any(|e| e.contains("must start with http")),
            "{new_errors:?}"
        );
        assert!(
            new_errors.iter().any(|e| e.contains("must not be empty")),
            "{new_errors:?}"
        );
        assert!(
            !new_errors.iter().any(|e| e.contains("auth is not")),
            "non-user:pass auth is only a warning: {new_errors:?}"
        );
        assert!(
            new_warnings.iter().any(|w| w.contains("auth is not")),
            "{new_warnings:?}"
        );

        let (existing_warnings, existing_errors) =
            upstream_list_problems("x.proxies", &refs, false);
        assert!(
            existing_errors.is_empty(),
            "existing fields never error: {existing_errors:?}"
        );
        for needle in [
            "duplicate",
            "must start with http",
            "must not be empty",
            "auth is not",
        ] {
            assert!(
                existing_warnings.iter().any(|w| w.contains(needle)),
                "missing warning {needle:?}: {existing_warnings:?}"
            );
        }

        let control = [("https://x.example", Some("u:p\n"))];
        let (_, control_errors) = upstream_list_problems("x.proxies", &control, true);
        assert!(
            control_errors
                .iter()
                .any(|e| e.contains("control characters")),
            "{control_errors:?}"
        );
        let (control_warnings, control_existing_errors) =
            upstream_list_problems("x.proxies", &control, false);
        assert!(
            control_existing_errors.is_empty(),
            "{control_existing_errors:?}"
        );
        assert!(
            control_warnings
                .iter()
                .any(|w| w.contains("control characters")),
            "{control_warnings:?}"
        );

        // New proxies fail closed; the legacy single proxy only warns.
        let (legacy_warnings, legacy_errors) = proxy_entries_problems(
            "x",
            &[],
            &Some("ftp://legacy.example".to_string()),
            &Some(ProtectedString::from("bare-token")),
        );
        assert!(legacy_errors.is_empty(), "{legacy_errors:?}");
        assert!(
            legacy_warnings
                .iter()
                .any(|w| w.contains("must start with http")),
            "{legacy_warnings:?}"
        );
        assert!(
            legacy_warnings.iter().any(|w| w.contains("auth is not")),
            "{legacy_warnings:?}"
        );
        let new_proxies = [ProxyEntry::Simple("ftp://bad.example".to_string())];
        let (_, new_proxy_errors) = proxy_entries_problems("x", &new_proxies, &None, &None);
        assert!(
            new_proxy_errors
                .iter()
                .any(|e| e.contains("must start with http")),
            "{new_proxy_errors:?}"
        );
    }
}

mod ansible;
mod apk;
mod cargo;
mod composer;
mod conan;
mod cpan;
mod deb;
mod docker;
mod gems;
mod go;
mod hf;
mod maven;
mod npm;
mod nuget;
mod openwrt;
mod pub_dart;
mod pypi;
mod raw;
mod rpm;
mod terraform;

pub use self::ansible::AnsibleConfig;
pub use self::apk::ApkConfig;
pub use self::cargo::CargoConfig;
#[allow(unused_imports)]
pub use self::composer::{ComposerConfig, ComposerProxy, ComposerProxyEntry};
pub use self::conan::ConanConfig;
pub use self::cpan::CpanConfig;
pub use self::deb::DebConfig;
// Re-export all Docker types including extract_docker_namespace (public API surface)
pub(in crate::config) use self::docker::RESERVED_DOCKER_SEGMENTS;
#[allow(unused_imports)]
pub use self::docker::{
    extract_docker_namespace, is_docker_hub_host, DefaultAction, DockerConfig, DockerUpstream,
    QUALIFIED_PUSH_ROOT,
};
pub use self::gems::GemsConfig;
pub use self::go::GoConfig;
pub use self::hf::HfConfig;
#[allow(unused_imports)]
pub use self::maven::{MavenConfig, MavenProxy, MavenProxyEntry};
pub use self::npm::{npm_scope_of, NpmConfig, NpmProxyEntry};
pub use self::nuget::NugetConfig;
pub use self::openwrt::OpenwrtConfig;
pub use self::pub_dart::PubDartConfig;
pub use self::pypi::PypiConfig;
pub use self::raw::RawConfig;
pub use self::rpm::RpmConfig;
pub use self::terraform::TerraformConfig;
