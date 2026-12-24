// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! The source model shared by every proxy format: named upstream sources, the built-in
//! "local" source, per-package "package_sources" rules, and the effective "source_order".
//!
//! Every function takes the "&Config" explicitly; there is deliberately no global-state
//! variant, because handlers read "state.config" (an "Arc<Config>").

use crate::config::{Config, PackageSourceRule, RepoProxyEntry};
use crate::registry_type::RegistryType;
use std::collections::{BTreeMap, HashMap, HashSet};

/// The fixed name of the built-in local-hosting source.
pub(crate) const LOCAL_SOURCE_NAME: &str = "local";

/// Longest "package_sources" pattern accepted (characters).
const MAX_SOURCE_PATTERN_LEN: usize = 256;

/// One effective source of a format, in effective source order.
#[derive(Debug, Clone)]
pub(crate) struct Source {
    pub name: String,
    pub local: bool,
    /// "Some(i)": index in the format's effective upstream list ("upstreams()" for flat
    /// formats, the flattened "upstreams()" list for rpm/deb); "None" for "local".
    pub upstream_index: Option<usize>,
    /// "local" is always "true"; an upstream carries its configured "ignore_version".
    pub ignore_version: bool,
    pub explicit: bool,
}

impl Source {
    /// Anchor sources do not take part in version comparison and stay at their source-order
    /// position: the built-in "local" source and any upstream with "ignore_version = true".
    pub(crate) fn is_anchor(&self) -> bool {
        self.local || self.ignore_version
    }
}

/// One raw upstream entry, with the config location used in validation errors.
struct RawEntry {
    location: String,
    url: String,
    name: Option<String>,
    ignore_version: bool,
    explicit: bool,
}

/// A format's upstream entries plus its source rules, before naming/ordering.
struct FormatView {
    format: &'static str,
    /// Flat formats have the built-in "local" source; rpm/deb do not.
    has_local: bool,
    entries: Vec<RawEntry>,
    package_sources: Vec<PackageSourceRule>,
    source_order: Option<Vec<String>>,
}

fn push_entry(
    entries: &mut Vec<RawEntry>,
    location: String,
    url: &str,
    name: Option<&str>,
    ignore_version: bool,
    explicit: bool,
) {
    entries.push(RawEntry {
        location,
        url: url.to_string(),
        name: name.map(str::to_string),
        ignore_version,
        explicit,
    });
}

fn repo_view(format: &'static str, proxies: &BTreeMap<String, RepoProxyEntry>) -> FormatView {
    let mut entries = Vec::new();
    for (repo, entry) in proxies {
        for (j, upstream) in entry.entries().iter().enumerate() {
            entries.push(RawEntry {
                location: format!("{format}.proxies.{repo}[{j}]"),
                url: upstream.url.to_string(),
                name: upstream.name.map(str::to_string),
                ignore_version: upstream.ignore_version,
                explicit: upstream.explicit,
            });
        }
    }
    FormatView {
        format,
        has_local: false,
        entries,
        package_sources: Vec::new(),
        source_order: None,
    }
}

/// Build a flat format view for a config whose effective upstream list is "upstreams()"
/// ("proxies" when non-empty, else the folded legacy single "proxy").
macro_rules! generic_flat_view {
    ($cfg:expr, $format:literal) => {{
        let cfg = $cfg;
        let mut entries = Vec::new();
        if cfg.proxies.is_empty() {
            for entry in cfg.upstreams() {
                push_entry(
                    &mut entries,
                    format!("{}.proxy", $format),
                    entry.url(),
                    entry.name(),
                    entry.ignore_version(),
                    entry.explicit(),
                );
            }
        } else {
            for (i, entry) in cfg.proxies.iter().enumerate() {
                push_entry(
                    &mut entries,
                    format!("{}.proxies[{i}]", $format),
                    entry.url(),
                    entry.name(),
                    entry.ignore_version(),
                    entry.explicit(),
                );
            }
        }
        FormatView {
            format: $format,
            has_local: true,
            entries,
            package_sources: cfg.package_sources.clone(),
            source_order: cfg.source_order.clone(),
        }
    }};
}

fn format_view(cfg: &Config, registry: RegistryType) -> Option<FormatView> {
    Some(match registry {
        RegistryType::Docker => {
            let cfg = &cfg.docker;
            let entries = cfg
                .upstreams
                .iter()
                .enumerate()
                .map(|(i, upstream)| RawEntry {
                    location: format!("docker.upstreams[{i}]"),
                    url: upstream.url.clone(),
                    name: upstream.name.clone(),
                    ignore_version: upstream.ignore_version,
                    explicit: upstream.explicit,
                })
                .collect();
            FormatView {
                format: "docker",
                has_local: true,
                entries,
                package_sources: cfg.package_sources.clone(),
                source_order: cfg.source_order.clone(),
            }
        }
        RegistryType::Maven => {
            let cfg = &cfg.maven;
            let mut entries = Vec::new();
            for (i, entry) in cfg.proxies.iter().enumerate() {
                push_entry(
                    &mut entries,
                    format!("maven.proxies[{i}]"),
                    entry.url(),
                    entry.name(),
                    entry.ignore_version(),
                    entry.explicit(),
                );
            }
            FormatView {
                format: "maven",
                has_local: true,
                entries,
                package_sources: cfg.package_sources.clone(),
                source_order: cfg.source_order.clone(),
            }
        }
        RegistryType::Npm => {
            let cfg = &cfg.npm;
            let mut entries = Vec::new();
            if cfg.proxies.is_empty() {
                if let Some(url) = cfg.proxy.as_deref() {
                    push_entry(
                        &mut entries,
                        "npm.proxy".to_string(),
                        url,
                        None,
                        false,
                        false,
                    );
                }
            } else {
                for (i, entry) in cfg.proxies.iter().enumerate() {
                    push_entry(
                        &mut entries,
                        format!("npm.proxies[{i}]"),
                        entry.url(),
                        entry.name(),
                        entry.ignore_version(),
                        entry.explicit(),
                    );
                }
            }
            FormatView {
                format: "npm",
                has_local: true,
                entries,
                package_sources: cfg.package_sources.clone(),
                source_order: cfg.source_order.clone(),
            }
        }
        RegistryType::PyPI => {
            let cfg = &cfg.pypi;
            let mut entries = Vec::new();
            if cfg.proxies.is_empty() {
                for entry in cfg.upstreams() {
                    push_entry(
                        &mut entries,
                        "pypi.proxy".to_string(),
                        entry.url(),
                        entry.name(),
                        entry.ignore_version(),
                        entry.explicit(),
                    );
                }
            } else {
                for (i, entry) in cfg.proxies.iter().enumerate() {
                    push_entry(
                        &mut entries,
                        format!("pypi.proxies[{i}]"),
                        entry.url(),
                        entry.name(),
                        entry.ignore_version(),
                        entry.explicit(),
                    );
                }
            }
            FormatView {
                format: "pypi",
                has_local: true,
                entries,
                package_sources: cfg.package_sources.clone(),
                source_order: cfg.source_order.clone(),
            }
        }
        RegistryType::Composer => {
            let cfg = &cfg.composer;
            let mut entries = Vec::new();
            if cfg.proxies.is_empty() {
                for entry in cfg.upstreams() {
                    push_entry(
                        &mut entries,
                        "composer.proxy".to_string(),
                        entry.url(),
                        entry.name(),
                        entry.ignore_version(),
                        entry.explicit(),
                    );
                }
            } else {
                for (i, entry) in cfg.proxies.iter().enumerate() {
                    push_entry(
                        &mut entries,
                        format!("composer.proxies[{i}]"),
                        entry.url(),
                        entry.name(),
                        entry.ignore_version(),
                        entry.explicit(),
                    );
                }
            }
            FormatView {
                format: "composer",
                has_local: true,
                entries,
                package_sources: cfg.package_sources.clone(),
                source_order: cfg.source_order.clone(),
            }
        }
        RegistryType::Cargo => generic_flat_view!(&cfg.cargo, "cargo"),
        RegistryType::Go => generic_flat_view!(&cfg.go, "go"),
        RegistryType::Gems => generic_flat_view!(&cfg.gems, "gems"),
        RegistryType::Terraform => generic_flat_view!(&cfg.terraform, "terraform"),
        RegistryType::Ansible => generic_flat_view!(&cfg.ansible, "ansible"),
        RegistryType::Nuget => generic_flat_view!(&cfg.nuget, "nuget"),
        RegistryType::PubDart => generic_flat_view!(&cfg.pub_dart, "pub"),
        RegistryType::Conan => generic_flat_view!(&cfg.conan, "conan"),
        RegistryType::Cpan => generic_flat_view!(&cfg.cpan, "cpan"),
        RegistryType::HuggingFace => generic_flat_view!(&cfg.hf, "hf"),
        RegistryType::Rpm => repo_view("rpm", &cfg.rpm.proxies),
        RegistryType::Deb => repo_view("deb", &cfg.deb.proxies),
        RegistryType::Apk => repo_view("apk", &cfg.apk.proxies),
        RegistryType::Openwrt => repo_view("openwrt", &cfg.openwrt.proxies),
        // Raw has no upstream list and no sources.
        RegistryType::Raw => return None,
    })
}

/// Lower-cased host of a URL, or "None" when no host can be parsed.
fn url_host(url: &str) -> Option<String> {
    let parsed = reqwest::Url::parse(url.trim()).ok()?;
    let host = parsed
        .host_str()?
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

/// The name derived for an unnamed source: the URL's lower-cased host. When no host can be
/// parsed this returns "upstream"; list resolution replaces it with "upstream-{i+1}" using
/// the entry's 1-based position.
pub(crate) fn default_source_name(url: &str) -> String {
    url_host(url).unwrap_or_else(|| "upstream".to_string())
}

fn unique_name(base: &str, used: &mut HashSet<String>) -> String {
    let mut candidate = base.to_string();
    let mut suffix = 2usize;
    while used.contains(&candidate) {
        candidate = format!("{base}-{suffix}");
        suffix += 1;
    }
    used.insert(candidate.clone());
    candidate
}

/// Resolve effective source names in written order, collecting validation errors.
///
/// Explicit names are trimmed and used as written; duplicates and the reserved name "local"
/// are errors. Unnamed entries derive their name from the URL host (falling back to
/// "upstream-{i+1}"), with "-2", "-3", ... appended on conflict with any already-used name.
fn resolve_names(entries: &[RawEntry]) -> (Vec<String>, Vec<String>) {
    let mut used = HashSet::new();
    used.insert(LOCAL_SOURCE_NAME.to_string());
    let mut names = Vec::with_capacity(entries.len());
    let mut errors = Vec::new();
    for (i, entry) in entries.iter().enumerate() {
        let mut derived = true;
        if let Some(raw) = entry.name.as_deref() {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                if trimmed == LOCAL_SOURCE_NAME {
                    errors.push(format!(
                        "{}: source name \"{LOCAL_SOURCE_NAME}\" is reserved for the built-in local source",
                        entry.location
                    ));
                } else if used.contains(trimmed) {
                    errors.push(format!(
                        "{}: duplicate source name \"{trimmed}\"",
                        entry.location
                    ));
                    // Keep the rest of the validation deterministic with a unique name.
                    names.push(unique_name(trimmed, &mut used));
                    derived = false;
                } else {
                    used.insert(trimmed.to_string());
                    names.push(trimmed.to_string());
                    derived = false;
                }
            }
        }
        if derived {
            let base = url_host(&entry.url).unwrap_or_else(|| format!("upstream-{}", i + 1));
            names.push(unique_name(&base, &mut used));
        }
    }
    (names, errors)
}

fn default_order(has_local: bool, names: &[String]) -> Vec<String> {
    let mut order = Vec::with_capacity(names.len() + usize::from(has_local));
    if has_local {
        order.push(LOCAL_SOURCE_NAME.to_string());
    }
    order.extend(names.iter().cloned());
    order
}

fn validate_source_order(
    format: &str,
    has_local: bool,
    names: &[String],
    order: &[String],
) -> Vec<String> {
    let mut errors = Vec::new();
    let mut expected: HashMap<&str, usize> = HashMap::new();
    if has_local {
        *expected.entry(LOCAL_SOURCE_NAME).or_insert(0) += 1;
    }
    for name in names {
        *expected.entry(name.as_str()).or_insert(0) += 1;
    }
    let mut seen: HashMap<&str, usize> = HashMap::new();
    for name in order {
        if !expected.contains_key(name.as_str()) {
            errors.push(format!(
                "{format}.source_order: unknown source name \"{name}\""
            ));
            continue;
        }
        let count = seen.entry(name.as_str()).or_insert(0);
        *count += 1;
        if *count > expected[name.as_str()] {
            errors.push(format!(
                "{format}.source_order: duplicate source name \"{name}\""
            ));
        }
    }
    if has_local && !order.iter().any(|name| name == LOCAL_SOURCE_NAME) {
        errors.push(format!(
            "{format}.source_order: missing source \"{LOCAL_SOURCE_NAME}\""
        ));
    }
    for name in names {
        if !order.iter().any(|ordered| ordered == name) {
            errors.push(format!("{format}.source_order: missing source \"{name}\""));
        }
    }
    errors
}

fn order_is_valid(has_local: bool, names: &[String], order: &[String]) -> bool {
    validate_source_order("", has_local, names, order).is_empty()
}

fn build_sources(view: &FormatView, names: &[String]) -> Vec<Source> {
    let mut all = Vec::with_capacity(view.entries.len() + usize::from(view.has_local));
    if view.has_local {
        all.push(Source {
            name: LOCAL_SOURCE_NAME.to_string(),
            local: true,
            upstream_index: None,
            ignore_version: true,
            explicit: false,
        });
    }
    for (i, (entry, name)) in view.entries.iter().zip(names.iter()).enumerate() {
        all.push(Source {
            name: name.clone(),
            local: false,
            upstream_index: Some(i),
            ignore_version: entry.ignore_version,
            explicit: entry.explicit,
        });
    }
    let order = match &view.source_order {
        Some(order) if order_is_valid(view.has_local, names, order) => order.clone(),
        _ => default_order(view.has_local, names),
    };
    let mut slots: Vec<Option<Source>> = all.into_iter().map(Some).collect();
    let mut ordered = Vec::with_capacity(view.entries.len() + usize::from(view.has_local));
    for name in &order {
        if let Some(position) = slots
            .iter()
            .position(|source| source.as_ref().is_some_and(|source| &source.name == name))
        {
            if let Some(source) = slots[position].take() {
                ordered.push(source);
            }
        }
    }
    ordered.extend(slots.into_iter().flatten());
    ordered
}

fn sources_from_view(view: &FormatView) -> Vec<Source> {
    let (names, _errors) = resolve_names(&view.entries);
    build_sources(view, &names)
}

/// Every effective source of "registry", in effective source order.
///
/// Flat formats include the built-in "local" source (first unless "source_order" moves it);
/// rpm/deb return their upstream entries only (no "local", written order). Raw has no sources.
pub(crate) fn sources_for_config(cfg: &Config, registry: RegistryType) -> Vec<Source> {
    match format_view(cfg, registry) {
        Some(view) => sources_from_view(&view),
        None => Vec::new(),
    }
}

/// Effective source names of "registry" (including "local", in effective source order;
/// rpm/deb: upstream names only).
pub(crate) fn effective_source_names_for_config(
    cfg: &Config,
    registry: RegistryType,
) -> Vec<String> {
    sources_for_config(cfg, registry)
        .into_iter()
        .map(|source| source.name)
        .collect()
}

/// An upstream address in the shape provenance sidecars record it: userinfo removed,
/// surrounding whitespace trimmed and the trailing slash dropped.
fn normalize_source_url(url: &str) -> Option<String> {
    let shown = crate::url_userinfo::without_userinfo(url.trim())?;
    Some(shown.trim_end_matches('/').to_string())
}

/// The configured source name of `url` in `registry`, when an upstream matches it.
pub(crate) fn source_name_for_url(
    cfg: &Config,
    registry: RegistryType,
    url: &str,
) -> Option<String> {
    let view = format_view(cfg, registry)?;
    let want = normalize_source_url(url)?;
    let (names, _errors) = resolve_names(&view.entries);
    view.entries
        .iter()
        .zip(names)
        .find(|(entry, _)| normalize_source_url(&entry.url).as_deref() == Some(want.as_str()))
        .map(|(_, name)| name)
}

/// The configured source name of `url`, or the name an unnamed source of that address gets
/// (its lower-cased host).
pub(crate) fn source_name_for_upstream(cfg: &Config, registry: RegistryType, url: &str) -> String {
    source_name_for_url(cfg, registry, url).unwrap_or_else(|| default_source_name(url))
}

/// The source name the provenance of the cached object at `key` names, when it has one: the
/// upstream address the sidecar records, mapped to its configured source name.
pub(crate) async fn source_name_for_cache(
    storage: &crate::Storage,
    cfg: &Config,
    registry: RegistryType,
    key: &str,
) -> Option<String> {
    let origin = crate::registry::recorded_origin_url(storage, key).await?;
    Some(source_name_for_upstream(cfg, registry, &origin))
}

/// Candidate sources for "package" (already normalized by the handler), in effective source
/// order.
///
/// With a matching "package_sources" rule (declaration order, first match wins), only the
/// sources named by that rule remain (explicit sources included when named; "local" absent
/// unless named). Without a matching rule every non-explicit source remains ("local" never
/// explicit). rpm/deb have no rules and return every upstream source.
pub(crate) fn candidates_for_config(
    cfg: &Config,
    registry: RegistryType,
    package: &str,
) -> Vec<Source> {
    let Some(view) = format_view(cfg, registry) else {
        return Vec::new();
    };
    if !view.has_local {
        return sources_from_view(&view);
    }
    let sources = sources_from_view(&view);
    match view
        .package_sources
        .iter()
        .find(|rule| glob_matches(&rule.pattern, package))
    {
        Some(rule) => sources
            .into_iter()
            .filter(|source| rule.sources.iter().any(|name| name == &source.name))
            .collect(),
        None => sources
            .into_iter()
            .filter(|source| !source.explicit)
            .collect(),
    }
}

/// Simple glob matching for "package_sources" patterns: "*" matches any character sequence;
/// every other character matches itself exactly (case-sensitive).
pub(crate) fn glob_matches(pattern: &str, name: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let name: Vec<char> = name.chars().collect();
    let (mut p, mut n) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut match_after_star = 0usize;
    while n < name.len() {
        if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            p += 1;
            match_after_star = n;
        } else if p < pattern.len() && pattern[p] == name[n] {
            p += 1;
            n += 1;
        } else if let Some(star_position) = star {
            p = star_position + 1;
            match_after_star += 1;
            n = match_after_star;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }
    p == pattern.len()
}

/// Validate source names, "source_order" and "package_sources" of every format; errors name
/// the format and the config location (fail-closed at load).
pub(crate) fn validate_config_sources(cfg: &Config) -> Vec<String> {
    let mut errors = Vec::new();
    for registry in RegistryType::all() {
        let Some(view) = format_view(cfg, *registry) else {
            continue;
        };
        errors.extend(validate_view(&view));
    }
    errors
}

fn validate_view(view: &FormatView) -> Vec<String> {
    let mut errors = Vec::new();
    let (names, mut name_errors) = resolve_names(&view.entries);
    errors.append(&mut name_errors);
    if let Some(order) = &view.source_order {
        errors.extend(validate_source_order(
            view.format,
            view.has_local,
            &names,
            order,
        ));
    }
    for (i, rule) in view.package_sources.iter().enumerate() {
        let label = format!("{}.package_sources[{i}]", view.format);
        let pattern_len = rule.pattern.chars().count();
        if rule.pattern.trim().is_empty() {
            errors.push(format!("{label}: pattern must not be empty"));
        } else if pattern_len > MAX_SOURCE_PATTERN_LEN {
            errors.push(format!(
                "{label}: pattern is too long ({pattern_len} characters; maximum {MAX_SOURCE_PATTERN_LEN})"
            ));
        }
        if rule.sources.is_empty() {
            errors.push(format!("{label}: sources must not be empty"));
        }
        for name in &rule.sources {
            if name == LOCAL_SOURCE_NAME && view.has_local {
                continue;
            }
            if !names.iter().any(|known| known == name) {
                errors.push(format!(
                    "{label}: unknown source name \"{name}\" in sources"
                ));
            }
        }
    }
    errors
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, PackageSourceRule, Proxy, ProxyEntry, RepoProxy, RepoProxyEntry};

    fn proxy(url: &str, name: Option<&str>, ignore_version: bool, explicit: bool) -> ProxyEntry {
        ProxyEntry::Full(Proxy {
            url: url.to_string(),
            name: name.map(str::to_string),
            ignore_version,
            explicit,
            ..Proxy::default()
        })
    }

    fn cargo_config(entries: Vec<ProxyEntry>) -> Config {
        let mut cfg = Config::default();
        cfg.cargo.proxy = None;
        cfg.cargo.proxies = entries;
        cfg
    }

    fn names(cfg: &Config, registry: RegistryType) -> Vec<String> {
        effective_source_names_for_config(cfg, registry)
    }

    fn candidate_names(cfg: &Config, package: &str) -> Vec<String> {
        candidates_for_config(cfg, RegistryType::Cargo, package)
            .into_iter()
            .map(|source| source.name)
            .collect()
    }

    #[test]
    fn default_order_puts_local_first_and_includes_fields() {
        let cfg = cargo_config(vec![proxy("https://crates.example", None, false, false)]);
        let sources = sources_for_config(&cfg, RegistryType::Cargo);
        assert_eq!(
            sources.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            vec!["local", "crates.example"]
        );
        let local = &sources[0];
        assert!(local.local);
        assert_eq!(local.upstream_index, None);
        assert!(local.ignore_version);
        assert!(local.is_anchor());
        assert!(!local.explicit);
        let upstream = &sources[1];
        assert!(!upstream.local);
        assert_eq!(upstream.upstream_index, Some(0));
        assert!(!upstream.is_anchor());
        assert!(!upstream.explicit);
    }

    #[test]
    fn custom_source_order_moves_local_to_middle_or_last() {
        let mut cfg = cargo_config(vec![
            proxy("https://a.example", Some("alpha"), false, false),
            proxy("https://b.example", Some("beta"), false, false),
        ]);
        cfg.cargo.source_order = Some(vec![
            "alpha".to_string(),
            "local".to_string(),
            "beta".to_string(),
        ]);
        assert_eq!(
            names(&cfg, RegistryType::Cargo),
            vec!["alpha", "local", "beta"]
        );
        // Upstream indices still point at the written upstream list, not the ordered position.
        let sources = sources_for_config(&cfg, RegistryType::Cargo);
        assert_eq!(sources[0].upstream_index, Some(0));
        assert_eq!(sources[1].upstream_index, None);
        assert_eq!(sources[2].upstream_index, Some(1));

        cfg.cargo.source_order = Some(vec![
            "alpha".to_string(),
            "beta".to_string(),
            "local".to_string(),
        ]);
        assert_eq!(
            names(&cfg, RegistryType::Cargo),
            vec!["alpha", "beta", "local"]
        );
    }

    #[test]
    fn unnamed_sources_use_host_with_suffix_on_conflict() {
        assert_eq!(
            default_source_name("https://Mirror.Example/path"),
            "mirror.example"
        );
        assert_eq!(default_source_name("not a url"), "upstream");
        let cfg = cargo_config(vec![
            proxy("https://a.example", None, false, false),
            proxy("https://a.example/nested", None, false, false),
            proxy("https://b.example", None, false, false),
            proxy("not a url", None, false, false),
        ]);
        assert_eq!(
            names(&cfg, RegistryType::Cargo),
            vec![
                "local",
                "a.example",
                "a.example-2",
                "b.example",
                "upstream-4",
            ]
        );
    }

    #[test]
    fn derived_names_avoid_explicit_names_and_local() {
        let cfg = cargo_config(vec![
            proxy("https://a.example", Some("a.example"), false, false),
            proxy("https://a.example/x", None, false, false),
            proxy("https://local", None, false, false),
        ]);
        assert_eq!(
            names(&cfg, RegistryType::Cargo),
            vec!["local", "a.example", "a.example-2", "local-2"]
        );
    }

    #[test]
    fn explicit_duplicate_and_reserved_local_are_reported() {
        let cfg = cargo_config(vec![
            proxy("https://a.example", Some("dup"), false, false),
            proxy("https://b.example", Some("dup"), false, false),
            proxy("https://c.example", Some(" local "), false, false),
        ]);
        let errors = validate_config_sources(&cfg);
        assert!(
            errors
                .iter()
                .any(|e| e.contains("cargo.proxies[1]") && e.contains("duplicate source name")),
            "{errors:?}"
        );
        assert!(
            errors
                .iter()
                .any(|e| e.contains("cargo.proxies[2]") && e.contains("reserved")),
            "{errors:?}"
        );
    }

    #[test]
    fn glob_matches_wildcards_literally_and_case_sensitively() {
        for (pattern, name, expected) in [
            ("*", "anything", true),
            ("", "", true),
            ("", "x", false),
            ("foo*", "foobar", true),
            ("*bar", "foobar", true),
            ("f*o*", "foobar", true),
            ("foo*bar", "foobar", true),
            ("foo*bar", "foo/bar", true),
            ("foo/*", "foo/bar", true),
            ("foo/*", "foo/", true),
            ("foo/*", "foo", false),
            ("a?c", "abc", false),
            ("Foo", "foo", false),
            ("**", "anything", true),
        ] {
            assert_eq!(
                glob_matches(pattern, name),
                expected,
                "{pattern:?} vs {name:?}"
            );
        }
    }

    #[test]
    fn package_sources_first_matching_rule_wins_and_keeps_source_order() {
        let mut cfg = cargo_config(vec![
            proxy("https://a.example", Some("alpha"), false, false),
            proxy("https://b.example", Some("beta"), false, false),
        ]);
        cfg.cargo.source_order = Some(vec![
            "beta".to_string(),
            "alpha".to_string(),
            "local".to_string(),
        ]);
        cfg.cargo.package_sources = vec![
            PackageSourceRule {
                pattern: "foo/*".to_string(),
                sources: vec!["alpha".to_string(), "local".to_string()],
            },
            PackageSourceRule {
                pattern: "foo/*".to_string(),
                sources: vec!["beta".to_string()],
            },
        ];
        // First matching rule wins; candidates follow source_order, not the rule's list order.
        assert_eq!(candidate_names(&cfg, "foo/bar"), vec!["alpha", "local"]);
        // A package matching no rule keeps all non-explicit sources in source_order.
        assert_eq!(
            candidate_names(&cfg, "bar/foo"),
            vec!["beta", "alpha", "local"]
        );
    }

    #[test]
    fn explicit_sources_need_a_named_rule_and_rules_may_drop_local() {
        let mut cfg = cargo_config(vec![
            proxy("https://a.example", Some("alpha"), false, false),
            proxy("https://private.example", Some("private"), false, true),
        ]);
        // No rule: explicit source is excluded, local is present.
        assert_eq!(candidate_names(&cfg, "any"), vec!["local", "alpha"]);
        // A rule may name the explicit source and omit local.
        cfg.cargo.package_sources = vec![PackageSourceRule {
            pattern: "private/*".to_string(),
            sources: vec!["private".to_string()],
        }];
        assert_eq!(candidate_names(&cfg, "private/pkg"), vec!["private"]);
        // A rule that does not name local leaves it out of the candidates.
        assert_eq!(candidate_names(&cfg, "other/pkg"), vec!["local", "alpha"]);
        // Naming local explicitly keeps it.
        cfg.cargo.package_sources = vec![PackageSourceRule {
            pattern: "*".to_string(),
            sources: vec!["local".to_string(), "private".to_string()],
        }];
        assert_eq!(candidate_names(&cfg, "x"), vec!["local", "private"]);
    }

    #[test]
    fn package_sources_validation_errors_name_the_location() {
        let mut cfg = cargo_config(vec![proxy(
            "https://a.example",
            Some("alpha"),
            false,
            false,
        )]);
        cfg.cargo.package_sources = vec![
            PackageSourceRule {
                pattern: "   ".to_string(),
                sources: vec![],
            },
            PackageSourceRule {
                pattern: "*".to_string(),
                sources: vec!["missing".to_string()],
            },
        ];
        let errors = validate_config_sources(&cfg);
        assert!(
            errors.iter().any(|e| e.contains("cargo.package_sources[0]")
                && e.contains("pattern must not be empty")),
            "{errors:?}"
        );
        assert!(
            errors.iter().any(|e| e.contains("cargo.package_sources[0]")
                && e.contains("sources must not be empty")),
            "{errors:?}"
        );
        assert!(
            errors.iter().any(
                |e| e.contains("cargo.package_sources[1]") && e.contains("unknown source name")
            ),
            "{errors:?}"
        );
    }

    #[test]
    fn source_order_validation_reports_unknown_missing_local_and_missing_upstream() {
        let mut cfg = cargo_config(vec![
            proxy("https://a.example", Some("alpha"), false, false),
            proxy("https://b.example", Some("beta"), false, false),
        ]);
        for (order, needles) in [
            (
                vec!["local", "alpha", "beta", "ghost"],
                vec!["unknown source name"],
            ),
            (vec!["alpha", "beta"], vec!["missing source \"local\""]),
            (vec!["local", "alpha"], vec!["missing source \"beta\""]),
            (
                vec!["local", "alpha", "alpha", "beta"],
                vec!["duplicate source name \"alpha\""],
            ),
        ] {
            cfg.cargo.source_order = Some(order.iter().map(|s| s.to_string()).collect());
            let errors = validate_config_sources(&cfg);
            let order_errors: Vec<&String> = errors
                .iter()
                .filter(|e| e.contains("cargo.source_order"))
                .collect();
            for needle in needles {
                assert!(
                    order_errors.iter().any(|e| e.contains(needle)),
                    "{order:?}: expected {needle:?} in {order_errors:?}"
                );
            }
        }
    }

    #[test]
    fn rpm_and_deb_have_upstream_sources_only_and_ignore_package_rules() {
        let mut cfg = Config::default();
        cfg.rpm.proxies.insert(
            "fedora".to_string(),
            RepoProxyEntry::Full(RepoProxy {
                url: "https://dl.fedoraproject.org/pub/fedora".to_string(),
                name: Some("fedora-upstream".to_string()),
                ignore_version: true,
                explicit: true,
                ..RepoProxy::default()
            }),
        );
        let sources = sources_for_config(&cfg, RegistryType::Rpm);
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].name, "fedora-upstream");
        assert!(!sources[0].local);
        assert_eq!(sources[0].upstream_index, Some(0));
        assert!(sources[0].ignore_version);
        assert!(sources[0].is_anchor());
        assert!(sources[0].explicit);
        assert_eq!(
            effective_source_names_for_config(&cfg, RegistryType::Rpm),
            vec!["fedora-upstream"]
        );
        // No rules and no local: every upstream remains a candidate, explicit included.
        let candidates = candidates_for_config(&cfg, RegistryType::Rpm, "anything");
        assert_eq!(
            candidates
                .iter()
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>(),
            vec!["fedora-upstream"]
        );
        assert!(sources_for_config(&cfg, RegistryType::Deb).is_empty());
        let mut deb_cfg = Config::default();
        deb_cfg.deb.proxies.insert(
            "debian".to_string(),
            RepoProxyEntry::Multiple(vec![
                RepoProxyEntry::Simple("https://deb.debian.org/debian".to_string()),
                RepoProxyEntry::Full(RepoProxy {
                    url: "https://mirror.example/debian".to_string(),
                    name: Some("mirror".to_string()),
                    ..RepoProxy::default()
                }),
            ]),
        );
        assert_eq!(
            effective_source_names_for_config(&deb_cfg, RegistryType::Deb),
            vec!["deb.debian.org", "mirror"]
        );
        assert!(validate_config_sources(&cfg).is_empty());
        assert!(validate_config_sources(&deb_cfg).is_empty());
    }

    #[test]
    fn raw_has_no_sources() {
        let cfg = Config::default();
        assert!(sources_for_config(&cfg, RegistryType::Raw).is_empty());
        assert!(candidates_for_config(&cfg, RegistryType::Raw, "x").is_empty());
        assert!(effective_source_names_for_config(&cfg, RegistryType::Raw).is_empty());
    }

    #[test]
    fn docker_and_npm_use_their_effective_upstream_lists() {
        let mut cfg = Config::default();
        cfg.docker.upstreams = vec![crate::config::DockerUpstream {
            url: "https://registry-1.docker.io".to_string(),
            name: Some("hub".to_string()),
            ..Default::default()
        }];
        assert_eq!(
            effective_source_names_for_config(&cfg, RegistryType::Docker),
            vec!["local", "hub"]
        );
        cfg.npm.proxies.clear();
        cfg.npm.proxy = Some("https://registry.npmjs.org".to_string());
        assert_eq!(
            effective_source_names_for_config(&cfg, RegistryType::Npm),
            vec!["local", "registry.npmjs.org"]
        );
    }

    #[test]
    fn source_names_map_configured_urls_ignoring_userinfo_and_trailing_slash() {
        let cfg = cargo_config(vec![proxy(
            "https://alpha.example/crates/",
            Some("alpha"),
            false,
            false,
        )]);
        assert_eq!(
            source_name_for_upstream(&cfg, RegistryType::Cargo, "https://alpha.example/crates"),
            "alpha"
        );
        assert_eq!(
            source_name_for_upstream(
                &cfg,
                RegistryType::Cargo,
                "https://user:pw@alpha.example/crates/"
            ),
            "alpha"
        );
        // An address no source is configured under keeps its host as its name.
        assert_eq!(
            source_name_for_upstream(&cfg, RegistryType::Cargo, "https://other.example"),
            "other.example"
        );
    }

    #[tokio::test]
    async fn cache_source_name_comes_from_the_recorded_provenance() {
        let cfg = cargo_config(vec![proxy(
            "https://alpha.example/crates/",
            Some("alpha"),
            false,
            false,
        )]);
        let storage = crate::Storage::from_backend(std::sync::Arc::new(
            crate::storage::ObjectStorage::in_memory(),
        ));
        storage.put("cargo/key", b"data").await.unwrap();
        crate::registry::record_origin(&storage, "cargo/key", "https://alpha.example/crates/")
            .await
            .unwrap();
        assert_eq!(
            source_name_for_cache(&storage, &cfg, RegistryType::Cargo, "cargo/key")
                .await
                .as_deref(),
            Some("alpha")
        );
        assert_eq!(
            source_name_for_cache(&storage, &cfg, RegistryType::Cargo, "cargo/missing").await,
            None
        );
    }
}
