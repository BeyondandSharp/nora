// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! The source statistics page: for every enabled registry, the share of activity each
//! configured source served since restart, split by repository for the repository-routed
//! formats (and by prefix group for Docker).

use super::components::{html_escape, layout_dark};
use super::i18n::{get_translations, Lang, Translations};
use super::templates::{get_registry_icon, get_registry_title};
use crate::registry_type::RegistryType;
use crate::settings;
use crate::AppState;
use std::fmt::Write as _;

/// One source row of a registry or repository group.
struct StatRow {
    name: String,
    local: bool,
    count: u64,
    percent: f64,
}

/// The sources of one repository (or the single default group of a flat format).
struct StatGroup {
    /// The repository name; `None` for a flat format's single group and Docker's default group.
    repository: Option<String>,
    rows: Vec<StatRow>,
}

struct RegistrySourceStats {
    rt: RegistryType,
    total: u64,
    groups: Vec<StatGroup>,
}

/// The Docker repository (prefix) a source belongs to; `None` is the default repository.
fn docker_prefix(source: &settings::UpstreamSource) -> Option<String> {
    if source.local {
        return None;
    }
    source
        .extra
        .get("prefix")
        .and_then(|value| value.as_str())
        .map(str::trim)
        .filter(|prefix| !prefix.is_empty())
        .map(str::to_string)
}

fn collect(state: &AppState) -> Vec<RegistrySourceStats> {
    let mut stats = Vec::new();
    for &rt in RegistryType::all() {
        if !state.enabled_registries.contains(&rt) {
            continue;
        }
        let Ok(view) = settings::upstreams_view(state, rt) else {
            continue;
        };
        let counts = state.activity.source_counts(rt.as_str());
        if rt == RegistryType::Raw {
            // Raw has no upstream sources: every artifact is served by the built-in local source.
            let count = counts.get("local").copied().unwrap_or(0);
            stats.push(RegistrySourceStats {
                rt,
                total: count,
                groups: vec![StatGroup {
                    repository: None,
                    rows: vec![StatRow {
                        name: "local".to_string(),
                        local: true,
                        count,
                        percent: if count == 0 { 0.0 } else { 100.0 },
                    }],
                }],
            });
            continue;
        }
        if !view.supported {
            continue;
        }
        let mut groups: Vec<StatGroup> = Vec::new();
        if !view.groups.is_empty() {
            for group in &view.groups {
                let rows: Vec<StatRow> = group
                    .entries
                    .iter()
                    .map(|entry| StatRow {
                        name: entry.name.clone(),
                        local: false,
                        count: counts.get(&entry.name).copied().unwrap_or(0),
                        percent: entry.share_percent,
                    })
                    .collect();
                if !rows.is_empty() {
                    groups.push(StatGroup {
                        repository: group.name.clone(),
                        rows,
                    });
                }
            }
        } else if rt == RegistryType::Docker {
            let mut keys: Vec<Option<String>> = Vec::new();
            for source in &view.sources {
                let key = docker_prefix(source);
                if !keys.contains(&key) {
                    keys.push(key);
                }
            }
            for key in keys {
                let rows: Vec<StatRow> = view
                    .sources
                    .iter()
                    .filter(|source| docker_prefix(source) == key)
                    .map(|source| StatRow {
                        name: source.name.clone(),
                        local: source.local,
                        count: counts.get(&source.name).copied().unwrap_or(0),
                        percent: source.share_percent,
                    })
                    .collect();
                if !rows.is_empty() {
                    groups.push(StatGroup {
                        repository: key,
                        rows,
                    });
                }
            }
        } else if !view.sources.is_empty() {
            let rows: Vec<StatRow> = view
                .sources
                .iter()
                .map(|source| StatRow {
                    name: source.name.clone(),
                    local: source.local,
                    count: counts.get(&source.name).copied().unwrap_or(0),
                    percent: source.share_percent,
                })
                .collect();
            groups.push(StatGroup {
                repository: None,
                rows,
            });
        }
        if groups.is_empty() {
            continue;
        }
        let total = groups
            .iter()
            .flat_map(|group| group.rows.iter())
            .map(|row| row.count)
            .sum();
        stats.push(RegistrySourceStats { rt, total, groups });
    }
    stats
}

fn render_group(group: &StatGroup, t: &Translations) -> String {
    let heading = match &group.repository {
        Some(repository) => format!(
            r##"<h3 class="mb-2 text-sm font-semibold text-slate-300">{}</h3>"##,
            html_escape(repository)
        ),
        None => String::new(),
    };
    let mut rows = String::new();
    for row in &group.rows {
        let local_badge = if row.local {
            format!(
                r##"<span class="ml-2 px-1.5 py-0.5 text-[10px] leading-none font-medium rounded border text-cyan-400 bg-cyan-900/30 border-cyan-800">{}</span>"##,
                html_escape(t.upstream_local)
            )
        } else {
            String::new()
        };
        let percent = row.percent.clamp(0.0, 100.0);
        let _ = write!(
            rows,
            r##"<tr class="border-b border-slate-700/50">
                <td class="px-3 py-2"><span class="text-sm font-semibold text-slate-200">{name}</span>{local_badge}</td>
                <td class="px-3 py-2 text-right font-mono text-xs text-slate-300">{count}</td>
                <td class="px-3 py-2" style="width:45%"><div class="flex items-center gap-2"><div class="flex-1 rounded-full bg-slate-700 overflow-hidden" style="height:6px"><div class="rounded-full bg-blue-600" style="width:{percent:.1}%;height:6px"></div></div><span class="shrink-0 text-right font-mono text-xs text-slate-300" style="min-width:3.5rem">{percent:.1}%</span></div></td>
            </tr>"##,
            name = html_escape(&row.name),
            local_badge = local_badge,
            count = row.count,
            percent = percent,
        );
    }
    format!(
        r##"{heading}<div class="overflow-hidden rounded-lg border border-slate-700 mb-4">
            <table class="w-full">
                <thead>
                    <tr class="border-b border-slate-700 text-left text-xs uppercase text-slate-500">
                        <th class="px-3 py-2">{source}</th>
                        <th class="px-3 py-2 text-right">{events}</th>
                        <th class="px-3 py-2">{share}</th>
                    </tr>
                </thead>
                <tbody>{rows}</tbody>
            </table>
        </div>"##,
        heading = heading,
        source = html_escape(t.upstream_name),
        events = html_escape(t.stats_events),
        share = html_escape(t.stats_share),
        rows = rows,
    )
}

pub(crate) fn render_stats_page(state: &AppState, lang: Lang) -> String {
    let t = get_translations(lang);
    let stats = collect(state);
    let mut content = String::new();
    let _ = write!(
        content,
        r##"<div class="mb-6">
            <h1 class="text-2xl font-bold text-slate-200 mb-1">{}</h1>
            <p class="text-slate-400">{}</p>
        </div>"##,
        html_escape(t.stats_title),
        html_escape(t.stats_subtitle)
    );
    if stats.is_empty() {
        let _ = write!(
            content,
            r##"<div class="bg-[#1e293b] rounded-lg border border-slate-700 p-8 text-center text-slate-500">{}</div>"##,
            html_escape(t.stats_none)
        );
    }
    for registry in &stats {
        let name = registry.rt.as_str();
        let title = get_registry_title(name);
        let icon = get_registry_icon(name);
        let _ = write!(
            content,
            "{}",
            render_registry_card(registry, t, title, icon)
        );
    }
    layout_dark(
        t.stats_title,
        &content,
        Some("stats"),
        "",
        lang,
        state.auth.is_some(),
    )
}

fn render_registry_card(
    registry: &RegistrySourceStats,
    t: &Translations,
    title: &str,
    icon: &str,
) -> String {
    let mut groups = String::new();
    for group in &registry.groups {
        if group.repository.is_none() && registry.rt == RegistryType::Docker {
            let _ = write!(
                groups,
                r##"<h3 class="mb-2 text-sm font-semibold text-slate-300">{}</h3>"##,
                html_escape(t.upstream_docker_default_title)
            );
        }
        groups.push_str(&render_group(group, t));
    }
    format!(
        r##"<section class="bg-[#1e293b] rounded-lg border border-slate-700 p-4 md:p-6 mb-6">
            <div class="mb-4 flex flex-wrap items-center justify-between gap-2">
                <div class="flex items-center gap-2">
                    <svg class="w-5 h-5 text-slate-300" fill="currentColor" viewBox="0 0 24 24">{icon}</svg>
                    <h2 class="text-lg font-semibold text-slate-200">{title}</h2>
                </div>
                <span class="text-sm text-slate-400">{total} {events}</span>
            </div>
            {groups}
        </section>"##,
        icon = icon,
        title = html_escape(title),
        total = registry.total,
        events = html_escape(t.stats_events),
        groups = groups,
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use crate::activity_log::{ActionType, ActivityEntry};
    use crate::config::{Config, DockerUpstream, Proxy, ProxyEntry, RepoProxy, RepoProxyEntry};
    use crate::registry_type::RegistryType;
    use crate::test_helpers::{
        body_bytes, create_test_context_with_anonymous_read_and_config,
        create_test_context_with_config, send, TestContext,
    };
    use axum::http::{Method, StatusCode};

    fn configure(c: &mut Config) {
        c.server.dashboard_show_upstreams = true;
        c.cargo.enabled = true;
        c.cargo.proxies = vec![
            ProxyEntry::Full(Proxy {
                url: "https://fast.example".into(),
                name: Some("fast".into()),
                ..Default::default()
            }),
            ProxyEntry::Full(Proxy {
                url: "https://slow.example".into(),
                name: Some("slow".into()),
                ..Default::default()
            }),
        ];
        c.deb.enabled = true;
        c.deb.proxies.insert(
            "debian".into(),
            RepoProxyEntry::Simple("https://deb-one.example/debian".into()),
        );
        c.deb.proxies.insert(
            "ubuntu".into(),
            RepoProxyEntry::Multiple(vec![
                RepoProxyEntry::Full(RepoProxy {
                    url: "https://ubuntu-one.example/ubuntu".into(),
                    name: Some("u-one".into()),
                    ..Default::default()
                }),
                RepoProxyEntry::Full(RepoProxy {
                    url: "https://ubuntu-two.example/ubuntu".into(),
                    name: Some("u-two".into()),
                    ..Default::default()
                }),
            ]),
        );
        c.docker.enabled = true;
        c.docker.upstreams = vec![
            DockerUpstream {
                url: "https://hub-fast.example".into(),
                name: Some("hub-fast".into()),
                ..Default::default()
            },
            DockerUpstream {
                url: "https://hub-slow.example".into(),
                name: Some("hub-slow".into()),
                ..Default::default()
            },
            DockerUpstream {
                url: "https://ghcr-fast.example".into(),
                name: Some("ghcr-fast".into()),
                prefix: Some("ghcr".into()),
                ..Default::default()
            },
        ];
    }

    fn push(
        ctx: &TestContext,
        action: ActionType,
        artifact: &str,
        rt: RegistryType,
        kind: &str,
        source_name: &str,
    ) {
        ctx.state.activity.push(ActivityEntry::new(
            action,
            artifact.to_string(),
            rt,
            kind,
            source_name,
        ));
    }

    async fn get(ctx: &TestContext, uri: &str, auth: Option<&str>) -> (StatusCode, String) {
        let resp = match auth {
            Some(value) => {
                crate::test_helpers::send_with_headers(
                    &ctx.app,
                    Method::GET,
                    uri,
                    vec![("authorization", value)],
                    "",
                )
                .await
            }
            None => send(&ctx.app, Method::GET, uri, "").await,
        };
        let status = resp.status();
        (
            status,
            String::from_utf8_lossy(&body_bytes(resp).await).into_owned(),
        )
    }

    fn seed(ctx: &TestContext) {
        // Cargo: 2 fast, 1 slow, 1 local -> 50.0%, 25.0%, 25.0%.
        for i in 0..2 {
            push(
                ctx,
                ActionType::ProxyFetch,
                &format!("fast/crate-{i}"),
                RegistryType::Cargo,
                "PROXY",
                "fast",
            );
        }
        push(
            ctx,
            ActionType::ProxyFetch,
            "slow/crate",
            RegistryType::Cargo,
            "PROXY",
            "slow",
        );
        push(
            ctx,
            ActionType::Push,
            "local/crate",
            RegistryType::Cargo,
            "LOCAL",
            "local",
        );
        // Debian: debian 3 deb-one; ubuntu 1 u-one + 3 u-two -> 25.0% / 75.0%.
        for i in 0..3 {
            push(
                ctx,
                ActionType::ProxyFetch,
                &format!("debian/pkg-{i}"),
                RegistryType::Deb,
                "PROXY",
                "deb-one.example",
            );
        }
        push(
            ctx,
            ActionType::ProxyFetch,
            "ubuntu/pkg-a",
            RegistryType::Deb,
            "PROXY",
            "u-one",
        );
        for i in 0..3 {
            push(
                ctx,
                ActionType::ProxyFetch,
                &format!("ubuntu/pkg-b{i}"),
                RegistryType::Deb,
                "PROXY",
                "u-two",
            );
        }
        // Docker: default repo 1 hub-fast + 3 hub-slow -> 25.0% / 75.0%; ghcr 2 ghcr-fast.
        push(
            ctx,
            ActionType::ProxyFetch,
            "hub-fast/app",
            RegistryType::Docker,
            "PROXY",
            "hub-fast",
        );
        for i in 0..3 {
            push(
                ctx,
                ActionType::ProxyFetch,
                &format!("hub-slow/app{i}"),
                RegistryType::Docker,
                "PROXY",
                "hub-slow",
            );
        }
        for i in 0..2 {
            push(
                ctx,
                ActionType::ProxyFetch,
                &format!("ghcr-fast/app{i}"),
                RegistryType::Docker,
                "PROXY",
                "ghcr-fast",
            );
        }
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn stats_page_lists_source_shares_per_registry_and_repository() {
        let _lock = crate::test_env::env_lock();
        let ctx = create_test_context_with_config(configure);
        seed(&ctx);
        let (status, html) = get(&ctx, "/ui/stats?lang=en", None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("Source statistics"), "page title");
        assert!(
            html.contains(r#"href="/ui/stats""#),
            "sidebar links to statistics"
        );
        // PyPI: one table with every source, including local.
        assert!(html.contains(">fast<"), "cargo source fast");
        assert!(html.contains("50.0%"), "fast share 2/4");
        assert!(html.contains("25.0%"), "slow and local share 1/4");
        assert!(html.contains(">slow<"), "cargo source slow");
        // Debian: repository groups with their own shares.
        assert!(html.contains(">debian<"), "debian repository heading");
        assert!(html.contains(">ubuntu<"), "ubuntu repository heading");
        assert!(html.contains(">deb-one.example<"));
        assert!(html.contains("100.0%"), "debian single source share");
        assert!(html.contains(">u-one<"));
        assert!(html.contains(">u-two<"));
        assert!(html.contains("75.0%"), "ubuntu u-two share 3/4");
        // Docker: default repository under Docker Hub and the ghcr prefix repository.
        assert!(
            html.contains(">Docker Hub<"),
            "docker default repository heading"
        );
        assert!(html.contains(">ghcr<"), "docker prefix repository heading");
        assert!(html.contains(">hub-fast<"));
        assert!(html.contains(">hub-slow<"));
        assert!(html.contains(">ghcr-fast<"));
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn dashboard_mount_points_show_each_sources_share() {
        let _lock = crate::test_env::env_lock();
        let ctx = create_test_context_with_config(configure);
        seed(&ctx);
        // JSON: every mount point carries each source's share in config order.
        let (status, json) = get(&ctx, "/api/ui/dashboard", None).await;
        assert_eq!(status, StatusCode::OK);
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        let mounts = value["mount_points"].as_array().unwrap();
        let mount = |name: &str| mounts.iter().find(|m| m["registry"] == name).unwrap();
        let cargo = mount("Cargo");
        assert_eq!(
            cargo["proxy_upstreams"],
            serde_json::json!(["https://fast.example", "https://slow.example"])
        );
        assert_eq!(
            cargo["proxy_upstream_shares"],
            serde_json::json!([50.0, 25.0])
        );
        let deb = mount("Debian");
        let deb_repos = deb["repositories"].as_array().unwrap();
        let debian = deb_repos.iter().find(|r| r["name"] == "debian").unwrap();
        assert_eq!(debian["proxy_upstream_shares"], serde_json::json!([100.0]));
        let ubuntu = deb_repos.iter().find(|r| r["name"] == "ubuntu").unwrap();
        assert_eq!(
            ubuntu["proxy_upstream_shares"],
            serde_json::json!([25.0, 75.0])
        );
        let docker = mount("Docker");
        let docker_repos = docker["repositories"].as_array().unwrap();
        let hub = docker_repos
            .iter()
            .find(|r| r["name"] == "Docker Hub")
            .unwrap();
        assert_eq!(
            hub["proxy_upstream_shares"],
            serde_json::json!([25.0, 75.0])
        );
        let ghcr = docker_repos.iter().find(|r| r["name"] == "ghcr").unwrap();
        assert_eq!(ghcr["proxy_upstream_shares"], serde_json::json!([100.0]));

        // The dashboard's mount points table shows the shares in their own column, aligned
        // line by line with the sources column.
        let (status, html) = get(&ctx, "/ui/?lang=en", None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains(r#"<th class="px-4 py-2">Share</th>"#));
        for expected in [
            r#"<div class="whitespace-nowrap">https://fast.example</div><div class="whitespace-nowrap">https://slow.example</div>"#,
            r#"<div class="whitespace-nowrap">50.0%</div><div class="whitespace-nowrap">25.0%</div>"#,
            r#"<div class="whitespace-nowrap">https://deb-one.example/debian</div>"#,
            r#"<div class="whitespace-nowrap">https://ubuntu-one.example/ubuntu</div><div class="whitespace-nowrap">https://ubuntu-two.example/ubuntu</div>"#,
            r#"<div class="whitespace-nowrap">25.0%</div><div class="whitespace-nowrap">75.0%</div>"#,
            r#"<div class="whitespace-nowrap">https://hub-fast.example</div><div class="whitespace-nowrap">https://hub-slow.example</div>"#,
            r#"<div class="whitespace-nowrap">https://ghcr-fast.example</div>"#,
            r#"<div class="whitespace-nowrap">100.0%</div>"#,
        ] {
            assert!(html.contains(expected), "mount table missing {expected}");
        }
        assert!(
            !html.contains("https://fast.example <span"),
            "no inline share after the upstream address"
        );

        // The registry pages' source configuration panels do not carry the share.
        let (status, cargo) = get(&ctx, "/ui/cargo?lang=en", None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            cargo.contains(r#"data-source-name="fast""#),
            "fast source row"
        );
        assert!(!cargo.contains(">50.0%<"), "no share in the cargo panel");
        let (status, fragment) = get(&ctx, "/api/ui/upstreams/cargo?lang=en", None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            !fragment.contains(">50.0%<"),
            "no share in the htmx fragment"
        );
        let (status, deb) = get(&ctx, "/ui/deb?lang=en", None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(deb.contains(r#"data-repo-name="debian""#));
        assert!(deb.contains(r#"data-repo-name="ubuntu""#));
        assert!(!deb.contains(">100.0%<"), "no share in the deb panel");
        let (status, docker) = get(&ctx, "/ui/docker?lang=en", None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(docker.contains(r#"data-source-name="hub-fast""#));
        assert!(docker.contains(r#"data-source-name="ghcr-fast""#));
        assert!(!docker.contains(">100.0%<"), "no share in the docker panel");
    }

    #[tokio::test]
    async fn dashboard_activity_shows_the_artifact_source_name_and_stacks_tables() {
        let ctx = create_test_context_with_config(configure);
        seed(&ctx);
        let (status, html) = get(&ctx, "/ui/?lang=en", None).await;
        assert_eq!(status, StatusCode::OK);
        // Mount points and recent activity are stacked, not side by side.
        assert!(html.contains(r#"<div class="space-y-6 mb-6">"#));
        assert!(!html.contains("grid-cols-1 lg:grid-cols-2 gap-6 mb-6"));
        // Recent activity has a Source name column with the artifact's source.
        assert!(html.contains("Source name"), "activity column header");
        assert!(html.contains(">fast<"), "activity source name fast");
        assert!(
            html.contains(">ghcr-fast<"),
            "activity source name ghcr-fast"
        );
        assert!(html.contains(">local<"), "activity source name local");
        // The JSON API carries the same source name.
        let (status, json) = get(&ctx, "/api/ui/dashboard", None).await;
        assert_eq!(status, StatusCode::OK);
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        let activity = value["activity"].as_array().unwrap();
        assert_eq!(activity[0]["source_name"], "ghcr-fast");
        assert_eq!(activity[0]["artifact"], "ghcr-fast/app1");
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn the_statistics_page_needs_an_admin_when_auth_is_enabled() {
        let _lock = crate::test_env::env_lock();
        let ctx =
            create_test_context_with_anonymous_read_and_config(&[("admin", "secret")], configure);
        let (status, _) = get(&ctx, "/ui/stats", None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let token = ctx
            .state
            .tokens
            .as_ref()
            .unwrap()
            .create_token("admin", 30, None, crate::tokens::Role::Admin)
            .unwrap();
        let (status, html) = get(&ctx, "/ui/stats?lang=en", Some(&format!("Bearer {token}"))).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("Source statistics"));
    }
}
