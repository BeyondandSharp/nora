// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Shared version ordering for upstream selection.
//!
//! Every format's versions are compared by the same comparator that format's clients use.
//! [`compare`] returns `None` when either side is not a version the format can parse;
//! [`max`] returns the highest parseable version of a list, or `None` when none parses.

use crate::registry_type::RegistryType;
use std::cmp::Ordering;

/// Compare two versions of `registry`.
///
/// Returns `None` when either side is not a version the format's own parser accepts.
pub(crate) fn compare(registry: RegistryType, a: &str, b: &str) -> Option<Ordering> {
    match registry {
        RegistryType::Docker => cmp_semver(a, b, true),
        RegistryType::Maven => {
            if a.is_empty() || b.is_empty() {
                None
            } else {
                Some(crate::registry::compare_maven_versions(a, b))
            }
        }
        RegistryType::Npm => {
            let a = crate::curation::npm_version_key(a)?;
            let b = crate::curation::npm_version_key(b)?;
            cmp_semver(&a, &b, false)
        }
        RegistryType::Cargo
        | RegistryType::Terraform
        | RegistryType::Ansible
        | RegistryType::Conan => cmp_semver(a, b, false),
        RegistryType::PyPI => cmp_pep440(a, b),
        RegistryType::Go => {
            let a = crate::curation::go_version_key(a)?;
            let b = crate::curation::go_version_key(b)?;
            cmp_semver(&a, &b, true)
        }
        // Raw has no versioned coordinates.
        RegistryType::Raw => None,
        RegistryType::Gems => cmp_gem(a, b),
        RegistryType::Nuget => crate::registry::nuget::nuget_version_order(a, b),
        RegistryType::PubDart => {
            let a = crate::curation::pub_version_key(a)?;
            let b = crate::curation::pub_version_key(b)?;
            Some(cmp_pub(&a, &b))
        }
        RegistryType::Rpm => cmp_rpm_evr(a, b),
        RegistryType::Deb => cmp_deb(a, b),
        RegistryType::Apk => cmp_apk(a, b),
        RegistryType::Openwrt => cmp_openwrt(a, b),
        RegistryType::Cpan => cmp_cpan(a, b),
        RegistryType::Composer => {
            let a = crate::registry::composer::normalize_version(a)?;
            let b = crate::registry::composer::normalize_version(b)?;
            Some(crate::registry::composer::version_order(&a, &b))
        }
        RegistryType::HuggingFace => cmp_semver(a, b, true),
    }
}

/// The highest parseable version of `versions`, or `None` when none parses.
pub(crate) fn max(registry: RegistryType, versions: &[String]) -> Option<String> {
    let mut best: Option<&str> = None;
    for version in versions {
        if compare(registry, version, version).is_none() {
            continue;
        }
        let replace = match best {
            None => true,
            Some(current) => compare(registry, version, current)
                .is_some_and(|ordering| ordering == Ordering::Greater),
        };
        if replace {
            best = Some(version);
        }
    }
    best.map(str::to_string)
}

/// Compare two repository snapshot generations for a format whose upstreams are ranked by the
/// generation of their index rather than by a package version.
///
/// RPM reads the `revision` of `repodata/repomd.xml`: a decimal timestamp or `<epoch>-<seq>`.
/// Debian reads the `Date` of `InRelease`/`Release`: an RFC 1123 date (`Fri, 10 Jul 2026 12:00:00
/// UTC`) or an ISO 8601 date. Returns `None` when either side is not a generation the format
/// can parse, so an unparseable generation compares equal to every other (written order).
pub(crate) fn compare_repo_generation(
    registry: RegistryType,
    a: &str,
    b: &str,
) -> Option<Ordering> {
    match registry {
        RegistryType::Rpm => cmp_rpm_revision(a, b),
        RegistryType::Deb => cmp_deb_release_date(a, b),
        _ => None,
    }
}

fn normalize_decimal(digits: &str) -> &str {
    let trimmed = digits.trim_start_matches('0');
    if trimmed.is_empty() {
        "0"
    } else {
        trimmed
    }
}

/// An RPM revision: a decimal timestamp, or `<epoch>-<seq>` of decimal numbers.
fn rpm_revision_parts(value: &str) -> Option<(&str, &str)> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    match value.split_once('-') {
        Some((epoch, seq)) if all_digits(epoch) && all_digits(seq) => {
            Some((normalize_decimal(epoch), normalize_decimal(seq)))
        }
        Some(_) => None,
        None if all_digits(value) => Some((normalize_decimal(value), "0")),
        None => None,
    }
}

fn cmp_rpm_revision(a: &str, b: &str) -> Option<Ordering> {
    let (a_epoch, a_seq) = rpm_revision_parts(a)?;
    let (b_epoch, b_seq) = rpm_revision_parts(b)?;
    Some(cmp_digits(a_epoch, b_epoch).then_with(|| cmp_digits(a_seq, b_seq)))
}

/// The unix time of a Debian `Release` `Date`: RFC 1123 (with `UTC` or `GMT`) or ISO 8601.
fn deb_release_date_unix(value: &str) -> Option<i64> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    if let Some(unix) = crate::datetime::parse_iso8601_to_unix(value) {
        return Some(unix);
    }
    // RFC 1123 spells the zone `UTC` on apt Release files; the RFC 2822 reader knows `GMT`.
    let rfc2822 = if value.len() >= 3
        && value.as_bytes()[value.len() - 3..].eq_ignore_ascii_case(b"UTC".as_slice())
    {
        format!("{}GMT", &value[..value.len() - 3])
    } else {
        value.to_string()
    };
    crate::datetime::parse_rfc2822_to_unix_no_leap(&rfc2822)
}

fn cmp_deb_release_date(a: &str, b: &str) -> Option<Ordering> {
    let a = deb_release_date_unix(a)?;
    let b = deb_release_date_unix(b)?;
    Some(a.cmp(&b))
}

/// Compare two decimal number strings by value (leading zeros ignored).
fn cmp_digits(a: &str, b: &str) -> Ordering {
    let a = a.trim_start_matches('0');
    let b = b.trim_start_matches('0');
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn all_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

// ============================================================================
// Strict semantic versioning (npm, cargo, terraform, ansible, conan, docker, hf)
// ============================================================================

struct Semver<'a> {
    major: &'a str,
    minor: &'a str,
    patch: &'a str,
    pre: Vec<&'a str>,
}

fn strict_number(s: &str) -> bool {
    all_digits(s) && (s == "0" || !s.starts_with('0'))
}

fn valid_build(build: &str) -> bool {
    !build.is_empty()
        && build
            .split('.')
            .all(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

fn parse_semver(input: &str, allow_leading_v: bool) -> Option<Semver<'_>> {
    let text = if allow_leading_v {
        input.strip_prefix('v').unwrap_or(input)
    } else {
        input
    };
    if text.is_empty() || text != text.trim() {
        return None;
    }
    let core_pre = match text.split_once('+') {
        Some((left, build)) => {
            if !valid_build(build) {
                return None;
            }
            left
        }
        None => text,
    };
    let (core, pre_raw) = match core_pre.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (core_pre, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?;
    let minor = parts.next()?;
    let patch = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if !strict_number(major) || !strict_number(minor) || !strict_number(patch) {
        return None;
    }
    let mut pre = Vec::new();
    if let Some(raw) = pre_raw {
        if raw.is_empty() {
            return None;
        }
        for id in raw.split('.') {
            if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return None;
            }
            if all_digits(id) && !strict_number(id) {
                return None;
            }
            pre.push(id);
        }
    }
    Some(Semver {
        major,
        minor,
        patch,
        pre,
    })
}

fn cmp_pre(a: &[&str], b: &[&str]) -> Ordering {
    match (a.is_empty(), b.is_empty()) {
        (true, true) => return Ordering::Equal,
        (true, false) => return Ordering::Greater,
        (false, true) => return Ordering::Less,
        (false, false) => {}
    }
    for (x, y) in a.iter().zip(b.iter()) {
        let ord = match (all_digits(x), all_digits(y)) {
            (true, true) => cmp_digits(x, y),
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => x.cmp(y),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

fn cmp_semver_parts(a: &Semver<'_>, b: &Semver<'_>) -> Ordering {
    cmp_digits(a.major, b.major)
        .then_with(|| cmp_digits(a.minor, b.minor))
        .then_with(|| cmp_digits(a.patch, b.patch))
        .then_with(|| cmp_pre(&a.pre, &b.pre))
}

fn cmp_semver(a: &str, b: &str, allow_leading_v: bool) -> Option<Ordering> {
    let a = parse_semver(a, allow_leading_v)?;
    let b = parse_semver(b, allow_leading_v)?;
    Some(cmp_semver_parts(&a, &b))
}

// ============================================================================
// pub_semver (Dart pub): compareTo includes build metadata
// ============================================================================

fn pub_parts(s: &str) -> (Vec<&str>, Vec<&str>, Vec<&str>) {
    let (rest, build) = match s.split_once('+') {
        Some((rest, build)) if !build.is_empty() => (rest, build.split('.').collect()),
        Some((rest, _)) => (rest, Vec::new()),
        None => (s, Vec::new()),
    };
    let (core, pre) = match rest.split_once('-') {
        Some((core, pre)) if !pre.is_empty() => (core, pre.split('.').collect()),
        Some((core, _)) => (core, Vec::new()),
        None => (rest, Vec::new()),
    };
    (core.split('.').collect(), pre, build)
}

fn cmp_pub_list(a: &[&str], b: &[&str]) -> Ordering {
    for i in 0..a.len().max(b.len()) {
        match (a.get(i), b.get(i)) {
            (None, None) => break,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) => {
                let x = *x;
                let y = *y;
                let ord = match (x.parse::<i64>().is_ok(), y.parse::<i64>().is_ok()) {
                    (true, true) => cmp_digits(x, y),
                    // Numbers come before strings.
                    (true, false) => Ordering::Less,
                    (false, true) => Ordering::Greater,
                    (false, false) => x.cmp(y),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
    Ordering::Equal
}

fn cmp_pub_opt_parts(a: &[&str], b: &[&str]) -> Ordering {
    match (a.is_empty(), b.is_empty()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => cmp_pub_list(a, b),
    }
}

fn cmp_pub(a: &str, b: &str) -> Ordering {
    let (ac, ap, ab) = pub_parts(a);
    let (bc, bp, bb) = pub_parts(b);
    for i in 0..ac.len().max(bc.len()) {
        let x = ac.get(i).copied().map_or("0", |s| s);
        let y = bc.get(i).copied().map_or("0", |s| s);
        let ord = cmp_digits(x, y);
        if ord != Ordering::Equal {
            return ord;
        }
    }
    // Pre-releases come before no pre-release; builds come after no build.
    match (ap.is_empty(), bp.is_empty()) {
        (true, false) => return Ordering::Greater,
        (false, true) => return Ordering::Less,
        _ => {}
    }
    let pre = match (ap.is_empty(), bp.is_empty()) {
        (true, true) => Ordering::Equal,
        (false, false) => cmp_pub_list(&ap, &bp),
        _ => Ordering::Equal,
    };
    pre.then_with(|| cmp_pub_opt_parts(&ab, &bb))
}

// ============================================================================
// PEP 440 (PyPI)
// ============================================================================

#[derive(Debug)]
struct Pep440Version {
    epoch: String,
    release: Vec<String>,
    pre: Option<(&'static str, String)>,
    post: Option<String>,
    dev: Option<String>,
    local: Vec<String>,
}

fn pep440_number(digits: &str) -> String {
    let trimmed = digits.trim_start_matches('0');
    if trimmed.is_empty() {
        "0".to_string()
    } else {
        trimmed.to_string()
    }
}

fn pep440_digits(s: &str) -> usize {
    s.bytes().take_while(u8::is_ascii_digit).count()
}

fn pep440_separator(s: &str) -> usize {
    usize::from(s.starts_with(['-', '_', '.']))
}

fn pep440_label_number(after_label: &str) -> (String, &str) {
    let after = &after_label[pep440_separator(after_label)..];
    let n = pep440_digits(after);
    if n > 0 {
        (pep440_number(&after[..n]), &after[n..])
    } else {
        ("0".to_string(), after)
    }
}

fn pep440_parse(version: &str) -> Option<Pep440Version> {
    let lower = version.trim().to_ascii_lowercase();
    let mut rest = lower.strip_prefix('v').unwrap_or(&lower);
    let mut epoch = "0".to_string();
    let n = pep440_digits(rest);
    if n > 0 && rest[n..].starts_with('!') {
        epoch = pep440_number(&rest[..n]);
        rest = &rest[n + 1..];
    }
    let mut release = Vec::new();
    loop {
        let n = pep440_digits(rest);
        if n == 0 {
            return None;
        }
        release.push(pep440_number(&rest[..n]));
        rest = &rest[n..];
        match rest.strip_prefix('.').filter(|r| pep440_digits(r) > 0) {
            Some(r) => rest = r,
            None => break,
        }
    }
    let mut pre = None;
    let s = &rest[pep440_separator(rest)..];
    const PRE: [(&str, &str); 8] = [
        ("alpha", "a"),
        ("beta", "b"),
        ("preview", "rc"),
        ("pre", "rc"),
        ("rc", "rc"),
        ("a", "a"),
        ("b", "b"),
        ("c", "rc"),
    ];
    if let Some((label, normal)) = PRE.iter().find(|(label, _)| s.starts_with(label)) {
        let (n, after) = pep440_label_number(&s[label.len()..]);
        pre = Some((*normal, n));
        rest = after;
    }
    let mut post = None;
    if let Some(r) = rest.strip_prefix('-').filter(|r| pep440_digits(r) > 0) {
        let n = pep440_digits(r);
        post = Some(pep440_number(&r[..n]));
        rest = &r[n..];
    } else {
        let s = &rest[pep440_separator(rest)..];
        if let Some(label) = ["post", "rev", "r"]
            .iter()
            .find(|label| s.starts_with(**label))
        {
            let (n, after) = pep440_label_number(&s[label.len()..]);
            post = Some(n);
            rest = after;
        }
    }
    let mut dev = None;
    let s = &rest[pep440_separator(rest)..];
    if let Some(after_label) = s.strip_prefix("dev") {
        let (n, after) = pep440_label_number(after_label);
        dev = Some(n);
        rest = after;
    }
    let mut local = Vec::new();
    if let Some(segments) = rest.strip_prefix('+') {
        for segment in segments.split(['-', '_', '.']) {
            if segment.is_empty() || !segment.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return None;
            }
            local.push(if segment.bytes().all(|b| b.is_ascii_digit()) {
                pep440_number(segment)
            } else {
                segment.to_string()
            });
        }
        rest = "";
    }
    rest.is_empty().then_some(Pep440Version {
        epoch,
        release,
        pre,
        post,
        dev,
        local,
    })
}

fn cmp_pep440(a: &str, b: &str) -> Option<Ordering> {
    let a = pep440_parse(a)?;
    let b = pep440_parse(b)?;
    Some(cmp_pep440_parsed(&a, &b))
}

fn pep440_pre_level(v: &Pep440Version) -> (i8, u8, &str) {
    if let Some((label, number)) = &v.pre {
        let rank = match *label {
            "a" => 0,
            "b" => 1,
            "rc" => 2,
            _ => 3,
        };
        (0, rank, number.as_str())
    } else if v.post.is_none() && v.dev.is_some() {
        (-1, 0, "")
    } else {
        (1, 0, "")
    }
}

fn cmp_pep440_parsed(a: &Pep440Version, b: &Pep440Version) -> Ordering {
    let (ar, al, an) = pep440_pre_level(a);
    let (br, bl, bn) = pep440_pre_level(b);
    let pre = ar
        .cmp(&br)
        .then_with(|| al.cmp(&bl))
        .then_with(|| cmp_digits(an, bn));
    let post = match (&a.post, &b.post) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(x), Some(y)) => cmp_digits(x, y),
    };
    let dev = match (&a.dev, &b.dev) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(x), Some(y)) => cmp_digits(x, y),
    };
    cmp_digits(&a.epoch, &b.epoch)
        .then_with(|| {
            for i in 0..a.release.len().max(b.release.len()) {
                let x = a.release.get(i).map_or("0", String::as_str);
                let y = b.release.get(i).map_or("0", String::as_str);
                let ord = cmp_digits(x, y);
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            Ordering::Equal
        })
        .then_with(|| pre)
        .then_with(|| post)
        .then_with(|| dev)
        .then_with(|| cmp_pep440_local(&a.local, &b.local))
}

fn cmp_pep440_local(a: &[String], b: &[String]) -> Ordering {
    match (a.is_empty(), b.is_empty()) {
        (true, true) => return Ordering::Equal,
        (true, false) => return Ordering::Less,
        (false, true) => return Ordering::Greater,
        (false, false) => {}
    }
    for i in 0..a.len().max(b.len()) {
        match (a.get(i), b.get(i)) {
            (None, None) => break,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) => {
                let ord = match (all_digits(x), all_digits(y)) {
                    (true, true) => cmp_digits(x, y),
                    // Numeric local segments sort after alphanumeric ones.
                    (true, false) => Ordering::Greater,
                    (false, true) => Ordering::Less,
                    (false, false) => x.cmp(y),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
    Ordering::Equal
}

// ============================================================================
// Gem::Version (gems)
// ============================================================================

#[derive(Clone, Copy)]
enum GemToken<'a> {
    Num(&'a str),
    Text(&'a str),
}

fn gem_scan<'a>(piece: &'a str, out: &mut Vec<GemToken<'a>>) {
    let bytes = piece.as_bytes();
    let mut start = 0;
    let mut digit = bytes[0].is_ascii_digit();
    for i in 1..bytes.len() {
        let now = bytes[i].is_ascii_digit();
        if now != digit {
            let token = &piece[start..i];
            out.push(if digit {
                GemToken::Num(token)
            } else {
                GemToken::Text(token)
            });
            start = i;
            digit = now;
        }
    }
    let token = &piece[start..];
    out.push(if digit {
        GemToken::Num(token)
    } else {
        GemToken::Text(token)
    });
}

fn parse_gem_version(input: &str) -> Option<Vec<GemToken<'_>>> {
    let text = input.trim();
    if text.is_empty() {
        return None;
    }
    let mut tokens = Vec::new();
    for (dot_index, segment) in text.split('.').enumerate() {
        if segment.is_empty() {
            return None;
        }
        let pieces: Vec<&str> = segment.split('-').collect();
        for (piece_index, piece) in pieces.iter().enumerate() {
            let piece = *piece;
            if piece.is_empty() || !piece.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return None;
            }
            if dot_index == 0 && piece_index == 0 && !piece.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            gem_scan(piece, &mut tokens);
            if piece_index + 1 < pieces.len() {
                tokens.push(GemToken::Text("pre"));
            }
        }
    }
    while matches!(tokens.last(), Some(GemToken::Num(n)) if n.bytes().all(|b| b == b'0')) {
        tokens.pop();
    }
    Some(tokens)
}

fn cmp_gem_token(a: GemToken<'_>, b: GemToken<'_>) -> Ordering {
    match (a, b) {
        (GemToken::Num(x), GemToken::Num(y)) => cmp_digits(x, y),
        (GemToken::Text(x), GemToken::Text(y)) => x.cmp(y),
        // A string segment sorts before a numeric one.
        (GemToken::Text(_), GemToken::Num(_)) => Ordering::Less,
        (GemToken::Num(_), GemToken::Text(_)) => Ordering::Greater,
    }
}

fn cmp_gem(a: &str, b: &str) -> Option<Ordering> {
    let a = parse_gem_version(a)?;
    let b = parse_gem_version(b)?;
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(GemToken::Num("0"));
        let y = b.get(i).copied().unwrap_or(GemToken::Num("0"));
        let ord = cmp_gem_token(x, y);
        if ord != Ordering::Equal {
            return Some(ord);
        }
    }
    Some(Ordering::Equal)
}

// ============================================================================
// RPM EVR (rpmvercmp)
// ============================================================================

fn rpmvercmp(a: &str, b: &str) -> Ordering {
    let a = a.as_bytes();
    let b = b.as_bytes();
    let (mut i, mut j) = (0usize, 0usize);
    loop {
        while i < a.len() && !a[i].is_ascii_alphanumeric() && a[i] != b'~' && a[i] != b'^' {
            i += 1;
        }
        while j < b.len() && !b[j].is_ascii_alphanumeric() && b[j] != b'~' && b[j] != b'^' {
            j += 1;
        }
        let a_tilde = i < a.len() && a[i] == b'~';
        let b_tilde = j < b.len() && b[j] == b'~';
        if a_tilde || b_tilde {
            if a_tilde != b_tilde {
                return if a_tilde {
                    Ordering::Less
                } else {
                    Ordering::Greater
                };
            }
            i += 1;
            j += 1;
            continue;
        }
        let a_caret = i < a.len() && a[i] == b'^';
        let b_caret = j < b.len() && b[j] == b'^';
        if a_caret || b_caret {
            if i >= a.len() {
                return Ordering::Less;
            }
            if j >= b.len() {
                return Ordering::Greater;
            }
            if a_caret != b_caret {
                return if a_caret {
                    Ordering::Less
                } else {
                    Ordering::Greater
                };
            }
            i += 1;
            j += 1;
            continue;
        }
        if i >= a.len() || j >= b.len() {
            break;
        }
        if a[i].is_ascii_digit() {
            if !b[j].is_ascii_digit() {
                return Ordering::Greater;
            }
            let a_start = i;
            while i < a.len() && a[i].is_ascii_digit() {
                i += 1;
            }
            let b_start = j;
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
            let a_num = std::str::from_utf8(&a[a_start..i]).unwrap_or("");
            let b_num = std::str::from_utf8(&b[b_start..j]).unwrap_or("");
            let ord = cmp_digits(a_num, b_num);
            if ord != Ordering::Equal {
                return ord;
            }
        } else {
            if b[j].is_ascii_digit() {
                return Ordering::Less;
            }
            let a_start = i;
            while i < a.len() && a[i].is_ascii_alphabetic() {
                i += 1;
            }
            let b_start = j;
            while j < b.len() && b[j].is_ascii_alphabetic() {
                j += 1;
            }
            let ord = a[a_start..i].cmp(&b[b_start..j]);
            if ord != Ordering::Equal {
                return ord;
            }
        }
    }
    match (i >= a.len(), j >= b.len()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => Ordering::Equal,
    }
}

fn parse_rpm_evr(value: &str) -> Option<(String, String, String)> {
    if value.is_empty() {
        return None;
    }
    let (epoch, rest) = match value.split_once(':') {
        Some((epoch, rest)) if all_digits(epoch) => (pep440_number(epoch), rest),
        _ => ("0".to_string(), value),
    };
    let (version, release) = match rest.split_once('-') {
        Some((version, release)) => (version, release),
        None => (rest, ""),
    };
    if version.is_empty() {
        return None;
    }
    Some((epoch, version.to_string(), release.to_string()))
}

fn cmp_rpm_evr(a: &str, b: &str) -> Option<Ordering> {
    let (ae, av, ar) = parse_rpm_evr(a)?;
    let (be, bv, br) = parse_rpm_evr(b)?;
    Some(
        cmp_digits(&ae, &be)
            .then_with(|| rpmvercmp(&av, &bv))
            .then_with(|| rpmvercmp(&ar, &br)),
    )
}

// ============================================================================
// Debian versions (dpkg)
// ============================================================================

fn deb_order(c: u8) -> i32 {
    if c == b'~' {
        -1
    } else if c.is_ascii_digit() {
        0
    } else if c.is_ascii_alphabetic() {
        i32::from(c)
    } else {
        i32::from(c) + 256
    }
}

fn verrevcmp(a: &[u8], b: &[u8]) -> Ordering {
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() || j < b.len() {
        while (i < a.len() && !a[i].is_ascii_digit()) || (j < b.len() && !b[j].is_ascii_digit()) {
            let ac = if i < a.len() { deb_order(a[i]) } else { 0 };
            let bc = if j < b.len() { deb_order(b[j]) } else { 0 };
            if ac != bc {
                return ac.cmp(&bc);
            }
            if i < a.len() {
                i += 1;
            }
            if j < b.len() {
                j += 1;
            }
        }
        while i < a.len() && a[i] == b'0' {
            i += 1;
        }
        while j < b.len() && b[j] == b'0' {
            j += 1;
        }
        let mut first_diff = 0i32;
        while i < a.len() && j < b.len() && a[i].is_ascii_digit() && b[j].is_ascii_digit() {
            if first_diff == 0 {
                first_diff = i32::from(a[i]) - i32::from(b[j]);
            }
            i += 1;
            j += 1;
        }
        if i < a.len() && a[i].is_ascii_digit() {
            return Ordering::Greater;
        }
        if j < b.len() && b[j].is_ascii_digit() {
            return Ordering::Less;
        }
        if first_diff != 0 {
            return first_diff.cmp(&0);
        }
    }
    Ordering::Equal
}

struct DebVersion<'a> {
    epoch: &'a str,
    upstream: &'a str,
    revision: &'a str,
}

fn parse_deb_version(value: &str) -> Option<DebVersion<'_>> {
    if value.is_empty() {
        return None;
    }
    let (epoch, rest) = match value.split_once(':') {
        Some((epoch, rest)) if all_digits(epoch) => (epoch, rest),
        _ => ("0", value),
    };
    let (upstream, revision) = match rest.rsplit_once('-') {
        Some((upstream, revision)) => {
            if revision.is_empty() {
                return None;
            }
            (upstream, revision)
        }
        None => (rest, ""),
    };
    if upstream.is_empty() || !upstream.as_bytes()[0].is_ascii_digit() {
        return None;
    }
    if !upstream
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-' | b':' | b'~'))
    {
        return None;
    }
    if !revision
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'~'))
    {
        return None;
    }
    Some(DebVersion {
        epoch,
        upstream,
        revision,
    })
}

fn cmp_deb(a: &str, b: &str) -> Option<Ordering> {
    let a = parse_deb_version(a)?;
    let b = parse_deb_version(b)?;
    Some(
        cmp_digits(a.epoch, b.epoch)
            .then_with(|| verrevcmp(a.upstream.as_bytes(), b.upstream.as_bytes()))
            .then_with(|| verrevcmp(a.revision.as_bytes(), b.revision.as_bytes())),
    )
}

// ============================================================================
// Alpine APK versions
// ============================================================================

/// One token of an Alpine APK upstream version. Ordering at a token position is a total
/// order: negative suffixes (`_alpha`..`_rc`) sort before the end of the version (a
/// pre-release), the end itself sorts as a zero number, then positive numbers, letters, and
/// positive suffixes (`_cvs`..`_p`) sort last.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ApkToken {
    Suffix(i32),
    Number(String),
    Letter(char),
}

struct ApkVersion {
    epoch: String,
    tokens: Vec<ApkToken>,
    revision: String,
}

/// Alpine's version suffixes, lowest to highest around the release: pre-releases sort below
/// the bare version, post-release tags above it.
const APK_SUFFIXES: &[(&str, i32)] = &[
    ("alpha", -4),
    ("beta", -3),
    ("pre", -2),
    ("rc", -1),
    ("cvs", 1),
    ("svn", 2),
    ("git", 3),
    ("hg", 4),
    ("p", 5),
];

fn parse_apk_version(input: &str) -> Option<ApkVersion> {
    let text = input.trim();
    if text.is_empty() || !text.is_ascii() {
        return None;
    }
    let (epoch, rest) = match text.split_once(':') {
        Some((epoch, rest)) => {
            if !all_digits(epoch) || rest.contains(':') {
                return None;
            }
            (epoch, rest)
        }
        None => ("0", text),
    };
    let (upstream, revision) = match rest.split_once('-') {
        Some((upstream, rev)) => {
            if upstream.contains('-') {
                return None;
            }
            let number = rev.strip_prefix('r')?;
            if upstream.is_empty() || !all_digits(number) {
                return None;
            }
            (upstream, number)
        }
        None => (rest, "0"),
    };
    let bytes = upstream.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_digit() {
        return None;
    }
    let mut tokens = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        if byte.is_ascii_digit() {
            let start = at;
            while at < bytes.len() && bytes[at].is_ascii_digit() {
                at += 1;
            }
            tokens.push(ApkToken::Number(upstream[start..at].to_string()));
        } else if byte == b'.' {
            if at == 0
                || at + 1 >= bytes.len()
                || bytes[at + 1] == b'.'
                || bytes[at + 1] == b'_'
                || bytes[at - 1] == b'_'
            {
                return None;
            }
            at += 1;
        } else if byte == b'_' {
            if at == 0 || at + 1 >= bytes.len() || bytes[at - 1] == b'.' {
                return None;
            }
            let rest = &upstream[at + 1..];
            let (name, rank) = APK_SUFFIXES
                .iter()
                .find(|(name, _)| rest.starts_with(name))?;
            let end = at + 1 + name.len();
            if end < bytes.len() && bytes[end].is_ascii_alphabetic() {
                return None;
            }
            tokens.push(ApkToken::Suffix(*rank));
            at = end;
        } else if byte.is_ascii_alphabetic() {
            tokens.push(ApkToken::Letter(byte as char));
            at += 1;
        } else {
            return None;
        }
    }
    Some(ApkVersion {
        epoch: epoch.to_string(),
        tokens,
        revision: revision.to_string(),
    })
}

fn apk_token_class(token: &ApkToken) -> u8 {
    match token {
        ApkToken::Suffix(rank) if *rank < 0 => 0,
        ApkToken::Number(value) if value.bytes().all(|b| b == b'0') => 1,
        ApkToken::Number(_) => 2,
        ApkToken::Letter(_) => 3,
        ApkToken::Suffix(_) => 4,
    }
}

fn cmp_apk_token(a: &ApkToken, b: &ApkToken) -> Ordering {
    let (class_a, class_b) = (apk_token_class(a), apk_token_class(b));
    if class_a != class_b {
        return class_a.cmp(&class_b);
    }
    match (a, b) {
        (ApkToken::Suffix(x), ApkToken::Suffix(y)) => x.cmp(y),
        (ApkToken::Number(x), ApkToken::Number(y)) => cmp_digits(x, y),
        (ApkToken::Letter(x), ApkToken::Letter(y)) => x.cmp(y),
        _ => Ordering::Equal,
    }
}

/// How a token compares with the end of a version (a missing token, class 1).
fn cmp_apk_token_to_missing(token: &ApkToken) -> Ordering {
    match apk_token_class(token) {
        0 => Ordering::Less,
        1 => Ordering::Equal,
        _ => Ordering::Greater,
    }
}

fn cmp_apk_tokens(a: &[ApkToken], b: &[ApkToken]) -> Ordering {
    let mut at = 0;
    loop {
        match (a.get(at), b.get(at)) {
            (None, None) => return Ordering::Equal,
            (Some(x), None) => {
                let ordering = cmp_apk_token_to_missing(x);
                if ordering != Ordering::Equal {
                    return ordering;
                }
            }
            (None, Some(y)) => {
                let ordering = cmp_apk_token_to_missing(y).reverse();
                if ordering != Ordering::Equal {
                    return ordering;
                }
            }
            (Some(x), Some(y)) => {
                let ordering = cmp_apk_token(x, y);
                if ordering != Ordering::Equal {
                    return ordering;
                }
            }
        }
        at += 1;
    }
}

fn cmp_apk(a: &str, b: &str) -> Option<Ordering> {
    let a = parse_apk_version(a)?;
    let b = parse_apk_version(b)?;
    Some(
        cmp_digits(&a.epoch, &b.epoch)
            .then_with(|| cmp_apk_tokens(&a.tokens, &b.tokens))
            .then_with(|| cmp_digits(&a.revision, &b.revision)),
    )
}

/// OpenWrt opkg versions use the Alpine APK grammar (`20230206.0-r2`, `1.12.2-r1`,
/// `3.8.2.5.40-r1`), plus `~` as a separator before a source stamp (`2024.07.14~408c2cc4-r1`).
/// `~` normalizes to `.` (a separator in the APK tokenizer) before the APK comparator runs;
/// anything else the parser rejects returns `None`.
fn cmp_openwrt(a: &str, b: &str) -> Option<Ordering> {
    let a = a.replace('~', ".");
    let b = b.replace('~', ".");
    cmp_apk(&a, &b)
}

// ============================================================================
// CPAN decimal versions
// ============================================================================

fn normalize_num(value: &str) -> String {
    pep440_number(value)
}

fn cpan_components(value: &str) -> Option<Vec<String>> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (has_v, original) = match trimmed.strip_prefix(['v', 'V']) {
        Some(rest) => (true, rest),
        None => (false, trimmed),
    };
    if original.is_empty() {
        return None;
    }
    let mut cleaned = String::with_capacity(original.len());
    if let Some(pos) = original.find('_') {
        let before = &original[..pos];
        let after = &original[pos + 1..];
        if after.contains('_')
            || before.is_empty()
            || after.is_empty()
            || !before.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            || !after.bytes().all(|b| b.is_ascii_digit())
            || before.matches('.').count() == 0
        {
            return None;
        }
        cleaned.push_str(before);
        cleaned.push_str(after);
    } else {
        if !original.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
            return None;
        }
        cleaned.push_str(original);
    }
    if cleaned.is_empty()
        || cleaned.ends_with('.')
        || cleaned.contains("..")
        || !cleaned.as_bytes()[0].is_ascii_digit()
    {
        return None;
    }
    let dotted = has_v || cleaned.matches('.').count() >= 2;
    let mut components = Vec::new();
    if dotted {
        for part in cleaned.split('.') {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            components.push(normalize_num(part));
        }
    } else {
        let (int, frac) = match cleaned.split_once('.') {
            Some((int, frac)) => (int, Some(frac)),
            None => (cleaned.as_str(), None),
        };
        components.push(normalize_num(int));
        if let Some(frac) = frac {
            if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            for chunk in frac.as_bytes().chunks(3) {
                let mut part = std::str::from_utf8(chunk).ok()?.to_string();
                while part.len() < 3 {
                    part.push('0');
                }
                components.push(normalize_num(&part));
            }
        }
    }
    Some(components)
}

fn cmp_cpan(a: &str, b: &str) -> Option<Ordering> {
    let a = cpan_components(a)?;
    let b = cpan_components(b)?;
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).map_or("0", String::as_str);
        let y = b.get(i).map_or("0", String::as_str);
        let ord = cmp_digits(x, y);
        if ord != Ordering::Equal {
            return Some(ord);
        }
    }
    Some(Ordering::Equal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::cmp::Ordering::{Equal, Greater, Less};

    #[test]
    fn table_driven_comparisons() {
        let cases: &[(RegistryType, &str, &str, Option<Ordering>)] = &[
            (RegistryType::Docker, "v1.2.3", "1.2.3", Some(Equal)),
            (RegistryType::Docker, "1.2.3-alpha", "1.2.3", Some(Less)),
            (RegistryType::Docker, "1.2.3+build", "1.2.3", Some(Equal)),
            (
                RegistryType::Docker,
                "1.2.3-alpha.2",
                "1.2.3-alpha.10",
                Some(Less),
            ),
            (RegistryType::Docker, "1.10.0", "1.9.0", Some(Greater)),
            (RegistryType::Docker, "latest", "1.0.0", None),
            (RegistryType::HuggingFace, "v1.0.0", "1.0.0", Some(Equal)),
            (RegistryType::HuggingFace, "deadbeef", "1.0.0", None),
            (RegistryType::Maven, "1.0", "1.0.1", Some(Less)),
            (RegistryType::Maven, "1.0-SNAPSHOT", "1.0", Some(Less)),
            (RegistryType::Maven, "1.10", "1.9", Some(Greater)),
            (RegistryType::Maven, "", "1.0", None),
            (RegistryType::Npm, "v1.3.0", "1.3.0", Some(Equal)),
            (RegistryType::Npm, "=1.3.0", "1.3.0", Some(Equal)),
            (RegistryType::Npm, "1.3.0+build", "1.3.0", Some(Equal)),
            (RegistryType::Npm, "1.0.0-rc.1", "1.0.0", Some(Less)),
            (RegistryType::Npm, "latest", "1.0.0", None),
            (RegistryType::Cargo, "1.0.0-alpha", "1.0.0", Some(Less)),
            (RegistryType::Cargo, "1.0.0", "1.0.1", Some(Less)),
            (RegistryType::Cargo, "v1.0.0", "1.0.0", None),
            (RegistryType::Cargo, "1.0", "1.0.0", None),
            (RegistryType::Terraform, "1.0.0-beta1", "1.0.0", Some(Less)),
            (
                RegistryType::Terraform,
                "6.1.0-rc.1+build.7",
                "6.1.0",
                Some(Less),
            ),
            (RegistryType::Ansible, "7.0.0", "7.0.1", Some(Less)),
            (RegistryType::Conan, "1.2.3", "1.2.3.4", None),
            (RegistryType::PyPI, "1.0", "1.0.0", Some(Equal)),
            (RegistryType::PyPI, "1.0.dev1", "1.0a1", Some(Less)),
            (RegistryType::PyPI, "1.0a1", "1.0b1", Some(Less)),
            (RegistryType::PyPI, "1.0b1", "1.0rc1", Some(Less)),
            (RegistryType::PyPI, "1.0rc1", "1.0", Some(Less)),
            (RegistryType::PyPI, "1.0", "1.0.post1", Some(Less)),
            (
                RegistryType::PyPI,
                "1.0.post1.dev1",
                "1.0.post1",
                Some(Less),
            ),
            (RegistryType::PyPI, "1.0", "1.0.post1.dev1", Some(Less)),
            (RegistryType::PyPI, "1.0", "1.0+local", Some(Less)),
            (RegistryType::PyPI, "1.0+abc", "1.0+1", Some(Less)),
            (RegistryType::PyPI, "1.0+abc", "1.0+abc.2", Some(Less)),
            (RegistryType::PyPI, "1!1.0", "2.0", Some(Greater)),
            (RegistryType::PyPI, "1.0-1", "1.0.post1", Some(Equal)),
            (RegistryType::PyPI, "not-a-version", "1.0", None),
            (RegistryType::Go, "v1.2", "v1.2.0", Some(Equal)),
            (RegistryType::Go, "v1.2.3-pre", "v1.2.3", Some(Less)),
            (RegistryType::Go, "v2.0.0", "v1.9.9", Some(Greater)),
            (RegistryType::Go, "1.2.3", "v1.2.3", None),
            (RegistryType::Gems, "1.0", "1.0.0", Some(Equal)),
            (RegistryType::Gems, "1.0.0.pre", "1.0.0", Some(Less)),
            (
                RegistryType::Gems,
                "1.0.0-rc1",
                "1.0.0.pre.rc1",
                Some(Equal),
            ),
            (RegistryType::Gems, "1.0.10", "1.0.9", Some(Greater)),
            (RegistryType::Gems, "1.0.a", "1.0.0.a", Some(Less)),
            (RegistryType::Gems, "1.0", "1.0.a", Some(Greater)),
            (RegistryType::Gems, "", "1.0", None),
            (RegistryType::Nuget, "1.0.0-alpha", "1.0.0", Some(Less)),
            (RegistryType::Nuget, "1.0.0", "1.0.0.0", Some(Equal)),
            (RegistryType::Nuget, "1.0.0+build", "1.0.0", Some(Equal)),
            (
                RegistryType::Nuget,
                "1.0.0-alpha.2",
                "1.0.0-alpha.10",
                Some(Less),
            ),
            (RegistryType::Nuget, "1.0.0-1", "1.0.0-alpha", Some(Less)),
            (RegistryType::Nuget, "not.a.version.x", "1.0.0", None),
            (RegistryType::PubDart, "1.0.0-dev.1", "1.0.0", Some(Less)),
            (RegistryType::PubDart, "1.0.0+1", "1.0.0", Some(Greater)),
            (RegistryType::PubDart, "1.0.0+1", "1.0.0+2", Some(Less)),
            (RegistryType::PubDart, "1.0.0+abc", "1.0.0+1", Some(Greater)),
            (RegistryType::Rpm, "1.0", "1.0-1", Some(Less)),
            (RegistryType::Rpm, "1.0~rc1", "1.0", Some(Less)),
            (RegistryType::Rpm, "1.0^git1", "1.0", Some(Greater)),
            (RegistryType::Rpm, "1.0^git1", "1.0.1", Some(Less)),
            (RegistryType::Rpm, "1:1.0", "2.0", Some(Greater)),
            (RegistryType::Rpm, "1.0-1.el9", "1.0-2.el9", Some(Less)),
            (RegistryType::Rpm, "1.0a", "1.0.1", Some(Less)),
            (RegistryType::Deb, "1.0", "1.0-0", Some(Equal)),
            (RegistryType::Deb, "1.0~rc1", "1.0", Some(Less)),
            (RegistryType::Deb, "1:1.0", "2.0", Some(Greater)),
            (RegistryType::Deb, "1.0-1", "1.0-2", Some(Less)),
            (RegistryType::Deb, "1.0+git", "1.0", Some(Greater)),
            (RegistryType::Deb, "1.0a", "1.0", Some(Greater)),
            (RegistryType::Deb, "abc", "1.0", None),
            (RegistryType::Apk, "1.36.1-r0", "1.36.1-r29", Some(Less)),
            (RegistryType::Apk, "1.36.1-r29", "1.36.2-r0", Some(Less)),
            (RegistryType::Apk, "1.0_alpha1", "1.0_beta1", Some(Less)),
            (RegistryType::Apk, "1.0_beta1", "1.0_pre1", Some(Less)),
            (RegistryType::Apk, "1.0_pre1", "1.0_rc1", Some(Less)),
            (RegistryType::Apk, "1.0_rc1", "1.0", Some(Less)),
            (RegistryType::Apk, "1.0", "1.0_cvs1", Some(Less)),
            (RegistryType::Apk, "1.0_cvs1", "1.0_svn1", Some(Less)),
            (RegistryType::Apk, "1.0_svn1", "1.0_git1", Some(Less)),
            (RegistryType::Apk, "1.0_git1", "1.0_hg1", Some(Less)),
            (RegistryType::Apk, "1.0_hg1", "1.0_p1", Some(Less)),
            (RegistryType::Apk, "1.0_p1", "1.0_p2", Some(Less)),
            (RegistryType::Apk, "1.0", "1.0-r0", Some(Equal)),
            (RegistryType::Apk, "1.0", "1.0.0", Some(Equal)),
            (RegistryType::Apk, "1:1.0", "2.0", Some(Greater)),
            (RegistryType::Apk, "1.10", "1.9", Some(Greater)),
            (RegistryType::Apk, "1.0_alpha", "1.0_alpha1", Some(Less)),
            (RegistryType::Apk, "abc", "1.0", None),
            (
                RegistryType::Openwrt,
                "20230206.0-r1",
                "20230206.0-r2",
                Some(Less),
            ),
            (RegistryType::Openwrt, "1.12.2-r0", "1.12.2-r1", Some(Less)),
            (
                RegistryType::Openwrt,
                "3.8.2.5.40-r0",
                "3.8.2.5.40-r1",
                Some(Less),
            ),
            (RegistryType::Openwrt, "1.12.2-r1", "1.12.3-r0", Some(Less)),
            (
                RegistryType::Openwrt,
                "20230206.0",
                "20230206.0-r0",
                Some(Equal),
            ),
            (
                RegistryType::Openwrt,
                "20230207.0-r0",
                "20230206.0-r2",
                Some(Greater),
            ),
            (
                RegistryType::Openwrt,
                "2024.07.14~408c2cc4-r1",
                "2024.07.15~00000000-r1",
                Some(Less),
            ),
            (RegistryType::Openwrt, "abc", "1.0", None),
            (RegistryType::Cpan, "1.10", "1.9", Some(Less)),
            (RegistryType::Cpan, "1.2", "1.20", Some(Equal)),
            (RegistryType::Cpan, "1.0", "1", Some(Equal)),
            (RegistryType::Cpan, "1.2.3", "1.2.3.4", Some(Less)),
            (RegistryType::Cpan, "v1.2.3", "1.2.3", Some(Equal)),
            (RegistryType::Cpan, "1.2_3", "1.23", Some(Equal)),
            (RegistryType::Cpan, "v1.2.3_1", "v1.2.31", Some(Equal)),
            (RegistryType::Cpan, "1.02", "1.2", Some(Less)),
            (RegistryType::Cpan, "1.2", "1.2.0", Some(Greater)),
            (RegistryType::Cpan, "1.2a", "1.2", None),
            (RegistryType::Composer, "v1.0", "1.0.0.0", Some(Equal)),
            (RegistryType::Composer, "1.0.0-beta1", "1.0.0", Some(Less)),
            (
                RegistryType::Composer,
                "1.0.0-RC1",
                "1.0.0-rc1",
                Some(Equal),
            ),
            (
                RegistryType::Composer,
                "1.0.0-patch1",
                "1.0.0",
                Some(Greater),
            ),
            (RegistryType::Composer, "not a version", "1.0.0", None),
            (RegistryType::Raw, "1.0", "1.0", None),
        ];
        for (registry, a, b, expected) in cases {
            assert_eq!(
                compare(*registry, a, b),
                *expected,
                "{registry}: {a} vs {b}"
            );
        }
    }

    #[test]
    fn invalid_versions_are_none() {
        let invalid: &[(RegistryType, &str)] = &[
            (RegistryType::Docker, "latest"),
            (RegistryType::Docker, "1.2"),
            (RegistryType::Docker, ""),
            (RegistryType::Maven, ""),
            (RegistryType::Npm, "latest"),
            (RegistryType::Npm, "1.2"),
            (RegistryType::Cargo, "v1.0.0"),
            (RegistryType::Cargo, "1.0"),
            (RegistryType::PyPI, "not-a-version"),
            (RegistryType::Go, "1.2.3"),
            (RegistryType::Raw, "1.0.0"),
            (RegistryType::Gems, ""),
            (RegistryType::Gems, "1..0"),
            (RegistryType::Gems, "1.0_test"),
            (RegistryType::Terraform, "v1.0.0"),
            (RegistryType::Ansible, "1.0"),
            (RegistryType::Nuget, "not.a.version.x"),
            (RegistryType::PubDart, "1.0"),
            (RegistryType::Conan, "1.0.0.0"),
            (RegistryType::Rpm, ""),
            (RegistryType::Deb, "abc"),
            (RegistryType::Deb, "1.0-"),
            (RegistryType::Deb, ":1.0"),
            (RegistryType::Apk, "abc"),
            (RegistryType::Apk, "1.0-"),
            (RegistryType::Apk, "1.0-r"),
            (RegistryType::Apk, "1.0-rx"),
            (RegistryType::Apk, ":1.0"),
            (RegistryType::Apk, "1:2.0:3"),
            (RegistryType::Apk, "1..0"),
            (RegistryType::Apk, "1.0_unknown"),
            (RegistryType::Apk, "v1.0"),
            (RegistryType::Openwrt, ""),
            (RegistryType::Openwrt, "abc"),
            (RegistryType::Openwrt, "1.12.2-r"),
            (RegistryType::Openwrt, "1..0"),
            (RegistryType::Openwrt, "v1.0"),
            (RegistryType::Cpan, "abc"),
            (RegistryType::Cpan, "1.2_3_4"),
            (RegistryType::Cpan, "1_2"),
            (RegistryType::Composer, "not a version"),
            (RegistryType::HuggingFace, "main"),
        ];
        for (registry, bad) in invalid {
            assert_eq!(compare(*registry, bad, "1.0.0"), None, "{registry}: {bad}");
            assert_eq!(compare(*registry, "1.0.0", bad), None, "{registry}: {bad}");
            assert_eq!(compare(*registry, bad, bad), None, "{registry}: {bad}");
        }
    }

    #[test]
    fn max_picks_the_highest_parseable_version() {
        let cases: &[(RegistryType, &[&str], Option<&str>)] = &[
            (
                RegistryType::Docker,
                &["latest", "v1.2.3", "1.2.2"],
                Some("v1.2.3"),
            ),
            (
                RegistryType::PyPI,
                &["1.0", "1.0.post1", "1.0.dev1"],
                Some("1.0.post1"),
            ),
            (
                RegistryType::Npm,
                &["bad", "1.2.0", "1.10.0"],
                Some("1.10.0"),
            ),
            (
                RegistryType::Gems,
                &["1.0.0.pre", "1.0.0", "0.9"],
                Some("1.0.0"),
            ),
            (
                RegistryType::Rpm,
                &["1.0~rc1", "1.0", "1:0.1"],
                Some("1:0.1"),
            ),
            (RegistryType::Deb, &["1.0~rc1", "1.0", "2.0"], Some("2.0")),
            (
                RegistryType::Apk,
                &["1.0_alpha1", "1.36.1-r29", "1.0_p1", "1.36.1-r0"],
                Some("1.36.1-r29"),
            ),
            (
                RegistryType::Openwrt,
                &[
                    "20230206.0-r1",
                    "20230206.0-r2",
                    "1.12.2-r1",
                    "3.8.2.5.40-r1",
                ],
                Some("20230206.0-r2"),
            ),
            (RegistryType::Cpan, &["1.9", "1.10", "1.2"], Some("1.9")),
            (RegistryType::Cargo, &[], None),
            (RegistryType::Cargo, &["not", "1.0"], None),
            (RegistryType::Raw, &["1.0"], None),
        ];
        for (registry, versions, expected) in cases {
            let input: Vec<String> = versions.iter().map(|v| v.to_string()).collect();
            assert_eq!(max(*registry, &input).as_deref(), *expected, "{registry}");
        }
    }

    fn pool(registry: RegistryType) -> Vec<&'static str> {
        match registry {
            RegistryType::Docker | RegistryType::HuggingFace => vec![
                "1.0.0",
                "v1.0.0",
                "1.2.3",
                "v1.2.3",
                "1.2.3-alpha",
                "1.2.3-alpha.2",
                "1.2.3-alpha.10",
                "1.2.3+build",
                "2.0.0",
            ],
            RegistryType::Maven => vec!["1.0", "1.0-SNAPSHOT", "1.0.1", "1.9", "1.10", "2.0"],
            RegistryType::Npm => vec![
                "0.0.1",
                "1.0.0",
                "1.0.0-alpha",
                "1.0.0-alpha.1",
                "1.0.0+build",
                "1.2.3",
                "1.10.0",
                "v2.0.0",
            ],
            RegistryType::Cargo | RegistryType::Terraform | RegistryType::Ansible => vec![
                "0.1.0",
                "1.0.0-alpha",
                "1.0.0-beta1",
                "1.0.0-rc.1",
                "1.0.0",
                "1.2.3+build",
                "2.0.0",
            ],
            RegistryType::Conan => vec!["1.0.0", "1.0.0-alpha", "1.0.0-rc.1", "1.2.3", "2.0.0"],
            RegistryType::PyPI => vec![
                "1.0",
                "1.0.dev1",
                "1.0a1",
                "1.0b1",
                "1.0rc1",
                "1.0.post1.dev1",
                "1.0.post1",
                "1.0.0",
                "1.0+local",
                "1.0+1",
                "1.0+abc",
                "1!0.1",
                "2.0",
            ],
            RegistryType::Go => vec![
                "v0.0.0",
                "v1.0.0-alpha",
                "v1.0.0",
                "v1.2.0",
                "v1.2.3-pre",
                "v2.0.0",
            ],
            RegistryType::Gems => vec![
                "0.9",
                "1.0",
                "1.0.0",
                "1.0.0.pre",
                "1.0.0.rc1",
                "1.0.a",
                "1.0.10",
                "1.0.9",
            ],
            RegistryType::Nuget => vec![
                "1.0.0-1",
                "1.0.0-alpha",
                "1.0.0-alpha.2",
                "1.0.0-alpha.10",
                "1.0.0",
                "1.0.0.0",
                "1.0.1",
            ],
            RegistryType::PubDart => vec![
                "1.0.0-dev.1",
                "1.0.0",
                "1.0.0+1",
                "1.0.0+2",
                "1.0.1",
                "2.0.0",
            ],
            RegistryType::Rpm => vec![
                "1.0~rc1",
                "1.0",
                "1.0^git1",
                "1.0.1",
                "1.0-1.el9",
                "1.0-2.el9",
                "1:0.1",
                "2.0",
            ],
            RegistryType::Deb => vec![
                "1.0~rc1", "1.0", "1.0-0", "1.0-1", "1.0-2", "1.0+git", "1.0a", "1:0.1", "2.0",
            ],
            RegistryType::Apk => vec![
                "0.9",
                "1.0_alpha1",
                "1.0_beta2",
                "1.0_pre1",
                "1.0_rc1",
                "1.0",
                "1.0_cvs1",
                "1.0_svn1",
                "1.0_git20240101",
                "1.0_hg1",
                "1.0_p1",
                "1.0_p2",
                "1.0.1",
                "1.0-r0",
                "1.0-r1",
                "1.36.1-r29",
                "1:0.1",
            ],
            RegistryType::Openwrt => vec![
                "1.12.2-r1",
                "1.12.2-r2",
                "1.12.3-r0",
                "20230206.0",
                "20230206.0-r1",
                "20230206.0-r2",
                "3.8.2.5.40-r1",
                "2024.07.14~408c2cc4-r1",
                "2024.07.15~00000000-r1",
                "1:0.1",
            ],
            RegistryType::Cpan => vec![
                "1", "1.0", "1.2", "1.2.3", "1.2.3.4", "v1.2.3", "1.02", "1.9", "1.10",
            ],
            RegistryType::Composer => vec![
                "v1.0",
                "1.0.0.0",
                "1.0.0-alpha1",
                "1.0.0-beta1",
                "1.0.0-RC1",
                "1.0.0",
                "1.0.0-patch1",
                "dev-main",
            ],
            RegistryType::Raw => Vec::new(),
        }
    }

    proptest! {
        #[test]
        fn comparators_are_reflexive_antisymmetric_and_transitive(
            i in any::<u8>(),
            j in any::<u8>(),
            k in any::<u8>(),
        ) {
            for registry in RegistryType::all() {
                let values = pool(*registry);
                if values.is_empty() {
                    continue;
                }
                let x = values[usize::from(i) % values.len()];
                let y = values[usize::from(j) % values.len()];
                let z = values[usize::from(k) % values.len()];
                let xy = compare(*registry, x, y);
                let yz = compare(*registry, y, z);
                let xz = compare(*registry, x, z);
                prop_assert_eq!(
                    compare(*registry, x, x),
                    Some(Ordering::Equal),
                    "{}: {}",
                    registry,
                    x
                );
                prop_assert_eq!(
                    compare(*registry, y, y),
                    Some(Ordering::Equal),
                    "{}: {}",
                    registry,
                    y
                );
                if let Some(ord) = xy {
                    prop_assert_eq!(compare(*registry, y, x), Some(ord.reverse()));
                }
                prop_assert!(xz.is_some(), "{}: {} vs {}", registry, x, z);
                if let (Some(xy), Some(yz), Some(xz)) = (xy, yz, xz) {
                    if xy == Ordering::Less && yz == Ordering::Less {
                        prop_assert_eq!(xz, Ordering::Less);
                    }
                    if xy == Ordering::Equal && yz == Ordering::Equal {
                        prop_assert_eq!(xz, Ordering::Equal);
                    }
                    if xy == Ordering::Equal {
                        prop_assert_eq!(xz, yz);
                    }
                }
            }
        }

        #[test]
        fn empty_version_is_never_comparable(registry in any::<u8>()) {
            for rt in RegistryType::all() {
                prop_assert_eq!(compare(*rt, "", "1.0.0"), None, "{}", rt);
                prop_assert_eq!(compare(*rt, "1.0.0", ""), None, "{}", rt);
            }
            let _ = registry;
        }
    }
}

#[cfg(test)]
mod repo_generation_tests {
    use super::*;
    use std::cmp::Ordering::{Equal, Greater, Less};

    #[test]
    fn rpm_revisions_compare_by_timestamp_or_epoch_seq() {
        let cases: &[(&str, &str, Option<Ordering>)] = &[
            ("100", "50", Some(Greater)),
            ("50", "100", Some(Less)),
            ("0100", "100", Some(Equal)),
            (" 100 ", "100", Some(Equal)),
            ("100-2", "100-10", Some(Less)),
            ("100-10", "99-99", Some(Greater)),
            ("100", "100-1", Some(Less)),
            ("100-1", "100", Some(Greater)),
            ("", "100", None),
            ("abc", "100", None),
            ("100-abc", "100-1", None),
            ("100-1-2", "100-1", None),
            ("-1", "1", None),
            ("100", "", None),
        ];
        for (a, b, expected) in cases {
            assert_eq!(
                compare_repo_generation(RegistryType::Rpm, a, b),
                *expected,
                "rpm revision {a:?} vs {b:?}"
            );
        }
    }

    #[test]
    fn deb_release_dates_compare_rfc1123_and_iso8601() {
        let cases: &[(&str, &str, Option<Ordering>)] = &[
            (
                "Tue, 17 Nov 2026 08:15:00 UTC",
                "Mon, 16 Nov 2026 08:15:00 UTC",
                Some(Greater),
            ),
            (
                "Fri, 10 Jul 2026 12:00:00 GMT",
                "Fri, 10 Jul 2026 12:00:00 GMT",
                Some(Equal),
            ),
            (
                "Fri, 10 Jul 2026 12:00:00 UTC",
                "2026-07-10T12:00:00Z",
                Some(Equal),
            ),
            (
                "2026-07-10T13:00:00+02:00",
                "2026-07-10T10:00:00Z",
                Some(Greater),
            ),
            ("2026-07-10T10:00:00Z", "2026-07-10T11:00:00Z", Some(Less)),
            ("not a date", "2026-07-10T10:00:00Z", None),
            ("", "2026-07-10T10:00:00Z", None),
            ("2026-07-10T10:00:00Z", "", None),
        ];
        for (a, b, expected) in cases {
            assert_eq!(
                compare_repo_generation(RegistryType::Deb, a, b),
                *expected,
                "deb date {a:?} vs {b:?}"
            );
        }
    }

    #[test]
    fn repo_generation_is_only_defined_for_rpm_and_deb() {
        // APK and OpenWrt are repository-routed with exact-file requests, but their indexes have
        // no repository generation (no revision/date): upstreams stay in configured order. They
        // belong on the no-generation side with every other format.
        assert_eq!(compare_repo_generation(RegistryType::Apk, "1", "2"), None);
        assert_eq!(
            compare_repo_generation(RegistryType::Openwrt, "1", "2"),
            None
        );
        for registry in RegistryType::all() {
            if matches!(registry, RegistryType::Rpm | RegistryType::Deb) {
                continue;
            }
            assert_eq!(
                compare_repo_generation(*registry, "1", "2"),
                None,
                "{registry}"
            );
        }
    }
}
