//! The single compiled ProtectedCatalog (bare-security contract §1): login-quorum, session,
//! graphics, capture, accessibility, input, security and Stage-runner launchd labels plus the
//! runtime process identities that no profile, catalog, plan or helper operation may disable.
//! Matching is ASCII case-insensitive and `Prefix` entries match any label starting with the
//! prefix, so the protected side always refuses more than it would with exact matching.

use std::sync::OnceLock;

use serde::Serialize;

/// Version of the compiled catalog; bump on any entry change.
pub const PROTECTED_CATALOG_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "match", content = "value", rename_all = "snake_case")]
pub enum ProtectedMatch {
    Exact(&'static str),
    Prefix(&'static str),
    Suffix(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectedKind {
    LaunchdLabel,
    ProcessIdentity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectedCategory {
    LoginQuorum,
    Session,
    Graphics,
    Capture,
    Accessibility,
    Input,
    Security,
    StageRunner,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ProtectedEntry {
    pub matcher: ProtectedMatch,
    pub kind: ProtectedKind,
    pub category: ProtectedCategory,
    /// True only when lab evidence proved the entry required; false entries are policy floor.
    pub verified: bool,
    pub reason: &'static str,
}

const fn label(
    value: &'static str,
    category: ProtectedCategory,
    verified: bool,
    reason: &'static str,
) -> ProtectedEntry {
    ProtectedEntry {
        matcher: ProtectedMatch::Exact(value),
        kind: ProtectedKind::LaunchdLabel,
        category,
        verified,
        reason,
    }
}

const fn prefix(
    value: &'static str,
    category: ProtectedCategory,
    reason: &'static str,
) -> ProtectedEntry {
    ProtectedEntry {
        matcher: ProtectedMatch::Prefix(value),
        kind: ProtectedKind::LaunchdLabel,
        category,
        verified: false,
        reason,
    }
}

const fn suffix(
    value: &'static str,
    category: ProtectedCategory,
    reason: &'static str,
) -> ProtectedEntry {
    ProtectedEntry {
        matcher: ProtectedMatch::Suffix(value),
        kind: ProtectedKind::LaunchdLabel,
        category,
        verified: false,
        reason,
    }
}

const fn process(value: &'static str, category: ProtectedCategory) -> ProtectedEntry {
    ProtectedEntry {
        matcher: ProtectedMatch::Exact(value),
        kind: ProtectedKind::ProcessIdentity,
        category,
        verified: false,
        reason: "session process identity probed at runtime",
    }
}

use ProtectedCategory::{
    Accessibility, Capture, Graphics, Input, LoginQuorum, Security, Session, StageRunner,
};

/// The catalog. It is the union of Area 06 §4.4, the former helper protected list and the former
/// apply keep floor (bare-security contract §0.1, §1.2).
pub const PROTECTED_CATALOG: &[ProtectedEntry] = &[
    label(
        "com.apple.SystemUIServer.agent",
        LoginQuorum,
        true,
        "disabling it causes SystemUIServerLoginFail and immediate logout",
    ),
    label("com.apple.Finder", Session, false, "session shell"),
    label("com.apple.Dock.agent", Session, false, "session shell"),
    label("com.apple.controlcenter", Session, false, "menu bar"),
    label(
        "com.apple.notificationcenterui.agent",
        Session,
        false,
        "notification UI",
    ),
    label("com.apple.pboard", Session, false, "pasteboard"),
    label(
        "com.apple.universalaccessd",
        Accessibility,
        false,
        "accessibility",
    ),
    label(
        "com.apple.AccessibilityUIServer",
        Accessibility,
        false,
        "accessibility",
    ),
    label("com.apple.TextInputMenuAgent", Input, false, "text input"),
    label("com.apple.tccd", Security, false, "privacy database"),
    label("com.apple.secd", Security, false, "keychain"),
    label(
        "com.apple.trustd.agent",
        Security,
        false,
        "trust evaluation",
    ),
    label("com.apple.lsd", Session, false, "launch services"),
    prefix("com.apple.cfprefsd", Session, "preferences daemon"),
    prefix("com.apple.distnoted", Session, "distributed notifications"),
    label("com.apple.wallpaper.agent", Graphics, false, "desktop"),
    label(
        "com.apple.WindowManager.agent",
        Graphics,
        false,
        "window manager",
    ),
    label(
        "com.apple.UserEventAgent-Aqua",
        Session,
        false,
        "Aqua user events",
    ),
    label(
        "com.apple.screensharing.agent",
        Capture,
        false,
        "viewer capture",
    ),
    label("com.apple.screensharing", Capture, false, "viewer capture"),
    prefix("com.apple.fontd", Graphics, "font services"),
    prefix("com.apple.FontWorker", Graphics, "font services"),
    prefix(
        "dev.stage.runner.",
        StageRunner,
        "generic Stage session runner",
    ),
    suffix(".twin-runner", StageRunner, "legacy Stage session runner"),
    process("loginwindow", LoginQuorum),
    process("WindowServer", Graphics),
    process("SystemUIServer", LoginQuorum),
    process("screensharingd", Capture),
    process("ScreensharingAgent", Capture),
];

fn starts_with_ignore_ascii_case(haystack: &str, prefix: &str) -> bool {
    haystack
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

fn ends_with_ignore_ascii_case(haystack: &str, suffix: &str) -> bool {
    haystack
        .len()
        .checked_sub(suffix.len())
        .and_then(|start| haystack.get(start..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

/// The protected entry a launchd label collides with, if any (ASCII case-insensitive; prefix
/// entries match any label starting with the prefix, suffix entries match any label ending with
/// the suffix).
pub fn protected_match(label: &str) -> Option<&'static ProtectedEntry> {
    PROTECTED_CATALOG.iter().find(|entry| {
        entry.kind == ProtectedKind::LaunchdLabel
            && match entry.matcher {
                ProtectedMatch::Exact(value) => label.eq_ignore_ascii_case(value),
                ProtectedMatch::Prefix(value) => starts_with_ignore_ascii_case(label, value),
                ProtectedMatch::Suffix(value) => ends_with_ignore_ascii_case(label, value),
            }
    })
}

pub fn is_protected(label: &str) -> bool {
    protected_match(label).is_some()
}

/// Exact protected launchd labels derived directly from `PROTECTED_CATALOG` (no second list).
pub fn protected_exact_labels() -> &'static [&'static str] {
    static EXACT: OnceLock<Vec<&'static str>> = OnceLock::new();
    EXACT
        .get_or_init(|| {
            PROTECTED_CATALOG
                .iter()
                .filter_map(|entry| match (entry.kind, entry.matcher) {
                    (ProtectedKind::LaunchdLabel, ProtectedMatch::Exact(label)) => Some(label),
                    _ => None,
                })
                .collect()
        })
        .as_slice()
}

fn canonical_sort_key(entry: &ProtectedEntry) -> (u8, u8, &'static str) {
    let kind = match entry.kind {
        ProtectedKind::LaunchdLabel => 0,
        ProtectedKind::ProcessIdentity => 1,
    };
    let (matcher_kind, value) = match entry.matcher {
        ProtectedMatch::Exact(value) => (0, value),
        ProtectedMatch::Prefix(value) => (1, value),
        ProtectedMatch::Suffix(value) => (2, value),
    };
    (kind, matcher_kind, value)
}

/// SHA-256 of the canonical JSON of every entry, sorted canonically, plus the catalog version.
pub fn protected_catalog_sha256() -> String {
    let mut entries: Vec<&ProtectedEntry> = PROTECTED_CATALOG.iter().collect();
    entries.sort_by_key(|entry| canonical_sort_key(entry));
    let canonical = serde_json::json!({
        "version": PROTECTED_CATALOG_VERSION,
        "entries": entries,
    });
    crate::evidence_v2::sha256_hex(canonical.to_string().as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_ui_server_is_protected_verified_login_quorum() {
        let entry = protected_match("com.apple.SystemUIServer.agent").expect("protected");
        assert!(entry.verified);
        assert_eq!(entry.category, LoginQuorum);
    }

    #[test]
    fn protected_match_folds_case_and_honours_prefixes() {
        for label in [
            "COM.APPLE.SystemUIServer.agent",
            "com.apple.cfprefsd.xpc.daemon",
            "com.apple.distnoted.xpc.agent",
            "com.apple.fontd.useragent",
            "com.apple.FontWorker.sub",
            "dev.stage.runner.anything",
            "dev.example.lab.twin-runner",
        ] {
            assert!(is_protected(label), "{label}");
        }
        for label in [
            "com.apple.mediaremoteagent",
            "loginwindow",
            "com.example.agent",
        ] {
            assert!(!is_protected(label), "{label}");
        }
    }

    #[test]
    fn former_helper_list_and_keep_floor_are_all_protected() {
        for label in [
            "com.apple.Finder",
            "com.apple.Dock.agent",
            "com.apple.controlcenter",
            "com.apple.notificationcenterui.agent",
            "com.apple.pboard",
            "com.apple.universalaccessd",
            "com.apple.AccessibilityUIServer",
            "com.apple.TextInputMenuAgent",
            "com.apple.tccd",
            "com.apple.secd",
            "com.apple.trustd.agent",
            "com.apple.screensharing.agent",
            "com.apple.screensharing",
            "com.apple.lsd",
            "com.apple.cfprefsd",
            "com.apple.distnoted.xpc.agent",
            "com.apple.wallpaper.agent",
            "com.apple.WindowManager.agent",
            "com.apple.UserEventAgent-Aqua",
            "dev.stage.runner.session",
            "dev.example.lab.twin-runner",
        ] {
            assert!(is_protected(label), "{label}");
        }
    }

    #[test]
    fn catalog_digest_is_stable_hex() {
        let digest = protected_catalog_sha256();
        assert_eq!(digest.len(), 64);
        assert_eq!(digest, protected_catalog_sha256());
    }
}
