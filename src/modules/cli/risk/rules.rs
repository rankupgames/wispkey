use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use std::{borrow::Cow, collections::HashSet, sync::OnceLock};

const MAX_DETECTORS: usize = 100;
const MAX_SUPPRESSIONS: usize = 1_000;
const MAX_PATTERN_BYTES: usize = 1024 * 1024;

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RulesFile {
    #[serde(default)]
    detector: Vec<DetectorEntry>,
    #[serde(default)]
    suppress: Vec<SuppressEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DetectorEntry {
    id: String,
    pattern: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SuppressEntry {
    id: String,
    reason: String,
}

#[derive(Default)]
pub(super) struct Rules {
    detectors: Vec<(String, Regex)>,
    suppressed: HashSet<String>,
}

impl Rules {
    /// Returns no parser detail: a pattern or its diagnostic can contain a literal secret.
    pub(super) fn parse(text: &str) -> Option<Self> {
        let file: RulesFile = toml::from_str(text).ok()?;
        if file.detector.len() > MAX_DETECTORS || file.suppress.len() > MAX_SUPPRESSIONS {
            return None;
        }
        let mut rules = Self::default();
        let mut ids = HashSet::new();
        for entry in file.detector {
            let valid_id = (1..=64).contains(&entry.id.len())
                && entry
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
            let regex = RegexBuilder::new(&entry.pattern)
                .size_limit(MAX_PATTERN_BYTES)
                .build()
                .ok()?;
            if !valid_id || regex.is_match("") || !ids.insert(entry.id.clone()) {
                return None;
            }
            rules
                .detectors
                .push((format!("custom:{}", entry.id), regex));
        }
        for entry in file.suppress {
            uuid::Uuid::parse_str(entry.id.strip_prefix("leak:")?).ok()?;
            if entry.reason.trim().is_empty() || !rules.suppressed.insert(entry.id) {
                return None;
            }
        }
        Some(rules)
    }

    pub(super) fn kinds(&self, line: &str) -> Vec<Cow<'static, str>> {
        static WISP_TOKEN: OnceLock<Regex> = OnceLock::new();
        let mut kinds: Vec<Cow<'static, str>> = crate::cli::guard::leaked_secret_kind(line)
            .map(Cow::Borrowed)
            .into_iter()
            .collect();
        if !self.detectors.is_empty() {
            // Custom detectors must not report WispKey's opaque references.
            let line = WISP_TOKEN
                .get_or_init(|| Regex::new(r"\bwk_[a-z0-9_]+\b").expect("static regex"))
                .replace_all(line, "");
            kinds.extend(
                self.detectors
                    .iter()
                    .filter(|(_, regex)| regex.is_match(&line))
                    .map(|(kind, _)| Cow::Owned(kind.clone())),
            );
        }
        kinds
    }

    pub(super) fn is_suppressed(&self, id: &str) -> bool {
        self.suppressed.contains(id)
    }
}
