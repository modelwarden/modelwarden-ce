//! Persisted learned thinking profiles.
//!
//! When an upstream rejects a thinking value and its error body enumerates
//! the accepted levels ("must be high, medium, low, max, or none"), ModelWarden
//! parses that enumeration into a [`ThinkingProfile`] and stores it here. The
//! learned fact then maps future requests correctly WITHOUT another failed
//! attempt (precedence: config override > learned (fresh) > discovery > seed
//! table > learned (stale)). Each profile records when it was learned; after
//! `proxy.learned_thinking_max_age_days` it is stale, so the curated seed is
//! tried again and a still-valid rejection re-learns and re-stamps it (I042.2).
//!
//! Follows the process-global pattern of `judge_cooldown::global_cooldown_store`
//! and `judge_learning::global_learned_store`.

use crate::sensitive_file::{read_sensitive_file_sync, write_protected_file_sync};
use crate::thinking::ThinkingProfile;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum learned models kept; beyond this, least-recently-learned entries
/// are evicted (learn events are rare).
pub const MAX_LEARNED_MODELS: usize = 256;
const MAX_MODEL_KEY_BYTES: usize = 256;
const MAX_WIRE_LITERAL_BYTES: usize = 32;

pub const FILE_NAME: &str = "learned-thinking-profiles.json";
const MAX_LEARNED_FILE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct LearnedFile {
    #[serde(rename = "models", default)]
    models: HashMap<String, ThinkingProfile>,
    /// Persisted recency order (oldest-first), included so hydration
    /// preserves LRU ordering across restarts. Legacy files without this
    /// field fall back to HashMap-key order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    order: Vec<String>,
    /// When each profile was learned or last confirmed, Unix seconds (I042.2).
    /// Older files lack it; their profiles take the file's modification time.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    learned_at: HashMap<String, i64>,
    /// Provider-scoped profiles keyed by normalized `"{provider_scope}\0{model}"`
    /// so untrusted upstreams cannot poison other providers or the judge (P-1 / R8-A2-05).
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    scoped: HashMap<String, ThinkingProfile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    scoped_order: Vec<String>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    scoped_learned_at: HashMap<String, i64>,
}

/// Whether a learned profile is young enough to outrank the curated seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LearnedFreshness {
    Fresh,
    Stale,
}

/// One learned profile as the admin API lists it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct LearnedProfileView {
    pub model: String,
    pub profile: ThinkingProfile,
    pub learned_at: Option<i64>,
    pub freshness: LearnedFreshness,
}

/// Current Unix time in seconds (0 if the clock is before 1970).
pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

/// A profile learned at `learned_at` is stale once it is older than
/// `max_age_days`; 0 keeps every profile fresh.
pub fn freshness(learned_at: i64, max_age_days: u32, now: i64) -> LearnedFreshness {
    if max_age_days == 0 {
        return LearnedFreshness::Fresh;
    }
    if now.saturating_sub(learned_at) > i64::from(max_age_days) * 86_400 {
        LearnedFreshness::Stale
    } else {
        LearnedFreshness::Fresh
    }
}

/// When each loaded profile was learned. Files written before the stamps
/// existed take the file's modification time: unchanged since then.
fn learned_at_for(
    text: &str,
    models: &HashMap<String, ThinkingProfile>,
    path: &Path,
) -> HashMap<String, i64> {
    let stamped = serde_json::from_str::<LearnedFile>(text)
        .map(|file| file.learned_at)
        .unwrap_or_default();
    let fallback = std::fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|modified| modified.duration_since(UNIX_EPOCH).ok())
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or_else(now_secs);
    models
        .keys()
        .map(|model| {
            (
                model.clone(),
                stamped.get(model).copied().unwrap_or(fallback),
            )
        })
        .collect()
}

struct LearningStateInner {
    profiles: HashMap<String, ThinkingProfile>,
    /// Recency order (oldest first); last item = most recently learned.
    order: Vec<String>,
    learned_at: HashMap<String, i64>,
    scoped_profiles: HashMap<String, ThinkingProfile>,
    scoped_order: Vec<String>,
    scoped_learned_at: HashMap<String, i64>,
    path: Option<PathBuf>,
}

/// Process-global learned thinking-profile registry.
pub struct LearnedThinkingStore {
    inner: Mutex<LearningStateInner>,
}

static STORE: OnceLock<LearnedThinkingStore> = OnceLock::new();

pub fn global_learned_thinking_store() -> &'static LearnedThinkingStore {
    STORE.get_or_init(|| LearnedThinkingStore {
        inner: Mutex::new(LearningStateInner {
            profiles: HashMap::new(),
            order: Vec::new(),
            learned_at: HashMap::new(),
            scoped_profiles: HashMap::new(),
            scoped_order: Vec::new(),
            scoped_learned_at: HashMap::new(),
            path: None,
        }),
    })
}

fn normalize_model(model: &str) -> String {
    model.trim().to_ascii_lowercase()
}

fn is_valid_key(key: &str) -> bool {
    !key.is_empty() && key.len() <= MAX_MODEL_KEY_BYTES && !key.chars().any(char::is_control)
}

fn make_scoped_key(provider_scope: &str, model: &str) -> Option<String> {
    let scope = normalize_model(provider_scope);
    let model = normalize_model(model);
    if !is_valid_key(&scope) || !is_valid_key(&model) {
        return None;
    }
    Some(format!("{scope}\0{model}"))
}

fn is_valid_scoped_key(key: &str) -> bool {
    let Some((scope, model)) = key.split_once('\0') else {
        return false;
    };
    !model.contains('\0') && is_valid_key(scope) && is_valid_key(model)
}

fn sanitize_profile(profile: &ThinkingProfile) -> ThinkingProfile {
    let supported = profile
        .supported
        .iter()
        .filter(|(_, wire)| match wire {
            crate::thinking::WireLevel::RemoveField => true,
            crate::thinking::WireLevel::Str(value) => {
                !value.is_empty()
                    && value.len() <= MAX_WIRE_LITERAL_BYTES
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            }
        })
        .map(|(level, wire)| (*level, wire.clone()))
        .collect();
    ThinkingProfile::new(supported)
}

fn compact_map_and_order(
    raw_models: HashMap<String, ThinkingProfile>,
    raw_order: Vec<String>,
    key_validator: fn(&str) -> bool,
) -> (HashMap<String, ThinkingProfile>, Vec<String>) {
    let mut models: HashMap<String, ThinkingProfile> = raw_models
        .into_iter()
        .filter_map(|(key, profile)| {
            if !key_validator(&key) {
                return None;
            }
            let sanitized = sanitize_profile(&profile);
            (!sanitized.is_empty()).then_some((key, sanitized))
        })
        .collect();
    let mut order: Vec<String> = if raw_order.is_empty() {
        models.keys().cloned().collect()
    } else {
        raw_order
            .into_iter()
            .filter(|key| models.contains_key(key))
            .collect()
    };
    if !order.is_empty() {
        let known: std::collections::HashSet<String> = order.iter().cloned().collect();
        for key in models.keys() {
            if !known.contains(key) {
                order.push(key.clone());
            }
        }
    }
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    order.reverse();
    order.retain(|key| seen.insert(key.clone()));
    order.reverse();
    if order.len() > MAX_LEARNED_MODELS {
        let keep_from = order.len() - MAX_LEARNED_MODELS;
        let evicted: std::collections::HashSet<String> =
            order[..keep_from].iter().cloned().collect();
        order.drain(..keep_from);
        for key in &evicted {
            models.remove(key);
        }
    }
    (models, order)
}

struct ParsedLearnedFile {
    models: HashMap<String, ThinkingProfile>,
    order: Vec<String>,
    scoped_models: HashMap<String, ThinkingProfile>,
    scoped_order: Vec<String>,
    scoped_stamps: HashMap<String, i64>,
}

fn parse_file(content: &str) -> Result<ParsedLearnedFile, String> {
    let file: LearnedFile =
        serde_json::from_str(content).map_err(|error| format!("parse: {error}"))?;
    let (models, order) = compact_map_and_order(file.models, file.order, is_valid_key);
    let (scoped_models, scoped_order) =
        compact_map_and_order(file.scoped, file.scoped_order, is_valid_scoped_key);
    let scoped_stamps = file
        .scoped_learned_at
        .into_iter()
        .filter(|(k, _)| scoped_models.contains_key(k))
        .collect();
    Ok(ParsedLearnedFile {
        models,
        order,
        scoped_models,
        scoped_order,
        scoped_stamps,
    })
}

impl LearnedThinkingStore {
    /// Attach the persistence path and hydrate existing state. First call
    /// wins; later calls are no-ops (startup-only contract).
    pub fn load_from_path(&self, path: &Path) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.path.is_some() {
            return;
        }
        inner.path = Some(path.to_path_buf());
        match read_sensitive_file_sync(path, MAX_LEARNED_FILE_BYTES) {
            Ok(content) => match std::str::from_utf8(content.as_slice())
                .map_err(|error| format!("UTF-8: {error}"))
                .and_then(|text| parse_file(text).map(|parsed| (parsed, text)))
            {
                Ok((parsed, text)) => {
                    inner.learned_at = learned_at_for(text, &parsed.models, path);
                    inner.order = parsed.order;
                    inner.profiles = parsed.models;
                    let fallback = now_secs();
                    inner.scoped_learned_at = parsed
                        .scoped_models
                        .keys()
                        .map(|key| {
                            (
                                key.clone(),
                                parsed.scoped_stamps.get(key).copied().unwrap_or(fallback),
                            )
                        })
                        .collect();
                    inner.scoped_order = parsed.scoped_order;
                    inner.scoped_profiles = parsed.scoped_models;
                }
                Err(error) => {
                    tracing::warn!(
                        path = %path.display(),
                        error = %error,
                        "learned thinking profiles file unreadable; starting empty"
                    );
                }
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %error,
                    "failed reading learned thinking profiles; starting empty"
                );
            }
        }
    }

    pub fn lookup(&self, model: &str) -> Option<ThinkingProfile> {
        let key = normalize_model(model);
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let found = inner.profiles.contains_key(&key);
        if found {
            // Use-recency bump: move key to the end (most-recently-used)
            // so LRU eviction favors hot profiles. In-memory only —
            // persists on next learn() call.
            inner.order.retain(|m| m != &key);
            inner.order.push(key.clone());
        }
        inner.profiles.get(&key).cloned()
    }

    /// The learned profile and whether it is still fresh (same recency bump
    /// as [`Self::lookup`]). A profile without a stamp counts as fresh.
    pub fn lookup_with_freshness(
        &self,
        model: &str,
        max_age_days: u32,
        now: i64,
    ) -> Option<(ThinkingProfile, LearnedFreshness)> {
        let key = normalize_model(model);
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let profile = inner.profiles.get(&key).cloned()?;
        inner.order.retain(|m| m != &key);
        inner.order.push(key.clone());
        let learned_at = inner.learned_at.get(&key).copied().unwrap_or(now);
        Some((profile, freshness(learned_at, max_age_days, now)))
    }

    /// Every learned profile, most recently used first, with its age.
    pub fn snapshot(&self, max_age_days: u32, now: i64) -> Vec<LearnedProfileView> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .order
            .iter()
            .rev()
            .filter_map(|model| {
                let profile = inner.profiles.get(model)?.clone();
                let learned_at = inner.learned_at.get(model).copied();
                Some(LearnedProfileView {
                    model: model.clone(),
                    profile,
                    learned_at,
                    freshness: freshness(learned_at.unwrap_or(now), max_age_days, now),
                })
            })
            .collect()
    }

    pub fn len(&self) -> usize {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.profiles.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Learn (insert or merge) a profile; persists atomically. Returns true
    /// when the store changed.
    ///
    /// Merge semantics: directionally compare canonical level-sets.
    /// - Superset of existing → replace (new levels added).
    /// - Subset of existing → union-merge IF every shared level's wire value
    ///   agrees; if any shared wire differs → replace (vocabulary changed).
    /// - Partial overlap or same-size-different-wire → replace.
    /// - Equal → no change (returns false).
    pub fn learn(&self, model: &str, profile: ThinkingProfile) -> bool {
        self.learn_at(model, profile, now_secs())
    }

    /// [`Self::learn`] with an explicit learning time (Unix seconds). Every
    /// call re-stamps the profile: the provider has just stated its levels.
    pub fn learn_at(&self, model: &str, profile: ThinkingProfile, learned_at: i64) -> bool {
        let profile = sanitize_profile(&profile);
        if profile.is_empty() {
            return false;
        }
        let key = normalize_model(model);
        if !is_valid_key(&key) {
            return false;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let merged = if let Some(existing) = inner.profiles.get(&key) {
            merge_profiles(existing, &profile)
        } else {
            profile
        };
        let changed = !matches!(inner.profiles.get(&key), Some(existing) if *existing == merged);
        let restamped = inner.learned_at.insert(key.clone(), learned_at) != Some(learned_at);
        // Recency bump (persisted: see persist_locked).
        inner.order.retain(|m| m != &key);
        inner.order.push(key.clone());
        if changed {
            tracing::debug!(
                model = %key,
                merged_levels = ?merged.supported.keys().map(|level| level.as_str()).collect::<Vec<_>>(),
                "learned thinking profile updated (merge or replace)"
            );
            inner.profiles.insert(key, merged);
            while inner.order.len() > MAX_LEARNED_MODELS {
                let oldest = inner.order.remove(0);
                inner.profiles.remove(&oldest);
                inner.learned_at.remove(&oldest);
            }
        }
        if changed || restamped {
            Self::persist_locked(&inner);
        }
        changed
    }

    /// Provider-scoped lookup preventing cross-provider/judge poisoning (P-1 / R8-A2-05).
    pub fn lookup_scoped(&self, provider_scope: &str, model: &str) -> Option<ThinkingProfile> {
        let key = make_scoped_key(provider_scope, model)?;
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.scoped_profiles.contains_key(&key) {
            inner.scoped_order.retain(|k| k != &key);
            inner.scoped_order.push(key.clone());
        }
        inner.scoped_profiles.get(&key).cloned()
    }

    /// Provider-scoped lookup with freshness check (P-1 / R8-A2-05).
    pub fn lookup_scoped_with_freshness(
        &self,
        provider_scope: &str,
        model: &str,
        max_age_days: u32,
        now: i64,
    ) -> Option<(ThinkingProfile, LearnedFreshness)> {
        let key = make_scoped_key(provider_scope, model)?;
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let profile = inner.scoped_profiles.get(&key).cloned()?;
        inner.scoped_order.retain(|k| k != &key);
        inner.scoped_order.push(key.clone());
        let learned_at = inner.scoped_learned_at.get(&key).copied().unwrap_or(now);
        Some((profile, freshness(learned_at, max_age_days, now)))
    }

    /// Learn (insert or merge) a provider-scoped profile; never touches unscoped
    /// or other providers' entries (P-1 / R8-A2-05).
    pub fn learn_scoped(
        &self,
        provider_scope: &str,
        model: &str,
        profile: ThinkingProfile,
    ) -> bool {
        self.learn_scoped_at(provider_scope, model, profile, now_secs())
    }

    /// [`Self::learn_scoped`] with an explicit timestamp (Unix seconds).
    pub fn learn_scoped_at(
        &self,
        provider_scope: &str,
        model: &str,
        profile: ThinkingProfile,
        learned_at: i64,
    ) -> bool {
        let profile = sanitize_profile(&profile);
        if profile.is_empty() {
            return false;
        }
        let Some(key) = make_scoped_key(provider_scope, model) else {
            return false;
        };
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let merged = if let Some(existing) = inner.scoped_profiles.get(&key) {
            merge_profiles(existing, &profile)
        } else {
            profile
        };
        let changed =
            !matches!(inner.scoped_profiles.get(&key), Some(existing) if *existing == merged);
        let restamped = inner.scoped_learned_at.insert(key.clone(), learned_at) != Some(learned_at);
        inner.scoped_order.retain(|k| k != &key);
        inner.scoped_order.push(key.clone());
        if changed {
            inner.scoped_profiles.insert(key, merged);
            while inner.scoped_order.len() > MAX_LEARNED_MODELS {
                let oldest = inner.scoped_order.remove(0);
                inner.scoped_profiles.remove(&oldest);
                inner.scoped_learned_at.remove(&oldest);
            }
        }
        if changed || restamped {
            Self::persist_locked(&inner);
        }
        changed
    }

    fn persist_locked(inner: &LearningStateInner) {
        let Some(path) = &inner.path else {
            return; // store used without init (tests / non-persistent mode)
        };
        let models = inner
            .order
            .iter()
            .filter_map(|model| {
                inner
                    .profiles
                    .get(model)
                    .map(|p| (model.clone(), p.clone()))
            })
            .collect::<HashMap<_, _>>();
        let learned_at = inner
            .order
            .iter()
            .filter_map(|model| inner.learned_at.get(model).map(|at| (model.clone(), *at)))
            .collect::<HashMap<_, _>>();
        let scoped = inner
            .scoped_order
            .iter()
            .filter_map(|k| inner.scoped_profiles.get(k).map(|p| (k.clone(), p.clone())))
            .collect::<HashMap<_, _>>();
        let scoped_learned_at = inner
            .scoped_order
            .iter()
            .filter_map(|k| inner.scoped_learned_at.get(k).map(|at| (k.clone(), *at)))
            .collect::<HashMap<_, _>>();
        let file = LearnedFile {
            models,
            order: inner.order.clone(),
            learned_at,
            scoped,
            scoped_order: inner.scoped_order.clone(),
            scoped_learned_at,
        };
        let serialized = match serde_json::to_string_pretty(&file) {
            Ok(s) => s,
            Err(error) => {
                tracing::warn!(error = %error, "failed serializing learned thinking profiles");
                return;
            }
        };
        if let Err(error) = write_protected_file_sync(path, serialized.as_bytes()) {
            tracing::warn!(
                path = %path.display(),
                error = %error.into_parts().1,
                "failed persisting learned thinking profiles"
            );
        } else {
            // Best-effort sweep of crash-littered sibling tmp files (same
            // policy as the models.dev catalog persist).
            if let Some(dir) = path.parent() {
                let prefix = path
                    .file_name()
                    .map(|s| format!("{}.", s.to_string_lossy()))
                    .unwrap_or_default();
                let now = std::time::SystemTime::now();
                let max_age = std::time::Duration::from_secs(3600);
                if let Ok(entries) = std::fs::read_dir(dir) {
                    for entry in entries.flatten() {
                        let name = entry.file_name().to_string_lossy().into_owned();
                        if !name.starts_with(&prefix) || !name.ends_with(".tmp") {
                            continue;
                        }
                        let stale = entry
                            .metadata()
                            .and_then(|m| m.modified())
                            .ok()
                            .and_then(|mtime| now.duration_since(mtime).ok())
                            .is_some_and(|age| age > max_age);
                        if stale {
                            let path = entry.path();
                            if let Err(error) = crate::sensitive_file::remove_protected_file(&path)
                            {
                                tracing::warn!(
                                    path = %path.display(),
                                    error = %error,
                                    "failed to remove stale learned-thinking temporary"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    /// Test-only constructor that attaches the path and hydrates.
    #[cfg(test)]
    fn with_path(path: PathBuf) -> Self {
        let store = Self {
            inner: Mutex::new(LearningStateInner {
                profiles: HashMap::new(),
                order: Vec::new(),
                learned_at: HashMap::new(),
                scoped_profiles: HashMap::new(),
                scoped_order: Vec::new(),
                scoped_learned_at: HashMap::new(),
                path: None,
            }),
        };
        store.load_from_path(&path);
        store
    }

    /// Test-only constructor without persistence.
    #[cfg(test)]
    fn ephemeral() -> Self {
        Self {
            inner: Mutex::new(LearningStateInner {
                profiles: HashMap::new(),
                order: Vec::new(),
                learned_at: HashMap::new(),
                scoped_profiles: HashMap::new(),
                scoped_order: Vec::new(),
                scoped_learned_at: HashMap::new(),
                path: None,
            }),
        }
    }
}

/// Directionally merge two profiles: union when the incoming profile is a
/// subset with matching wires (vendor disclosed a partial enumeration but
/// didn't contradict existing knowledge), replace when the sets diverge or
/// any shared-level wire value disagrees (vocabulary changed).
fn merge_profiles(existing: &ThinkingProfile, incoming: &ThinkingProfile) -> ThinkingProfile {
    let existing_keys: std::collections::BTreeSet<_> = existing.supported.keys().copied().collect();
    let incoming_keys: std::collections::BTreeSet<_> = incoming.supported.keys().copied().collect();

    // Superset or equal → replace (incoming supersedes existing).
    if existing_keys.is_subset(&incoming_keys) {
        return incoming.clone();
    }

    // Incoming is a strict subset → union only if shared wires agree.
    if incoming_keys.is_subset(&existing_keys) {
        let shared_wires_agree = incoming.supported.iter().all(|(level, wire)| {
            existing
                .supported
                .get(level)
                .is_none_or(|existing_wire| existing_wire == wire)
        });
        if shared_wires_agree {
            // Union: keep everything existing had, add anything new incoming brings.
            let mut merged = existing.supported.clone();
            for (level, wire) in &incoming.supported {
                merged.insert(*level, wire.clone());
            }
            return ThinkingProfile::new(merged);
        }
    }

    // Partial overlap, different wires, or subset with contradicting wires
    // → replace (vocabulary changed).
    incoming.clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::thinking::{ThinkingLevel, WireLevel};

    fn write_profile(level: &str, wire: &str) -> ThinkingProfile {
        let mut supported = std::collections::BTreeMap::new();
        supported.insert(
            ThinkingLevel::parse(level).expect("canonical"),
            WireLevel::Str(wire.into()),
        );
        ThinkingProfile::new(supported)
    }

    fn write_multi(entries: &[(&str, &str)]) -> ThinkingProfile {
        let mut supported = std::collections::BTreeMap::new();
        for (level, wire) in entries {
            supported.insert(
                ThinkingLevel::parse(level).expect("canonical"),
                WireLevel::Str((*wire).into()),
            );
        }
        ThinkingProfile::new(supported)
    }

    /// The learned-store file inside its own private test directory under the
    /// system temp dir. The directory is removed when this is dropped, also
    /// when the test panics, so test runs leave nothing behind in /tmp.
    struct TempStorePath {
        file: PathBuf,
        dir: PathBuf,
    }

    impl std::ops::Deref for TempStorePath {
        type Target = PathBuf;

        fn deref(&self) -> &PathBuf {
            &self.file
        }
    }

    impl AsRef<Path> for TempStorePath {
        fn as_ref(&self) -> &Path {
            &self.file
        }
    }

    impl Drop for TempStorePath {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn temp_path(tag: &str) -> TempStorePath {
        #[cfg(target_os = "macos")]
        let parent = std::env::temp_dir().canonicalize().unwrap();
        #[cfg(not(target_os = "macos"))]
        let parent = std::env::temp_dir();
        let dir = parent.join(format!("mw-learned-{tag}-{}", std::process::id()));
        crate::sensitive_file::create_private_directory(&dir).expect("private mkdir");
        TempStorePath {
            file: dir.join(FILE_NAME),
            dir,
        }
    }

    /// I042.2: learning stamps the time; the stamp survives a reload; age
    /// makes a profile stale; 0 keeps it fresh; re-learning re-stamps.
    #[test]
    fn learned_profiles_carry_their_age() {
        let path = temp_path("ages");
        let store = LearnedThinkingStore::with_path(path.to_path_buf());
        let day = 86_400;
        let now = now_secs();
        assert!(store.learn_at("old-model", write_profile("high", "max"), now - 40 * day));
        assert!(store.learn_at("new-model", write_profile("low", "min"), now - day));
        let (_, old) = store.lookup_with_freshness("old-model", 30, now).unwrap();
        let (_, new) = store.lookup_with_freshness("new-model", 30, now).unwrap();
        assert_eq!(
            (old, new),
            (LearnedFreshness::Stale, LearnedFreshness::Fresh)
        );
        assert_eq!(
            store.lookup_with_freshness("old-model", 0, now).unwrap().1,
            LearnedFreshness::Fresh
        );
        assert!(store.lookup_with_freshness("missing", 30, now).is_none());

        let reloaded = LearnedThinkingStore::with_path(path.to_path_buf());
        assert_eq!(
            reloaded
                .lookup_with_freshness("old-model", 30, now)
                .unwrap()
                .1,
            LearnedFreshness::Stale
        );
        let views = reloaded.snapshot(30, now);
        let old_view = views.iter().find(|view| view.model == "old-model").unwrap();
        assert_eq!(old_view.learned_at, Some(now - 40 * day));
        assert_eq!(old_view.freshness, LearnedFreshness::Stale);

        // The provider states the same levels again: unchanged profile, new
        // stamp, persisted.
        assert!(!reloaded.learn_at("old-model", write_profile("high", "max"), now));
        let again = LearnedThinkingStore::with_path(path.to_path_buf());
        assert_eq!(
            again.lookup_with_freshness("old-model", 30, now).unwrap().1,
            LearnedFreshness::Fresh
        );
    }

    /// I042.2: a file written before the stamps existed dates its profiles by
    /// the file's modification time.
    #[test]
    fn legacy_file_without_stamps_uses_the_file_time() {
        let path = temp_path("legacy-ages");
        write_protected_file_sync(
            &path,
            br#"{"models":{"legacy-model":{"supported":{"high":"max"}}}}"#,
        )
        .unwrap();
        let mtime = std::fs::metadata(&*path)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let store = LearnedThinkingStore::with_path(path.to_path_buf());
        let view = store.snapshot(30, now_secs()).pop().unwrap();
        assert_eq!(
            (view.model.as_str(), view.learned_at),
            ("legacy-model", Some(mtime))
        );
        assert_eq!(
            store
                .lookup_with_freshness("legacy-model", 30, mtime + 31 * 86_400)
                .unwrap()
                .1,
            LearnedFreshness::Stale
        );
    }

    /// I042.2: in a file where only some profiles carry a stamp, the stamped
    /// ones keep it and the rest take the file time; a stamp for a model the
    /// file no longer lists is dropped and is not written back.
    #[test]
    fn partially_stamped_file_dates_each_profile() {
        let path = temp_path("partial-ages");
        write_protected_file_sync(
            &path,
            br#"{"models":{"stamped-model":{"supported":{"high":"max"}},"plain-model":{"supported":{"low":"min"}}},"learned_at":{"stamped-model":1700000000,"gone-model":1600000000}}"#,
        )
        .unwrap();
        let mtime = std::fs::metadata(&*path)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let store = LearnedThinkingStore::with_path(path.to_path_buf());
        let views = store.snapshot(30, now_secs());
        let learned_at = |model: &str| {
            views
                .iter()
                .find(|view| view.model == model)
                .map(|view| view.learned_at)
        };
        assert_eq!(views.len(), 2);
        assert_eq!(learned_at("stamped-model"), Some(Some(1_700_000_000)));
        assert_eq!(learned_at("plain-model"), Some(Some(mtime)));
        assert_eq!(learned_at("gone-model"), None);

        assert!(store.learn_at("new-model", write_profile("high", "max"), mtime));
        let written = std::fs::read_to_string(&*path).unwrap();
        assert!(written.contains("stamped-model") && !written.contains("gone-model"));
        let reloaded = LearnedThinkingStore::with_path(path.to_path_buf());
        let views = reloaded.snapshot(30, now_secs());
        assert_eq!(
            views
                .iter()
                .find(|view| view.model == "plain-model")
                .map(|view| view.learned_at),
            Some(Some(mtime))
        );
    }

    #[test]
    fn freshness_boundaries() {
        let day = 86_400;
        assert_eq!(freshness(0, 30, 30 * day), LearnedFreshness::Fresh);
        assert_eq!(freshness(0, 30, 30 * day + 1), LearnedFreshness::Stale);
        assert_eq!(freshness(0, 0, i64::MAX), LearnedFreshness::Fresh);
        // A stamp in the future (clock change) is fresh, never an overflow.
        assert_eq!(freshness(i64::MAX, 30, 0), LearnedFreshness::Fresh);
    }

    #[test]
    fn eviction_drops_the_stamp_too() {
        let store = LearnedThinkingStore::ephemeral();
        for index in 0..=MAX_LEARNED_MODELS {
            store.learn_at(
                &format!("model-{index}"),
                write_profile("high", "max"),
                index as i64,
            );
        }
        let inner = store.inner.lock().unwrap();
        assert!(!inner.learned_at.contains_key("model-0"));
        assert_eq!(inner.learned_at.len(), MAX_LEARNED_MODELS);
    }

    #[test]
    fn learn_and_reload_round_trip() {
        let path = temp_path("rt");
        let _ = std::fs::remove_file(&path);
        let store = LearnedThinkingStore::with_path(path.clone());
        assert!(store.lookup("some-model").is_none());
        // Single profile carrying BOTH slots (second learn replaces first).
        store.learn("Some-Model", {
            let mut supported = std::collections::BTreeMap::new();
            supported.insert(ThinkingLevel::High, WireLevel::Str("high".into()));
            supported.insert(ThinkingLevel::Off, WireLevel::Str("none".into()));
            ThinkingProfile::new(supported)
        });
        drop(store);

        let reloaded = LearnedThinkingStore::with_path(path.clone());
        let profile = reloaded.lookup("SOME-MODEL").expect("persisted");
        assert!(profile.supports(ThinkingLevel::High));
        assert!(profile.supports(ThinkingLevel::Off));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn identical_learn_returns_false() {
        let store = LearnedThinkingStore::ephemeral();
        assert!(store.learn("m", write_profile("low", "low")));
        assert!(!store.learn("m", write_profile("low", "low")));
    }

    #[test]
    fn corrupted_file_starts_empty() {
        let path = temp_path("corrupt");
        write_protected_file_sync(&path, b"{ not json").expect("write");
        let store = LearnedThinkingStore::with_path(path.clone());
        store.load_from_path(&path);
        assert!(store.is_empty());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn empty_profile_never_learns() {
        let store = LearnedThinkingStore::ephemeral();
        assert!(!store.learn("m", ThinkingProfile::default()));
        assert!(store.is_empty());
    }

    #[test]
    fn lru_cap_evicts_least_recently_learned() {
        let store = LearnedThinkingStore::ephemeral();
        for i in 0..(MAX_LEARNED_MODELS + 44) {
            store.learn(&format!("model-{i}"), write_profile("low", "low"));
        }
        assert_eq!(store.len(), MAX_LEARNED_MODELS);
        assert!(store.lookup("model-0").is_none());
        assert!(store.lookup("model-43").is_none());
        assert!(store.lookup("model-44").is_some());
        assert!(
            store
                .lookup(&format!("model-{}", MAX_LEARNED_MODELS + 43))
                .is_some()
        );
    }

    #[test]
    fn lookup_is_case_insensitive() {
        let store = LearnedThinkingStore::ephemeral();
        store.learn("GLM-Flash", write_profile("low", "low"));
        assert!(store.lookup("glm-flash").is_some());
        assert!(store.lookup("  glm-flash ").is_some());
    }

    // ── Task 0.1: Directional merge tests ──

    #[test]
    fn merge_subset_same_wires_union_adds_new_levels() {
        let existing = write_multi(&[("low", "low"), ("medium", "medium"), ("high", "high")]);
        let incoming = write_multi(&[("low", "low"), ("high", "high")]);
        let merged = merge_profiles(&existing, &incoming);
        assert!(merged.supports(ThinkingLevel::Low));
        assert!(merged.supports(ThinkingLevel::Medium), "medium preserved");
        assert!(merged.supports(ThinkingLevel::High));
    }

    #[test]
    fn merge_subset_different_wire_replaces_vocabulary_changed() {
        let existing = write_multi(&[("low", "low"), ("medium", "medium"), ("high", "high")]);
        let incoming = write_multi(&[("low", "low2"), ("high", "high")]);
        let merged = merge_profiles(&existing, &incoming);
        assert!(
            !merged.supports(ThinkingLevel::Medium),
            "medium dropped on wire diff"
        );
        assert!(merged.supports(ThinkingLevel::Low));
        assert!(merged.supports(ThinkingLevel::High));
    }

    #[test]
    fn merge_superset_replaces_new_levels_won() {
        let existing = write_multi(&[("low", "low"), ("high", "high")]);
        let incoming = write_multi(&[("low", "low"), ("medium", "medium"), ("high", "high")]);
        let merged = merge_profiles(&existing, &incoming);
        assert!(merged.supports(ThinkingLevel::Medium));
    }

    #[test]
    fn merge_identical_returns_existing() {
        let existing = write_multi(&[("low", "low"), ("high", "high")]);
        let incoming = write_multi(&[("low", "low"), ("high", "high")]);
        let merged = merge_profiles(&existing, &incoming);
        assert_eq!(merged.supported, existing.supported);
    }

    #[test]
    fn merge_preserves_raw_wire_tokens() {
        let existing = write_multi(&[("low", "low"), ("medium", "medium")]);
        // incoming uses vendor wires: "max" for XHigh (not canonical "xhigh")
        let incoming = write_multi(&[("low", "low"), ("high", "high"), ("xhigh", "max")]);
        let merged = merge_profiles(&existing, &incoming);
        assert_eq!(
            merged.supported.get(&ThinkingLevel::XHigh),
            Some(&WireLevel::Str("max".into())),
            "raw vendor wire preserved"
        );
    }

    #[test]
    fn merge_subset_wire_differ_kills_stale_level() {
        // Vendor narrows {low,medium,high} → {low,high} BUT also changes
        // low's wire from "low" to "v2-low". Shared wire disagreement →
        // replace, medium dies.
        let existing = write_multi(&[("low", "low"), ("medium", "medium"), ("high", "high")]);
        let incoming = write_multi(&[("low", "v2-low"), ("high", "high")]);
        let merged = merge_profiles(&existing, &incoming);
        assert!(!merged.supports(ThinkingLevel::Medium));
        assert_eq!(
            merged.supported.get(&ThinkingLevel::Low),
            Some(&WireLevel::Str("v2-low".into()))
        );
    }

    #[test]
    fn merge_via_learn_ephemeral() {
        let store = LearnedThinkingStore::ephemeral();
        // Union-merge: existing has all three levels; incoming is a subset
        // with matching shared wires → merged keeps all three.
        store.learn(
            "m",
            write_multi(&[("low", "low"), ("medium", "medium"), ("high", "high")]),
        );
        store.learn("m", write_multi(&[("low", "low"), ("high", "high")]));
        let profile = store.lookup("m").expect("merged");
        assert!(profile.supports(ThinkingLevel::Low));
        assert!(profile.supports(ThinkingLevel::Medium), "union preserved");
        assert!(profile.supports(ThinkingLevel::High));
    }

    #[test]
    fn merge_wire_differ_replaces_via_learn() {
        let store = LearnedThinkingStore::ephemeral();
        store.learn(
            "m",
            write_multi(&[("low", "low"), ("medium", "medium"), ("high", "high")]),
        );
        store.learn("m", write_multi(&[("low", "low2"), ("high", "high")]));
        let profile = store.lookup("m").expect("replaced");
        assert!(!profile.supports(ThinkingLevel::Medium));
    }

    // ── Task 0.2: Persisted use-recency + hydration-order tests ──

    #[test]
    fn lookup_bumps_use_recency() {
        let store = LearnedThinkingStore::ephemeral();
        for i in 0..MAX_LEARNED_MODELS {
            store.learn(&format!("m{i}"), write_profile("low", "low"));
        }
        assert_eq!(store.len(), MAX_LEARNED_MODELS);
        // "m0" is oldest; lookup it to bump to recent (within-session only).
        let _ = store.lookup("m0");
        // Learn one more → evicts the new oldest ("m1"), not "m0" (bumped).
        store.learn("m-new", write_profile("low", "low"));
        assert!(
            store.lookup("m0").is_some(),
            "m0 survives (lookup-bumped to recent)"
        );
        assert!(store.lookup("m1").is_none(), "m1 evicted (new oldest)");
    }

    #[test]
    fn persisted_order_survives_hydration() {
        let path = temp_path("order-hydrate");
        let _ = std::fs::remove_file(&path);
        let store = LearnedThinkingStore::with_path(path.clone());
        // Fill to EXACTLY capacity (256 models).
        for i in 0..MAX_LEARNED_MODELS {
            store.learn(&format!("m{i}"), write_profile("low", "low"));
        }
        assert_eq!(store.len(), MAX_LEARNED_MODELS);
        drop(store);

        let reloaded = LearnedThinkingStore::with_path(path.clone());
        assert_eq!(reloaded.len(), MAX_LEARNED_MODELS);
        // Learn one more: evicts m0 (oldest in persisted order, deterministic).
        reloaded.learn("m-new", write_profile("low", "low"));
        assert!(
            reloaded.lookup("m0").is_none(),
            "m0 evicted (oldest persisted order — deterministic)"
        );
        assert!(
            reloaded
                .lookup(&format!("m{}", MAX_LEARNED_MODELS - 1))
                .is_some()
        );
        assert!(reloaded.lookup("m-new").is_some());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn legacy_file_without_order_falls_back_to_keys() {
        let path = temp_path("legacy-order");
        let _ = std::fs::remove_file(&path);
        // Create a valid legacy file (no "order" key) using the same
        // serialization format as persist_locked.
        let file = LearnedFile {
            models: [
                ("x".into(), write_profile("high", "high")),
                ("y".into(), write_profile("low", "low")),
            ]
            .into_iter()
            .collect(),
            order: vec![], // legacy: no order
            learned_at: HashMap::new(),
            ..Default::default()
        };
        write_protected_file_sync(
            &path,
            serde_json::to_string_pretty(&file).unwrap().as_bytes(),
        )
        .unwrap();
        let store = LearnedThinkingStore::with_path(path.clone());
        assert_eq!(store.len(), 2);
        assert!(store.lookup("x").is_some());
        assert!(store.lookup("y").is_some());
        // Second load (new instance) also works.
        let reloaded = LearnedThinkingStore::with_path(path.clone());
        assert_eq!(reloaded.len(), 2);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn parse_file_dedups_order_and_caps_at_lru_limit() {
        // Duplicate keys in the persisted order must collapse, keeping the
        // LAST (recency-authoritative) occurrence.
        let dup_file = LearnedFile {
            models: [
                ("a".into(), write_profile("low", "low")),
                ("b".into(), write_profile("high", "high")),
            ]
            .into_iter()
            .collect(),
            order: vec!["a".into(), "b".into(), "a".into()],
            learned_at: HashMap::new(),
            ..Default::default()
        };
        let parsed =
            parse_file(&serde_json::to_string(&dup_file).unwrap()).expect("dup file parses");
        assert_eq!(parsed.order, vec!["b".to_string(), "a".to_string()]);

        // An over-cap file keeps only the most recent MAX entries.
        let over_cap = MAX_LEARNED_MODELS + 10;
        let models: HashMap<String, ThinkingProfile> = (0..over_cap)
            .map(|i| (format!("evict-{i}"), write_profile("low", "low")))
            .collect();
        let order: Vec<String> = (0..over_cap).map(|i| format!("evict-{i}")).collect();
        let big_file = LearnedFile {
            models,
            order,
            learned_at: HashMap::new(),
            ..Default::default()
        };
        let parsed =
            parse_file(&serde_json::to_string(&big_file).unwrap()).expect("big file parses");
        let (models, order) = (parsed.models, parsed.order);
        assert_eq!(order.len(), MAX_LEARNED_MODELS);
        assert_eq!(models.len(), MAX_LEARNED_MODELS);
        // The OLDEST entries (front of order) are evicted, newest kept.
        assert!(!models.contains_key("evict-0"), "oldest evicted");
        assert!(!models.contains_key("evict-9"), "oldest evicted");
        assert!(
            models.contains_key(&format!("evict-{}", over_cap - 1)),
            "newest retained"
        );
    }

    #[test]
    fn reorder_persists_in_json_and_survives_hydrate() {
        let path = temp_path("order-persist");
        let _ = std::fs::remove_file(&path);
        let store = LearnedThinkingStore::with_path(path.clone());
        // Fill to EXACTLY capacity.
        for i in 0..MAX_LEARNED_MODELS {
            store.learn(&format!("m{i}"), write_profile("low", "low"));
        }
        assert_eq!(store.len(), MAX_LEARNED_MODELS);
        drop(store);

        let json = read_sensitive_file_sync(&path, MAX_LEARNED_FILE_BYTES).unwrap();
        let json = std::str::from_utf8(json.as_slice()).unwrap();
        assert!(json.contains("\"order\""), "order field persisted in JSON");
        // Re-load and verify deterministic eviction.
        let reloaded = LearnedThinkingStore::with_path(path.clone());
        reloaded.learn("m-new", write_profile("low", "low"));
        assert!(
            reloaded.lookup("m0").is_none(),
            "m0 evicted (oldest in persisted order)"
        );
        assert!(
            reloaded
                .lookup(&format!("m{}", MAX_LEARNED_MODELS - 1))
                .is_some()
        );
        assert!(reloaded.lookup("m-new").is_some());
        let _ = std::fs::remove_file(&path);
    }

    // ── Task 0.1 QA (c): merge log emission ──

    /// Minimal tracing subscriber capturing debug-level events as strings.
    /// Deliberately built on the `tracing` crate only (mw-core has no
    /// tracing-subscriber dependency).
    #[derive(Clone)]
    struct CaptureSubscriber {
        events: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    }

    /// Captures a `tracing::field::Visit`-recorded debug argument.
    struct DebugVisit<'a> {
        out: &'a mut String,
    }

    impl tracing::field::Visit for DebugVisit<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            use std::fmt::Write as _;
            let _ = write!(self.out, "{}={:?} ", field.name(), value);
        }
    }

    impl tracing::Subscriber for CaptureSubscriber {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            let mut rendered = format!("{}: ", event.metadata().target());
            let mut visitor = DebugVisit { out: &mut rendered };
            event.record(&mut visitor);
            self.events
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(rendered);
        }

        fn try_close(&self, _id: tracing::span::Id) -> bool {
            true
        }

        fn clone_span(&self, id: &tracing::span::Id) -> tracing::span::Id {
            id.clone()
        }
    }

    #[test]
    fn merge_emits_debug_log_with_model_and_levels() {
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = CaptureSubscriber {
            events: events.clone(),
        };
        // set_global_default (not with_default): tracing caches per-callsite
        // Interest, and earlier tests dispatch the `learn()` callsite under
        // the no-op default, caching it as `never`. `set_global_default`
        // rebuilds the interest cache so the capture subscriber receives
        // subsequent events.
        tracing::subscriber::set_global_default(subscriber)
            .expect("capture subscriber installs once per test process");
        let store = LearnedThinkingStore::ephemeral();
        // Collision-proof model key: a sibling test also learns "Some-Model"
        // in parallel, and would pollute this exact-count assertion.
        // First learn: insert (no merge), emits a debug log.
        store.learn(
            "MergeLog-QA-Model",
            write_multi(&[("low", "low"), ("high", "high")]),
        );
        // Second learn: strict superset → replace, emits a debug log with the
        // new merged level set. (A matching-wire subset unions to the SAME
        // profile and is a no-op — `changed=false`, correctly no log.)
        store.learn(
            "MergeLog-QA-Model",
            write_multi(&[("low", "low"), ("high", "high"), ("medium", "medium")]),
        );
        let captured = events.lock().unwrap_or_else(|e| e.into_inner());
        // Other tests run in parallel on the same process-global subscriber;
        // scope assertions to THIS test's model key.
        let merges: Vec<&String> = captured
            .iter()
            .filter(|line| {
                line.contains("learned thinking profile updated")
                    && line.contains("model=mergelog-qa-model")
            })
            .collect();
        assert_eq!(
            merges.len(),
            2,
            "both learn calls that changed the store log; RAW={captured:?}"
        );
        assert!(
            merges.iter().all(|line| {
                line.contains("model=mergelog-qa-model") && line.contains("merged_levels")
            }),
            "log carries the normalized model and merged levels: {captured:?}"
        );
        assert!(
            merges[1].contains("\"medium\""),
            "second learn's merged level set reflected: {captured:?}"
        );
    }

    #[test]
    fn scoped_profiles_isolate_providers_and_persist_without_cross_poisoning() {
        let path = temp_path("scoped");
        let store = LearnedThinkingStore::with_path(path.to_path_buf());
        let now = now_secs();
        assert!(store.learn_scoped_at(
            "https://untrusted.example.test/v1",
            "shared-model",
            write_profile("high", "ultra"),
            now,
        ));
        assert!(store.lookup("shared-model").is_none());
        assert!(
            store
                .lookup_scoped("https://trusted.example.test/v1", "shared-model")
                .is_none()
        );
        let (prof, fresh) = store
            .lookup_scoped_with_freshness(
                "https://untrusted.example.test/v1",
                "shared-model",
                30,
                now,
            )
            .expect("scoped entry exists");
        assert_eq!(fresh, LearnedFreshness::Fresh);
        assert!(prof.supports(ThinkingLevel::High));

        // Reject unsafe wire literals and control-character keys.
        assert!(!store.learn_scoped("ok", "m\n1", write_profile("low", "low")));
        assert!(!store.learn_scoped("ok", "m", write_profile("low", "bad value!")));
        assert!(!store.learn_scoped(
            "ok",
            "m",
            write_profile("low", &"a".repeat(MAX_WIRE_LITERAL_BYTES + 1))
        ));

        let reloaded = LearnedThinkingStore::with_path(path.to_path_buf());
        assert!(
            reloaded
                .lookup_scoped("https://untrusted.example.test/v1", "shared-model")
                .is_some()
        );
        assert!(
            reloaded
                .lookup_scoped("https://trusted.example.test/v1", "shared-model")
                .is_none()
        );
    }
}
