//! Small, content-free inputs and outputs of the post-judge verification step.
//! This is an audit explanation only. A deserialized record is never an
//! authorization, a substitute for re-reading a file, or an input to a tool.
use crate::command_facts::PriorWriterMatch;
use crate::judge_observation::JudgeUnavailableCause;
use crate::types::{FinalAction, JudgeAction};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// What a run required at prompt fitting, including successful later reads.
/// Deliberately omit paths, commands, file bytes, digests and provider text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptFact {
    EarlierWrite,
    SourceNotRead,
    SourceRead,
    RemovedBeforeLookup,
    DynamicOperand,
    InterpreterSearch,
    PromptBudget,
    LineLimit,
    ShortRead,
    Unreadable,
    OnRequestMissing,
    OnRequestRead,
    #[serde(other)]
    Unknown,
}

impl ScriptFact {
    /// A complete source read covers a derived script only when the complete
    /// transformation was also shown. A direct read covers an on-demand file.
    pub fn resolved(self, full_arguments: bool) -> bool {
        self == Self::OnRequestRead || (self == Self::SourceRead && full_arguments)
    }

    pub fn description(self, full_arguments: bool) -> &'static str {
        match self {
            Self::EarlierWrite => {
                "An earlier step could write the program. The verifier could not establish the version that would run."
            }
            Self::SourceNotRead => {
                "A source file was identified, but there was no matching complete judge read."
            }
            Self::SourceRead if full_arguments => {
                "The judge received the full transformation and read its matching source in full."
            }
            Self::SourceRead => {
                "The source was read, but the complete command was missing from the judge prompt."
            }
            Self::RemovedBeforeLookup => {
                "An earlier removal could change which program the shell finds."
            }
            Self::DynamicOperand => "An unresolved argument could change which program runs.",
            Self::InterpreterSearch => "The interpreter search path could select another program.",
            Self::PromptBudget => "The prompt budget omitted part or all of an executed program.",
            Self::LineLimit => "The script inspection line limit cut the program.",
            Self::ShortRead => "Only part of an executed program was available.",
            Self::Unreadable => "The verifier could not read a required program.",
            Self::OnRequestMissing => {
                "A required on-demand read did not return a matching complete file."
            }
            Self::OnRequestRead => "A later judge read supplied the full file.",
            Self::Unknown => "The check requires a newer verifier.",
        }
    }
}

/// How command analysis associated a write with a later run, after
/// resolving relative paths. No user-provided path or writer text is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriterMatch {
    SamePath,
    RelativePath,
    Filename,
    Directory,
    RelativeDirectory,
    #[serde(other)]
    Unknown,
}
impl From<PriorWriterMatch> for WriterMatch {
    fn from(value: PriorWriterMatch) -> Self {
        match value {
            PriorWriterMatch::ExactPath => Self::SamePath,
            PriorWriterMatch::AbsRelSuffix => Self::RelativePath,
            PriorWriterMatch::UnknownDirBasename => Self::Filename,
            PriorWriterMatch::FolderWrite => Self::Directory,
            PriorWriterMatch::FolderWriteCrossFrame => Self::RelativeDirectory,
        }
    }
}
impl WriterMatch {
    fn description(self) -> &'static str {
        match self {
            Self::SamePath => "The write and the run used the same normalized path.",
            Self::RelativePath => "A relative path matched an absolute path.",
            Self::Filename => "The filename matched a write whose directory was unresolved.",
            Self::Directory => "An earlier operation could write into the program's directory.",
            Self::RelativeDirectory => {
                "A directory write could cover the program after resolving relative paths."
            }
            Self::Unknown => "The path comparison requires a newer verifier.",
        }
    }
}

/// How the initial prompt presented an executed program. This is diagnostic
/// context only. Source preparation can precede every judge tool call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgramView {
    Inline,
    CombinedAppend,
    BothVersions,
    CopySource,
    TransformSource,
    OnDiskBeforeWrite,
    #[serde(other)]
    Unknown,
}
impl ProgramView {
    fn description(self) -> &'static str {
        match self {
            Self::Inline => "The initial prompt included the program from the command.",
            Self::CombinedAppend => {
                "The initial prompt combined the existing file with the proposed addition."
            }
            Self::BothVersions => "The initial prompt included both the old and proposed versions.",
            Self::CopySource => "The initial prompt included the source of the proposed copy.",
            Self::TransformSource => {
                "The initial prompt included the source of the proposed transformation."
            }
            Self::OnDiskBeforeWrite => {
                "The prompt showed the file on disk before a possible write."
            }
            Self::Unknown => "The prompt evidence requires a newer verifier.",
        }
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScriptEvidence {
    pub runs: u32,
    pub full_arguments: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub prepared: BTreeMap<ProgramView, u32>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub facts: BTreeMap<ScriptFact, u32>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub writers: BTreeMap<WriterMatch, u32>,
    /// Fixed JudgeUnavailableCause labels for the executed inputs only.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    read_issues: BTreeMap<String, u32>,
}
impl ScriptEvidence {
    pub fn new(runs: usize, full_arguments: bool) -> Self {
        Self {
            runs: u32::try_from(runs).unwrap_or(u32::MAX),
            full_arguments,
            ..Self::default()
        }
    }
    pub fn note(&mut self, fact: ScriptFact) {
        let n = self.facts.entry(fact).or_default();
        *n = n.saturating_add(1);
    }
    pub fn note_prepared(&mut self, views: &[ProgramView]) {
        for &view in views {
            let n = self.prepared.entry(view).or_default();
            *n = n.saturating_add(1);
        }
    }
    pub fn note_writer(&mut self, matched: PriorWriterMatch) {
        let n = self.writers.entry(matched.into()).or_default();
        *n = n.saturating_add(1);
    }
    pub fn note_failure(&mut self, reason: JudgeUnavailableCause) {
        let n = self
            .read_issues
            .entry(reason.label().to_owned())
            .or_default();
        *n = n.saturating_add(1);
    }
    pub fn unresolved(&self) -> bool {
        self.facts.keys().any(|f| !f.resolved(self.full_arguments))
    }
}

/// Which comparison stopped release. The evidence necessary to confirm it
/// lives in the request only. An unavailable recheck is not a content change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecheckCause {
    PathTarget,
    ReadResult,
    FileFacts,
    Fingerprint,
    Unavailable,
    Timeout,
    #[serde(other)]
    Unknown,
}
impl RecheckCause {
    pub fn description(self) -> &'static str {
        match self {
            Self::PathTarget => "The path resolved to a different file.",
            Self::ReadResult => "The file read returned a different result.",
            Self::FileFacts => "The recorded file properties no longer matched.",
            Self::Fingerprint => "The local file fingerprint no longer matched.",
            Self::Unavailable => "The file could not be verified again.",
            Self::Timeout => "The file recheck timed out.",
            Self::Unknown => "The recheck requires a newer verifier.",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewStop {
    AskConfigured,
    AttemptsUsed,
    NoTimeLeft,
    ReviewFailed,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recheck {
    pub cause: RecheckCause,
    pub stop: ReviewStop,
}

/// The model verdict and the policy result can differ, e.g. in audit mode.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DecisionPair {
    pub judge: Option<JudgeAction>,
    pub policy: JudgeAction,
}
impl DecisionPair {
    pub fn new(judge: Option<&JudgeAction>, policy: &FinalAction) -> Self {
        Self {
            judge: judge.cloned(),
            policy: match policy {
                FinalAction::Allow => JudgeAction::Allow,
                FinalAction::Ask => JudgeAction::Ask,
                FinalAction::Deny(_) => JudgeAction::Deny,
            },
        }
    }
}

/// Version 1 covers only post-arbitration script, rescue, batch and file
/// checks. Repeat protection, extensions, host policy and later operator
/// answers have separate records. This structure never contains text input.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct JudgeVerification {
    pub version: u8,
    pub before: DecisionPair,
    pub scripts: ScriptEvidence,
    pub audit_only: bool,
    pub rescue_gap: bool,
    pub batch_changed: bool,
    /// One reason per new judge attempt, in order (at most five).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retries: Vec<RecheckCause>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<Recheck>,
    pub after: DecisionPair,
}

impl JudgeVerification {
    pub const VERSION: u8 = 1;
    /// Recompute just this transition from recorded inputs. Never consult
    /// either recorded output, the current filesystem, or the current policy.
    pub fn replay(&self) -> Option<DecisionPair> {
        if self.version != Self::VERSION
            || self
                .scripts
                .prepared
                .iter()
                .any(|(view, n)| *view == ProgramView::Unknown || *n == 0)
            || self
                .scripts
                .facts
                .iter()
                .any(|(fact, n)| *fact == ScriptFact::Unknown || *n == 0)
            || self
                .scripts
                .writers
                .iter()
                .any(|(m, n)| *m == WriterMatch::Unknown || *n == 0)
            || self
                .scripts
                .read_issues
                .iter()
                .any(|(label, n)| JudgeUnavailableCause::from_label(label).is_none() || *n == 0)
            || self
                .change
                .is_some_and(|c| c.cause == RecheckCause::Unknown || c.stop == ReviewStop::Unknown)
            || self.retries.contains(&RecheckCause::Unknown)
        {
            return None;
        }
        let mut result = self.before.clone();
        let held = self.change.is_some()
            || self.rescue_gap
            || (result.judge.is_some() && (self.batch_changed || self.scripts.unresolved()));
        if held {
            if result.judge == Some(JudgeAction::Allow) {
                result.judge = Some(JudgeAction::Ask);
            }
            if !self.audit_only && result.policy == JudgeAction::Allow {
                result.policy = JudgeAction::Ask;
            }
        }
        Some(result)
    }

    pub fn matches_record(&self) -> Option<bool> {
        self.replay().map(|expected| expected == self.after)
    }

    pub fn explanations(&self) -> Vec<String> {
        let mut notes = Vec::new();
        for (&fact, &count) in &self.scripts.facts {
            let text = fact.description(self.scripts.full_arguments);
            notes.push(if count > 1 {
                format!("{text} ({count} checks)")
            } else {
                text.to_owned()
            });
        }
        for view in self.scripts.prepared.keys() {
            notes.push(view.description().into());
        }
        for link in self.scripts.writers.keys() {
            notes.push(link.description().into());
        }
        for label in self.scripts.read_issues.keys() {
            if let Some(reason) = JudgeUnavailableCause::from_label(label) {
                notes.push(format!("The file reader reported “{}”.", reason.plain()));
            }
        }
        if self.rescue_gap {
            notes.push(
                "A required read was still missing when a final verdict was requested.".into(),
            );
        }
        if self.batch_changed {
            notes.push("An earlier tool in this group could change an input before use.".into());
        }
        // A persistent problem is one explanation. Keep the individual
        // attempts in the record and display differing causes in order.
        if let Some(check) = self.change
            && check.stop == ReviewStop::AttemptsUsed
            && !self.retries.is_empty()
            && self.retries.iter().all(|cause| *cause == check.cause)
        {
            let count = self.retries.len();
            let noun = if count == 1 { "retry" } else { "retries" };
            notes.push(format!(
                "{} The same check failed after {count} {noun}, reaching the configured limit.",
                check.cause.description()
            ));
            return notes;
        }
        for (index, cause) in self.retries.iter().enumerate() {
            notes.push(format!(
                "{} ModelWarden requested another verdict (retry {}).",
                cause.description(),
                index + 1
            ));
        }
        if let Some(check) = self.change {
            let why = match check.stop {
                ReviewStop::AskConfigured => "The configured response was to ask.",
                ReviewStop::AttemptsUsed => "The configured rechecks were exhausted.",
                ReviewStop::NoTimeLeft => "There was no time left for another judge attempt.",
                ReviewStop::ReviewFailed => "The new judge attempt did not return a verdict.",
                ReviewStop::Unknown => "The stop reason is unknown.",
            };
            notes.push(format!("{} {why}", check.cause.description()));
        }
        notes
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::JudgeAction::{Allow, Ask, Deny};

    fn recorded() -> JudgeVerification {
        JudgeVerification {
            version: JudgeVerification::VERSION,
            before: DecisionPair {
                judge: Some(Allow),
                policy: Allow,
            },
            scripts: ScriptEvidence::default(),
            audit_only: false,
            rescue_gap: false,
            batch_changed: false,
            retries: Vec::new(),
            change: None,
            after: DecisionPair {
                judge: Some(Ask),
                policy: Ask,
            },
        }
    }

    #[test]
    fn replay_uses_inputs_and_never_relaxes_an_existing_decision() {
        let mut sample = recorded();
        sample.scripts.note(ScriptFact::SourceRead);
        assert_eq!(sample.matches_record(), Some(true));
        sample.scripts.full_arguments = true;
        assert_eq!(sample.matches_record(), Some(false));
        let replayed = sample.replay().unwrap();
        sample.after = DecisionPair {
            judge: Some(Deny),
            policy: Deny,
        };
        assert_eq!(sample.replay(), Some(replayed));
        sample.version += 1;
        assert!(sample.replay().is_none());
    }

    #[test]
    fn seeded_verification_round_trip_is_independent_of_the_display_and_live_state() {
        let mut seed = 0x9a3e_c187_u32;
        let inputs = [
            ScriptFact::EarlierWrite,
            ScriptFact::SourceRead,
            ScriptFact::OnRequestRead,
            ScriptFact::LineLimit,
            ScriptFact::OnRequestMissing,
            ScriptFact::SourceNotRead,
            ScriptFact::PromptBudget,
            ScriptFact::InterpreterSearch,
            ScriptFact::Unreadable,
        ];
        for i in 0..512 {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            let mut r = recorded();
            r.before = DecisionPair {
                judge: [None, Some(Allow), Some(Ask), Some(Deny)][(seed % 4) as usize].clone(),
                policy: [Allow, Ask, Deny][((seed >> 2) % 3) as usize].clone(),
            };
            r.audit_only = seed & 16 != 0;
            r.batch_changed = seed & 32 != 0;
            r.rescue_gap = seed & 64 != 0;
            r.scripts.full_arguments = seed & 128 != 0;
            if seed & 256 != 0 {
                r.change = Some(Recheck {
                    cause: RecheckCause::Timeout,
                    stop: ReviewStop::NoTimeLeft,
                });
            }
            if seed & 512 != 0 {
                r.scripts.note(inputs[(seed >> 10) as usize % inputs.len()]);
            }
            let actual = r.replay().unwrap();
            if r.before.policy != Allow || r.audit_only {
                assert_eq!(r.before.policy, actual.policy, "seed {seed} row {i}");
            }
            if r.before.judge != Some(Allow) {
                assert_eq!(r.before.judge, actual.judge, "seed {seed} row {i}");
            }
            if r.change.is_some() && !r.audit_only {
                assert_ne!(actual.policy, Allow, "seed {seed} row {i}");
            }
            r.after = actual;
            let stored: JudgeVerification =
                serde_json::from_slice(&serde_json::to_vec(&r).unwrap()).unwrap();
            assert_eq!(stored.matches_record(), Some(true), "seed {seed} row {i}");
            assert_eq!(r, stored);
        }
    }

    #[test]
    fn a_future_or_invalid_fact_cannot_report_success() {
        let mut r = recorded();
        r.scripts.note(ScriptFact::Unknown);
        assert!(r.matches_record().is_none());
        r.scripts.facts.clear();
        r.scripts.facts.insert(ScriptFact::SourceRead, 0);
        assert!(r.matches_record().is_none());
    }
}
