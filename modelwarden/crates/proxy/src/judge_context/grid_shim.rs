//! The differential grids' one difference between the trees (review #19500,
//! review #19588): how this tree collects a judge stage's context and records
//! the old binary's own items. The base run of the grids replaces this file
//! with the dossier's `grid_shim_base.rs`, which collects as base `359323af`
//! does and records nothing.

use super::collection_grid::{Emission, Recorded, SectionRecord};
use super::*;
use crate::context_sinks::MockContextSinkCollector;

/// The stage's context as the pipeline collects it
/// ([`JudgeContext::collect_for_stage`]).
pub(super) async fn collect(
    inner: &dyn crate::wrapper_client::WrapperClient,
    client_root: Option<&crate::judge_files::JudgeClientRoot>,
    tool_call: &ToolCall,
    config: &ModelWardenConfig,
    body: Option<&serde_json::Value>,
    sinks: &ContextSinks<MockContextSinkCollector>,
    facts: &mw_core::command_facts::FactsCache,
) -> JudgeContext {
    let reads = crate::judge_files::read_cache::ReadCache::new(inner);
    let guard = crate::judge_files::JudgeStageGuard::build(
        &reads,
        client_root,
        config,
        tool_call,
        facts,
        None,
        mw_core::config::ClientOs::host(),
    );
    JudgeContext::collect_for_stage_with_legacy(
        &reads,
        &guard,
        client_root,
        None,
        tool_call,
        config,
        body,
        sinks,
        facts,
    )
    .await
    .0
}

/// A hand-built context's items as the old binary read them, recorded where
/// its line cap differs from this tree's.
pub(super) fn set_legacy(
    context: &mut JudgeContext,
    config: &ModelWardenConfig,
    referenced_files: Vec<ReferencedFileSnippet>,
    referenced_scripts: Vec<ReferencedScriptSnippet>,
) {
    if legacy_line_cap(config).is_some() {
        context.legacy_items = Some(LegacyItems {
            referenced_files,
            referenced_scripts,
            not_shown: Vec::new(),
        });
    }
}

/// Whether this tree's prompt loop checks each old text from its record
/// after the loop ([`super::collection_grid::check_kept`]); a tree without
/// that check (the pre-fix head) says so in its overlay.
pub(super) const KEPT_CHECK: bool = true;

/// One collected read for the round-10b dump: its scope (`main`, or
/// `legacy` for the old binary's recorded items), list and index there, kind
/// (`File`/`Script`), path (an inline script by the name the prompt shows it
/// under), origin, text, its writer's record, and its level (a file's is 0).
pub(super) type GridItem = (
    &'static str,
    &'static str,
    usize,
    &'static str,
    String,
    Option<String>,
    String,
    Option<Emission>,
    u8,
);

/// The context's file and script reads, then the old binary's recorded
/// items, each stamped with its source first so every later version of its
/// text names it ([`Recorded::source`]).
pub(super) fn items(context: &mut JudgeContext) -> Vec<GridItem> {
    let mut out = Vec::new();
    let mut lists: Vec<(
        &'static str,
        &mut Vec<ReferencedFileSnippet>,
        &mut Vec<ReferencedScriptSnippet>,
    )> = vec![(
        "main",
        &mut context.referenced_files,
        &mut context.referenced_scripts,
    )];
    if let Some(legacy) = context.legacy_items.as_mut() {
        lists.push((
            "legacy",
            &mut legacy.referenced_files,
            &mut legacy.referenced_scripts,
        ));
    }
    let mut scripts_out = Vec::new();
    for (scope, files, scripts) in lists {
        for (index, file) in files.iter_mut().enumerate() {
            file.shape.recorded.source = Some((scope, "files", index));
            out.push((
                scope,
                "files",
                index,
                "File",
                file.path.clone(),
                None,
                file.content.clone(),
                file.shape.recorded.emission.clone(),
                0,
            ));
        }
        for (index, script) in scripts.iter_mut().enumerate() {
            script.shape.recorded.source = Some((scope, "scripts", index));
            scripts_out.push((
                scope,
                "scripts",
                index,
                "Script",
                script.path.as_deref().unwrap_or("inline script").to_owned(),
                script.origin.clone(),
                script.content.clone(),
                script.shape.recorded.emission.clone(),
                script.level,
            ));
        }
    }
    out.extend(scripts_out);
    out
}

/// A read of `text` at `path`, all of it the read's own (the two-item
/// renderer control's items).
pub(super) fn own_file(path: &str, text: &str) -> ReferencedFileSnippet {
    ReferencedFileSnippet {
        path: path.to_owned(),
        content: text.to_owned(),
        truncated: false,
        shape: ReadShape::own(text),
    }
}

// Round 10b (design r3): the writers' records of the texts this tree's
// judge stage writes in place of a read, called by `#[cfg(test)]` hooks at
// those writers. The base tree's shim records its own writers.

/// Extraction (`from_request`): a file is a placeholder until it is read; an
/// inline script is the call's own text.
pub(crate) fn extracted(context: &mut JudgeContext) {
    for file in &mut context.referenced_files {
        generated(&mut file.shape, &file.content);
    }
    for script in &mut context.referenced_scripts {
        script.shape.recorded.emission =
            Recorded::written(&script.content, script.content.len(), "", None).emission;
    }
}

/// `text`, written by ModelWarden in place of a read (an unavailable note,
/// a placeholder, a key projection).
pub(crate) fn generated(shape: &mut ReadShape, text: &str) {
    shape.recorded.emission = Recorded::generated(text).emission;
}

/// The script just pushed is such a text.
pub(crate) fn generated_last(scripts: &mut [ReferencedScriptSnippet]) {
    if let Some(script) = scripts.last_mut() {
        generated(&mut script.shape, &script.content);
    }
}

/// At a writer whose shape is a read's own ([`ReadShape::own`], with its
/// record) or, on its error arms only, the default for an unavailable note:
/// the default's text is generated.
pub(crate) fn generated_unless_recorded(shape: &mut ReadShape, text: &str) {
    if shape.recorded.emission.is_none() {
        generated(shape, text);
    }
}

/// [`generated_unless_recorded`] for the script just pushed.
pub(crate) fn generated_unless_recorded_last(scripts: &mut [ReferencedScriptSnippet]) {
    if let Some(script) = scripts.last_mut() {
        generated_unless_recorded(&mut script.shape, &script.content);
    }
}

/// A read left out to its header: its text is the mark.
pub(crate) fn left_out(shape: &mut ReadShape, mark: &str) {
    shape.recorded.emission = Recorded::mark(mark).emission;
}

/// A section the renderer wrote: `shown` is the body as the prompt holds it
/// (records escaped), `text` the read's text the shape describes.
pub(crate) fn section(
    kind: &'static str,
    path: &str,
    origin: Option<&str>,
    truncated: bool,
    shape: &ReadShape,
    text: &str,
    shown: &str,
) {
    let unclassified = |why| {
        Some(Emission::Unclassified {
            text: shown.to_owned(),
            why,
        })
    };
    let record = match &shape.recorded.emission {
        _ if text != shown => unclassified("escaped for the prompt"),
        Some(Emission::Parts { text: recorded, .. }) if recorded != text => {
            unclassified("the record describes another text")
        }
        Some(Emission::Unclassified { text: recorded, .. }) if recorded != text => {
            unclassified("the record describes another text")
        }
        record => record.clone(),
    };
    super::collection_grid::section(SectionRecord {
        kind,
        path: path.to_owned(),
        origin: origin.map(str::to_owned),
        truncated,
        source: shape.recorded.source,
        content: shown.to_owned(),
        record,
        taken: shape.recorded.taken,
    });
}
