use std::future::Future;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use mw_core::config::ModelWardenConfig;
use mw_core::judge_core::JudgeAttemptError;
use mw_core::observability::error_monitoring::ErrorStore;
use mw_core::types::{HeuristicVerdict, JudgeVerdict, ToolCall};
use serde_json::Value;
use std::time::Duration;

use crate::judge_client::JudgeBudget;
use crate::judge_context::{JudgeContext, build_judge_prompt};
use crate::judge_provider::{ResolvedJudgeChain, resolve_standalone_judge_chain};
use crate::wrapper_client::{
    JudgeToolRequest, JudgeToolResponse, WrapperAccessError, WrapperClient,
};

// Tool surface moved to `mw_core::judge_core::JUDGE_TOOLS` (single home).
#[allow(unused_imports)]
fn note_salvage_source(
    source: &Option<String>,
    salvage_source: Option<&std::sync::Mutex<Option<String>>>,
) {
    if let (Some(tag), Some(cell)) = (source, salvage_source) {
        *cell.lock().unwrap_or_else(|error| error.into_inner()) = Some(tag.clone());
    }
}

/// Judge file-tool outcomes for one evaluation. Counted where the loop runs
/// the tools, so they are real executions (a failover slot's tool calls are
/// its own); the cap branch counts calls returned unexecuted.
#[derive(Debug, Default)]
pub(crate) struct JudgeToolTally {
    served: AtomicU32,
    refused: AtomicU32,
    not_executed_cap: AtomicU32,
}

impl JudgeToolTally {
    pub(crate) fn served(&self) -> u32 {
        self.served.load(Ordering::Relaxed)
    }

    pub(crate) fn refused(&self) -> u32 {
        self.refused.load(Ordering::Relaxed)
    }

    pub(crate) fn not_executed_cap(&self) -> u32 {
        self.not_executed_cap.load(Ordering::Relaxed)
    }
}

tokio::task_local! {
    static TOOL_TALLY: Arc<JudgeToolTally>;
}

/// Run one evaluation's judge with its file-tool outcomes counted into
/// `tally`. Outside this scope (standalone loops, tests) nothing is counted.
pub(crate) async fn count_tool_calls<F: Future>(
    tally: Arc<JudgeToolTally>,
    future: F,
) -> F::Output {
    TOOL_TALLY.scope(tally, future).await
}

fn note_tool_call(counter: fn(&JudgeToolTally) -> &AtomicU32) {
    let _ = TOOL_TALLY.try_with(|tally| counter(tally).fetch_add(1, Ordering::Relaxed));
}

pub const MAX_JUDGE_TURNS: u32 = 5;
/// File-tool calls executed per judge turn. Extra calls in the same turn get
/// an error result without touching the filesystem, which bounds the content
/// a single turn can pull into the transcript (each read is capped by the
/// wrapper).
pub const MAX_JUDGE_TOOL_CALLS_PER_TURN: usize = 8;

/// Distinguishable marker for a slot skipped WITHOUT any request because it
/// is cooling down: [`run_judge_loop_with_limiter`]'s error branch matches
/// this and logs at INFO without an ErrorReport — healthy-cooldown skips are
/// expected failover behavior, not provider errors.
pub(crate) const SLOT_COOLING_MESSAGE: &str = "provider slot is cooling down";

pub async fn run_judge_loop(
    tool_call: &ToolCall,
    heuristic: &HeuristicVerdict,
    context: &JudgeContext,
    config: &ModelWardenConfig,
    wrapper: &dyn WrapperClient,
) -> Option<JudgeVerdict> {
    let resolved_chain = resolve_standalone_judge_chain(config).await;
    let session_id = crate::judge_client::standalone_judge_session_id(&resolved_chain);
    run_judge_loop_with_limiter(
        None,
        &session_id,
        JudgeBudget::new(crate::judge_client::standalone_judge_rate_limiter()),
        tool_call,
        heuristic,
        context,
        config,
        &resolved_chain,
        wrapper,
        None,
        None,
        &crate::judge_client::no_deadline,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_judge_loop_with_limiter(
    client: Option<&reqwest::Client>,
    session_id: &str,
    budget: JudgeBudget<'_>,
    tool_call: &ToolCall,
    heuristic: &HeuristicVerdict,
    context: &JudgeContext,
    config: &ModelWardenConfig,
    resolved_chain: &ResolvedJudgeChain,
    wrapper: &dyn WrapperClient,
    error_sink: Option<&Mutex<ErrorStore>>,
    salvage_source: Option<&std::sync::Mutex<Option<String>>>,
    soft_deadline_exceeded: &(dyn Fn() -> bool + Send + Sync),
) -> Option<JudgeVerdict> {
    run_judge_loop_with_stores(
        client,
        session_id,
        budget,
        tool_call,
        heuristic,
        context,
        config,
        resolved_chain,
        wrapper,
        error_sink,
        salvage_source,
        soft_deadline_exceeded,
        crate::judge_client::JudgeStores::live(),
    )
    .await
}

/// [`run_judge_loop_with_limiter`] reading and writing the given learned and
/// cooldown stores (see [`crate::judge_client::JudgeStores`]).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_judge_loop_with_stores(
    client: Option<&reqwest::Client>,
    session_id: &str,
    budget: JudgeBudget<'_>,
    tool_call: &ToolCall,
    heuristic: &HeuristicVerdict,
    context: &JudgeContext,
    config: &ModelWardenConfig,
    resolved_chain: &ResolvedJudgeChain,
    wrapper: &dyn WrapperClient,
    error_sink: Option<&Mutex<ErrorStore>>,
    salvage_source: Option<&std::sync::Mutex<Option<String>>>,
    soft_deadline_exceeded: &(dyn Fn() -> bool + Send + Sync),
    stores: crate::judge_client::JudgeStores<'_>,
) -> Option<JudgeVerdict> {
    if resolved_chain.is_empty() {
        return None;
    }
    if !crate::judge_client::take_judge_budget(session_id, budget, config, error_sink) {
        return None;
    }

    let client = client.map_or_else(crate::judge_client::judge_http_client, |c| c.clone());
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    // Judge-chain v2: resolve the chain ONCE per evaluation (core-side
    // structural resolver) — every consumer below reads the resolved view,
    // never raw JudgeProvider fields. Referenced entries derive
    // endpoint/credential/auth from the catalog; manual entries keep their
    // snapshot fields. A dangling ref is an Err at its index.
    // Cooldown-aware chain order: cooled slots are skipped without
    // any request; if EVERY slot is cooled every slot is attempted anyway,
    // in order, so existing on_error semantics are preserved. The
    // plan comes from the single home in mw-core (`plan_chain_order`).
    // Unresolved slots get a unique placeholder key: never cooled, attempted
    // in order, skipped at the resolution check.
    use mw_core::judge_cooldown::ChainSlot;
    let chain_keys: Vec<(String, String)> = resolved_chain
        .iter()
        .enumerate()
        .map(|(index, slot)| match slot {
            Ok(resolved) => (resolved.endpoint.clone(), resolved.model.clone()),
            Err(_) => (format!("unresolved-slot-{index}"), String::new()),
        })
        .collect();
    // `judge.fallback_on_error` off: only the first provider is in play.
    let chain_plan =
        stores
            .cooldown
            .plan_judge_call(&chain_keys, now_unix, config.judge.fallback_on_error);
    for ChainSlot {
        index,
        ignore_cooling,
    } in &chain_plan
    {
        let resolved = match &resolved_chain[*index] {
            Ok(resolved) => resolved,
            Err(error) => {
                tracing::warn!(
                    slot = index,
                    error = %error,
                    "judge provider reference unresolved — skipping slot"
                );
                crate::judge_client::record_judge_attempt_warning(
                    error_sink,
                    &format!("slot-{index}"),
                    "provider_resolution",
                    format!("Judge provider slot {index} could not be resolved: {error}"),
                );
                continue;
            }
        };
        if let Err(error) = crate::judge_client::validate_judge_endpoint(&resolved.endpoint) {
            tracing::warn!(
                provider = %resolved.model,
                error = %error,
                "judge provider endpoint rejected"
            );
            crate::judge_client::record_judge_attempt_warning(
                error_sink,
                &resolved.model,
                "endpoint_validation",
                format!(
                    "Judge provider '{}' endpoint was rejected: {error}",
                    resolved.model
                ),
            );
            continue;
        }
        if !mw_core::judge_core::judge_wire_supported(&resolved.format, &resolved.endpoint) {
            let reason = format!(
                "format {} has no judge wire the runtime can run",
                resolved.format.as_wire_format()
            );
            tracing::warn!(
                provider = %resolved.model,
                reason = %reason,
                "judge provider wire unsupported — skipping slot"
            );
            crate::judge_client::record_judge_attempt_warning(
                error_sink,
                &resolved.model,
                "wire_format",
                format!("Judge provider '{}' was skipped: {reason}", resolved.model),
            );
            continue;
        }

        match run_loop_with_provider(
            stores.learned,
            stores.cooldown,
            soft_deadline_exceeded,
            &client,
            tool_call,
            heuristic,
            context,
            config,
            resolved,
            wrapper,
            salvage_source,
            *ignore_cooling,
            now_unix,
        )
        .await
        {
            Ok(Some(verdict)) => {
                crate::judge_observer::note_completed_verdict();
                return Some(verdict);
            }
            Ok(None) => continue,
            Err(error) => {
                // Cooldown skips are expected failover behavior (single-shot
                // site logs them at info too) — never an ErrorReport.
                if error == SLOT_COOLING_MESSAGE {
                    tracing::info!(
                        provider = %resolved.model,
                        "judge provider skipped while cooling down"
                    );
                    continue;
                }
                tracing::warn!(
                    provider = %resolved.model,
                    error = %error,
                    "multi-turn judge provider failed"
                );
                crate::judge_client::record_judge_attempt_warning(
                    error_sink,
                    &resolved.model,
                    "multi_turn_provider_attempt",
                    format!(
                        "Multi-turn judge provider '{}' failed: {error}",
                        resolved.model
                    ),
                );
            }
        }
    }

    None
}

#[allow(clippy::too_many_arguments)]
async fn run_loop_with_provider(
    learned: &mw_core::judge_learning::JudgeLearnedStore,
    cooldown: &mw_core::judge_cooldown::JudgeCooldownStore,
    soft_deadline_exceeded: &(dyn Fn() -> bool + Send + Sync),
    client: &reqwest::Client,
    tool_call: &ToolCall,
    heuristic: &HeuristicVerdict,
    context: &JudgeContext,
    config: &ModelWardenConfig,
    resolved: &mw_core::config::ProviderConfig,
    wrapper: &dyn WrapperClient,
    salvage_source: Option<&std::sync::Mutex<Option<String>>>,
    ignore_cooling: bool,
    now_unix: i64,
) -> Result<Option<JudgeVerdict>, String> {
    // Cooldown gate: cooling slots skip without any request; the
    // chain loop treats this like any other slot failure. The gate is bypassed
    // only for the forced slots when the ENTIRE chain is cooling.
    if !ignore_cooling
        && cooldown
            .active_cooldown_until(&resolved.endpoint, &resolved.model, now_unix)
            .is_some()
    {
        return Err(SLOT_COOLING_MESSAGE.to_string());
    }

    // Sticky in-slot budget ladder: escalation replaces the
    // corrective-nudge path on reasoning-exhaustion turns and stays for the
    // remainder of the slot.
    let mut ladder =
        mw_core::judge_driver::BudgetLadder::new(mw_core::judge_driver::initial_budget(
            learned,
            &resolved.endpoint,
            &resolved.model,
            config.judge.max_tokens,
            now_unix,
        ));

    // Downward re-probe seeding: when the streak
    // milestone fires, the FIRST request of this attempt uses the config
    // default; a no-content outcome falls back to the learned budget while
    // a verdict min-ratchets the stored fact downward.
    let mut re_probe_override = mw_core::judge_driver::should_re_probe(
        learned,
        &resolved.endpoint,
        &resolved.model,
        config.judge.max_tokens,
        now_unix,
    )
    .then_some(config.judge.max_tokens);

    let mut transcript = initial_transcript(tool_call, heuristic, context, config);

    for _ in 0..MAX_JUDGE_TURNS {
        let probe_budget = re_probe_override.take();
        let request_budget = probe_budget.unwrap_or(ladder.current);
        let response = call_single_judge_with_retries(
            client,
            resolved,
            config,
            &transcript,
            true,
            request_budget,
            attempts_from_config(config),
            soft_deadline_exceeded,
        )
        .await
        .map_err(|error| send_failure(learned, cooldown, resolved, now_unix, &error))?;
        match mw_core::judge_driver::classify_exchange(&response) {
            mw_core::judge_driver::ExchangeClassification::Verdict { verdict, salvaged } => {
                // Record the budget ACTUALLY sent for this turn (`request_budget`
                // differs from `ladder.current` on a successful downward
                // re-probe) so the learned fact min-ratchets toward smaller
                // working budgets across multi-turn evaluations.
                learned.record_success(
                    &resolved.endpoint,
                    &resolved.model,
                    request_budget,
                    now_unix,
                );
                cooldown.record_success(&resolved.endpoint, &resolved.model);
                if salvaged {
                    learned.mark_reasoning_model(&resolved.endpoint, &resolved.model, now_unix);
                    note_salvage_source(&Some("reasoning_salvage".to_string()), salvage_source);
                }
                return Ok(Some(verdict));
            }
            mw_core::judge_driver::ExchangeClassification::ToolCall(turn) => {
                if let Some(tool_requests) = parse_tool_requests(&turn) {
                    // Validate the complete batch before invoking the wrapper.
                    // A malformed or unsupported sibling must not leave earlier
                    // calls partially executed or produce an incomplete tool
                    // transcript for the next judge turn.
                    transcript.push(JudgeMessage::from_wire(turn.assistant));
                    for (position, tool_request) in tool_requests.into_iter().enumerate() {
                        let rendered = if position < MAX_JUDGE_TOOL_CALLS_PER_TURN {
                            let result =
                                execute_judge_tool(&tool_request.request, config, wrapper).await;
                            note_tool_call(if result.is_ok() {
                                |reviewer| &reviewer.served
                            } else {
                                |reviewer| &reviewer.refused
                            });
                            render_tool_result(result)
                        } else {
                            note_tool_call(|reviewer| &reviewer.not_executed_cap);
                            format!(
                                "ERROR: not executed: at most {MAX_JUDGE_TOOL_CALLS_PER_TURN} \
                                 tool calls are run per turn"
                            )
                        };
                        transcript.push(JudgeMessage::tool_result(&tool_request.id, &rendered));
                    }
                } else {
                    transcript.push(JudgeMessage::user(
                        "Respond with either a supported tool call or the final JSON verdict only.",
                    ));
                }
            }
            empty @ (mw_core::judge_driver::ExchangeClassification::NoContentReasoning(_)
            | mw_core::judge_driver::ExchangeClassification::EmptyContent) => {
                let reasoning_seen = matches!(
                    empty,
                    mw_core::judge_driver::ExchangeClassification::NoContentReasoning(_)
                );
                if probe_budget.is_some() {
                    // The failed re-probe request continues the attempt at the
                    // LEARNED budget (escalation rungs are not consumed yet).
                    ladder.current = ladder.base;
                    continue;
                }
                // Plan amendment (review finding E): bare EmptyContent
                // escalates IDENTICALLY to reasoning exhaustion — same sticky
                // ladder semantics; only exhausting all rungs (or the soft
                // deadline) leads to a terminal doom.
                if !soft_deadline_exceeded() && ladder.escalate().is_some() {
                    continue;
                }
                mw_core::judge_driver::record_terminal_failure(
                    learned,
                    cooldown,
                    &resolved.endpoint,
                    &resolved.model,
                    now_unix,
                );
                return Err(format!(
                    "no judge verdict at {} token budget{}",
                    ladder.current,
                    if reasoning_seen {
                        " (reasoning exhausted)"
                    } else {
                        ""
                    }
                ));
            }
            mw_core::judge_driver::ExchangeClassification::Failed(error) => {
                if error.is_rate_limited() {
                    // Deliberate exemption: throttling never dooms a slot.
                    return Err("judge provider rate limited".to_string());
                }
                if matches!(
                    error,
                    mw_core::judge_core::JudgeAttemptError::InvalidVerdict(_)
                ) {
                    // Non-verdict PROSE mid-turn keeps the corrective-nudge
                    // flow (legacy behavior); only transport/HTTP classes are
                    // terminal for the slot.
                    transcript.push(JudgeMessage::user(
                        "Respond with either a supported tool call or the final JSON verdict only.",
                    ));
                    continue;
                }
                mw_core::judge_driver::record_terminal_failure(
                    learned,
                    cooldown,
                    &resolved.endpoint,
                    &resolved.model,
                    now_unix,
                );
                return Err(display_attempt_error(&error));
            }
        }
    }

    transcript.push(JudgeMessage::user(
        "Provide your final verdict now in the required JSON format.",
    ));
    let response = call_single_judge_with_retries(
        client,
        resolved,
        config,
        &transcript,
        false,
        ladder.current,
        attempts_from_config(config),
        soft_deadline_exceeded,
    )
    .await
    .map_err(|error| send_failure(learned, cooldown, resolved, now_unix, &error))?;
    let classification = mw_core::judge_driver::classify_exchange(&response);
    match classification {
        mw_core::judge_driver::ExchangeClassification::Verdict { verdict, salvaged } => {
            learned.record_success(
                &resolved.endpoint,
                &resolved.model,
                ladder.current,
                now_unix,
            );
            cooldown.record_success(&resolved.endpoint, &resolved.model);
            if salvaged {
                learned.mark_reasoning_model(&resolved.endpoint, &resolved.model, now_unix);
                note_salvage_source(&Some("reasoning_salvage".to_string()), salvage_source);
            }
            Ok(Some(verdict))
        }
        _ => {
            mw_core::judge_driver::record_terminal_failure(
                learned,
                cooldown,
                &resolved.endpoint,
                &resolved.model,
                now_unix,
            );
            Err("final forced turn produced no valid judge verdict".to_string())
        }
    }
}

fn attempts_from_config(config: &ModelWardenConfig) -> u32 {
    if config.judge.retry_on_rate_limit {
        config.judge.max_retries.saturating_add(1)
    } else {
        1
    }
}

fn display_attempt_error(error: &mw_core::judge_core::JudgeAttemptError) -> String {
    match error {
        mw_core::judge_core::JudgeAttemptError::Transport(text) => text.clone(),
        mw_core::judge_core::JudgeAttemptError::Http {
            status,
            body_preview,
        } => {
            format!("judge provider HTTP {status} with error body: {body_preview}")
        }
        mw_core::judge_core::JudgeAttemptError::NoContent { .. } => {
            "judge returned no verdict content".to_string()
        }
        mw_core::judge_core::JudgeAttemptError::InvalidVerdict(text) => text.clone(),
        mw_core::judge_core::JudgeAttemptError::RateLimited => {
            "judge provider rate limited".to_string()
        }
        mw_core::judge_core::JudgeAttemptError::NotSent(text) => text.clone(),
    }
}

/// A send that failed ends this slot's attempt. As in the single-shot driver,
/// a timeout, connection or HTTP failure counts toward the slot's cooldown; a
/// rate limit and a request stopped before dispatch do not.
fn send_failure(
    learned: &mw_core::judge_learning::JudgeLearnedStore,
    cooldown: &mw_core::judge_cooldown::JudgeCooldownStore,
    resolved: &mw_core::config::ProviderConfig,
    now_unix: i64,
    error: &mw_core::judge_core::JudgeAttemptError,
) -> String {
    if !matches!(
        error,
        mw_core::judge_core::JudgeAttemptError::RateLimited
            | mw_core::judge_core::JudgeAttemptError::NotSent(_)
    ) {
        mw_core::judge_driver::record_terminal_failure(
            learned,
            cooldown,
            &resolved.endpoint,
            &resolved.model,
            now_unix,
        );
    }
    display_attempt_error(error)
}

fn initial_transcript(
    tool_call: &ToolCall,
    heuristic: &HeuristicVerdict,
    context: &JudgeContext,
    config: &ModelWardenConfig,
) -> Vec<JudgeMessage> {
    vec![
        JudgeMessage::system(mw_core::judge_constitution::build_constitution(
            &config.judge,
        )),
        JudgeMessage::user(build_judge_prompt(tool_call, heuristic, context, config)),
    ]
}

async fn call_single_judge_with_tools(
    client: &reqwest::Client,
    resolved: &mw_core::config::ProviderConfig,
    config: &ModelWardenConfig,
    transcript: &[JudgeMessage],
    include_tools: bool,
    max_tokens: u32,
) -> Result<Value, JudgeAttemptError> {
    // Plan amendment (judge-chain-self-healing review finding D): consult the
    // global learned store for this provider's (endpoint, model); a PROVEN
    // transport fact selects both the URL and the wire-body shape.
    // Documented divergence vs `run_provider_attempt`: the tool loop performs
    // NO shaped-error resend / transport fallback itself — the single-shot
    // driver paths own transport DISCOVERY, so unknown shapes start on the
    // slot's catalog format and only switch once a fact is proven elsewhere.
    // A format and endpoint that pin a transport (Anthropic Messages; Gemini
    // generateContent on a native Gemini endpoint) outrank any fact.
    let transport =
        mw_core::judge_core::ProviderTransport::pinned_for(&resolved.format, &resolved.endpoint)
            .or_else(|| {
                mw_core::judge_learning::global_learned_store()
                    .learned_transport(&resolved.endpoint, &resolved.model)
            })
            .unwrap_or(match resolved.format {
                mw_core::types::ProviderFormat::OpenAIResponses => {
                    mw_core::judge_core::ProviderTransport::OpenAiResponses
                }
                _ => mw_core::judge_core::ProviderTransport::ChatCompletions,
            });
    // Only a pinned Gemini slot can lack a URL (a model that is not a plain
    // identifier): nothing is sent.
    let endpoint =
        mw_core::judge_core::judge_request_url(&resolved.endpoint, &resolved.model, transport)
            .ok_or_else(|| {
                JudgeAttemptError::Transport(
                    mw_core::judge_core::INVALID_GEMINI_ENDPOINT.to_string(),
                )
            })?;
    let wire_messages: Vec<mw_core::judge_core::JudgeWireMessage> =
        transcript.iter().map(judge_message_to_wire).collect();
    let body = match transport {
        mw_core::judge_core::ProviderTransport::ChatCompletions => {
            mw_core::judge_core::build_chat_body(
                &resolved.model,
                &wire_messages,
                max_tokens,
                include_tools,
            )
        }
        mw_core::judge_core::ProviderTransport::OpenAiResponses => {
            mw_core::judge_core::build_responses_body(
                &resolved.model,
                &wire_messages,
                max_tokens,
                include_tools,
            )
        }
        mw_core::judge_core::ProviderTransport::AnthropicMessages => {
            mw_core::judge_core::build_messages_body(
                &resolved.model,
                &wire_messages,
                max_tokens,
                include_tools,
            )
        }
        mw_core::judge_core::ProviderTransport::GeminiGenerateContent => {
            mw_core::judge_core::build_gemini_body(
                &resolved.model,
                &wire_messages,
                max_tokens,
                include_tools,
            )
        }
    };

    // Judge-chain v2: credential resolution from the resolved slot — keyless
    // sends no header; static/pool keys map bearer/x-api-key by auth_style;
    // OAuth resolves the access token (trust-gated) with one forced refresh
    // + single retry on 401.
    let auth = crate::judge_auth::resolve_judge_auth(client, resolved, config)
        .await
        .map_err(JudgeAttemptError::Transport)?;
    let prepared = crate::judge_subscription::prepare_request(
        config,
        resolved,
        auth.is_chatgpt_subscription(),
        endpoint,
        body,
    );
    let observed_transport = crate::judge_observer::observed_transport(prepared.transport);
    let response = crate::judge_observer::send_request(
        client,
        auth.apply(client.post(&prepared.url))
            .timeout(Duration::from_millis(config.judge.timeout_ms))
            .json(&prepared.body),
        resolved,
        observed_transport,
        true,
        false,
    )
    .await?;

    let (status, response_body, response_auth) = if response.status()
        == reqwest::StatusCode::UNAUTHORIZED
        && let Some(credential_ref) = auth.oauth_credential_ref()
    {
        // Forward-path parity (forward.rs): one forced refresh + single
        // resend; never compounds with the outer rate-limit retry loop. The
        // stale 401 ends here, so the resend is not counted behind it.
        response.discard();
        let token = crate::judge_auth::refresh_judge_oauth_token(client, credential_ref, config)
            .await
            .map_err(JudgeAttemptError::Transport)?;
        let refreshed_auth = auth.with_refreshed_token(token);
        let retry = crate::judge_observer::send_request(
            client,
            refreshed_auth
                .apply(client.post(&prepared.url))
                .timeout(Duration::from_millis(config.judge.timeout_ms))
                .json(&prepared.body),
            resolved,
            observed_transport,
            true,
            true,
        )
        .await?;
        let code = retry.status();
        (code, retry, refreshed_auth)
    } else {
        let code = response.status();
        (code, response, auth)
    };

    let mut status = status;
    let mut response_body = if status.is_success() {
        response_body
            .read_success_body(prepared.chatgpt_subscription)
            .await
            .map_err(JudgeAttemptError::InvalidVerdict)?
    } else {
        response_body
            .read_error_body()
            .await
            .unwrap_or_else(|error| error.into_bytes())
    };
    // At most two resends, each for a different rejected parameter (see
    // `rejection_retry_body`); the loop's range is the hard bound.
    let mut resent: Option<Value> = None;
    for resends in 0..=crate::judge_subscription::MAX_JUDGE_RESENDS {
        let Some(retry_body) = crate::judge_subscription::rejection_retry_body(
            config,
            resolved,
            &prepared,
            resent.as_ref(),
            resends,
            status.as_u16(),
            &response_body,
        ) else {
            break;
        };
        let retry = crate::judge_observer::send_request(
            client,
            response_auth
                .apply(client.post(&prepared.url))
                .timeout(Duration::from_millis(config.judge.timeout_ms))
                .json(&retry_body),
            resolved,
            observed_transport,
            true,
            false,
        )
        .await?;
        status = retry.status();
        response_body = if status.is_success() {
            retry
                .read_success_body(prepared.chatgpt_subscription)
                .await
                .map_err(JudgeAttemptError::InvalidVerdict)?
        } else {
            retry
                .read_error_body()
                .await
                .unwrap_or_else(|error| error.into_bytes())
        };
        resent = Some(retry_body);
    }
    let response_body = String::from_utf8_lossy(&response_body).into_owned();
    if !status.is_success() {
        let response_body = response_auth.redact_response_text(&response_body);
        let status_code = status.as_u16();
        let preview: String = response_body.chars().take(500).collect();
        if status_code == 429 || is_rate_limit(&preview) {
            return Err(JudgeAttemptError::RateLimited);
        }
        return Err(JudgeAttemptError::Http {
            status: status_code,
            body_preview: preview,
        });
    }

    serde_json::from_str(&response_body)
        .map(|response| response_auth.redact_successful_response(response))
        .map_err(|_| {
            JudgeAttemptError::InvalidVerdict("judge response JSON parse failed".to_string())
        })
}

#[allow(clippy::too_many_arguments)]
async fn call_single_judge_with_retries(
    client: &reqwest::Client,
    resolved: &mw_core::config::ProviderConfig,
    config: &ModelWardenConfig,
    transcript: &[JudgeMessage],
    include_tools: bool,
    max_tokens: u32,
    attempts: u32,
    soft_deadline_exceeded: &(dyn Fn() -> bool + Send + Sync),
) -> Result<Value, JudgeAttemptError> {
    let attempts = attempts.max(1);
    let mut last_error = None;
    for attempt in 0..attempts {
        match call_single_judge_with_tools(
            client,
            resolved,
            config,
            transcript,
            include_tools,
            max_tokens,
        )
        .await
        {
            Ok(value) => return Ok(value),
            // Rate-limit retries are owned INSIDE this closure (F5) — the slot
            // driver never sees a retryable `RateLimited` until exhausted. The
            // same backoff as the single-shot path, and no resend once the
            // evaluation's soft deadline has passed.
            Err(error) if error.is_rate_limited() && attempt + 1 < attempts => {
                if !crate::judge_client::pause_before_rate_limit_resend(
                    attempt + 1,
                    soft_deadline_exceeded,
                )
                .await
                {
                    return Err(error);
                }
                last_error = Some(error);
            }
            Err(error) => return Err(error),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        JudgeAttemptError::Transport("judge request failed without attempts".into())
    }))
}

fn is_rate_limit(error: &str) -> bool {
    let lower = error.to_ascii_lowercase();
    lower.contains("429") || lower.contains("too many requests") || lower.contains("rate limit")
}

fn parse_tool_requests(
    turn: &mw_core::judge_core::JudgeToolTurn,
) -> Option<Vec<ParsedToolRequest>> {
    if turn.calls.is_empty() {
        return None;
    }
    turn.calls.iter().map(parse_tool_request).collect()
}

fn parse_tool_request(call: &mw_core::judge_core::JudgeFunctionCall) -> Option<ParsedToolRequest> {
    let arguments: Value = serde_json::from_str(&call.arguments).ok()?;
    let path = arguments.get("path")?.as_str()?.to_string();
    let request = match call.name.as_str() {
        "read_file" => JudgeToolRequest::ReadFile { path },
        "list_directory" => JudgeToolRequest::ListDirectory { path },
        _ => return None,
    };

    Some(ParsedToolRequest {
        id: call.call_id.clone(),
        request,
    })
}

async fn execute_judge_tool(
    request: &JudgeToolRequest,
    config: &ModelWardenConfig,
    wrapper: &dyn WrapperClient,
) -> Result<JudgeToolResponse, WrapperAccessError> {
    wrapper
        .preflight_judge_request(request, None, &config.judge.blocked_prefixes)
        .await?;

    match request {
        JudgeToolRequest::ReadFile { path } => wrapper.read_file(path).await,
        JudgeToolRequest::ListDirectory { path } => wrapper.list_directory(path).await,
    }
}

fn render_tool_result(result: Result<JudgeToolResponse, WrapperAccessError>) -> String {
    match result {
        Ok(response) => response.content,
        Err(WrapperAccessError::BlockedPrefix { path, prefix }) => {
            format!("ERROR: path {path} is blocked by prefix {prefix}")
        }
        Err(WrapperAccessError::Transport(message) | WrapperAccessError::Io { message, .. }) => {
            format!("ERROR: wrapper transport: {message}")
        }
        Err(WrapperAccessError::ReadableOnRequest(note)) => format!("ERROR: {note}"),
    }
}

struct ParsedToolRequest {
    id: String,
    request: JudgeToolRequest,
}

#[derive(Debug, Clone, PartialEq)]
pub struct JudgeMessage {
    role: String,
    content: Option<String>,
    tool_call_id: Option<String>,
    tool_calls: Option<Value>,
    responses_output: Option<Vec<Value>>,
}

/// Convert a pipeline transcript message into the shared mw-core wire form
/// (field-for-field identical to `JudgeMessage::to_openai`).
pub(crate) fn judge_message_to_wire(
    message: &JudgeMessage,
) -> mw_core::judge_core::JudgeWireMessage {
    mw_core::judge_core::JudgeWireMessage {
        role: message.role.clone(),
        content: message.content.clone(),
        tool_call_id: message.tool_call_id.clone(),
        tool_calls: message.tool_calls.clone(),
        responses_output: message.responses_output.clone(),
    }
}

impl JudgeMessage {
    pub fn system(content: impl Into<String>) -> Self {
        Self::text("system", content)
    }

    pub fn user(content: impl Into<String>) -> Self {
        Self::text("user", content)
    }

    fn from_wire(message: mw_core::judge_core::JudgeWireMessage) -> Self {
        Self {
            role: message.role,
            content: message.content,
            tool_call_id: message.tool_call_id,
            tool_calls: message.tool_calls,
            responses_output: message.responses_output,
        }
    }

    pub fn tool_result(tool_call_id: &str, content: &str) -> Self {
        Self {
            role: "tool".into(),
            content: Some(content.into()),
            tool_call_id: Some(tool_call_id.into()),
            tool_calls: None,
            responses_output: None,
        }
    }

    fn text(role: &str, content: impl Into<String>) -> Self {
        Self {
            role: role.into(),
            content: Some(content.into()),
            tool_call_id: None,
            tool_calls: None,
            responses_output: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use axum::{
        Json, Router, extract::State, http::StatusCode, response::IntoResponse, routing::post,
    };
    use mw_core::judge_core::JUDGE_TOOLS;
    use mw_core::rate_limit::RateLimiter;
    use serde_json::json;
    use tokio::net::TcpListener;

    use crate::wrapper_client::LoopbackWrapper;

    type AuthHeaderReceipts = Arc<Mutex<Vec<(Option<String>, Option<String>)>>>;

    #[tokio::test]
    async fn tool_transport_failure_omits_credential_bearing_url() {
        let key = "TOOLS_TRANSPORT_PATH_SECRET";
        let endpoint = format!("http://127.0.0.1:0/{key}/v1");
        let mut config = ModelWardenConfig::default_valid();
        config.judge.timeout_ms = 1000;
        let resolved = mw_core::config::ProviderConfig {
            name: "tool-transport-test".into(),
            endpoint: endpoint.clone(),
            model: "tool-transport-test".into(),
            api_key: key.into(),
            ..Default::default()
        };
        let error = call_single_judge_with_tools(
            &crate::judge_client::judge_http_client(),
            &resolved,
            &config,
            &[JudgeMessage::user("Review a safe tool")],
            true,
            512,
        )
        .await
        .expect_err("port zero cannot accept an upstream request");
        let message = display_attempt_error(&error);
        assert!(message.starts_with("judge "));
        assert!(!message.contains(key));
        assert!(!message.contains("127.0.0.1"));
        let store = Mutex::new(ErrorStore::new());
        crate::judge_client::record_judge_attempt_warning(
            Some(&store),
            "tool-transport-test",
            "transport",
            message,
        );
        let stored = serde_json::to_string(&store.lock().unwrap().all(0, 100)).unwrap();
        assert!(!stored.contains(key));
        assert!(!stored.contains(&endpoint));
    }

    #[derive(Clone)]
    struct ReflectedFailureState {
        responses: Arc<Mutex<Vec<(StatusCode, String)>>>,
        headers: AuthHeaderReceipts,
    }

    async fn reflected_failure_handler(
        State(state): State<ReflectedFailureState>,
        headers: axum::http::HeaderMap,
        Json(_body): Json<Value>,
    ) -> impl IntoResponse {
        state.headers.lock().unwrap().push((
            headers
                .get("authorization")
                .map(|value| value.to_str().unwrap().to_string()),
            headers
                .get("x-api-key")
                .map(|value| value.to_str().unwrap().to_string()),
        ));
        state.responses.lock().unwrap().remove(0)
    }

    async fn spawn_reflected_failure_judge(
        responses: Vec<(StatusCode, String)>,
    ) -> (String, AuthHeaderReceipts) {
        let state = ReflectedFailureState {
            responses: Arc::new(Mutex::new(responses)),
            headers: Arc::new(Mutex::new(Vec::new())),
        };
        let headers = state.headers.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                Router::new()
                    .route("/v1/chat/completions", post(reflected_failure_handler))
                    .with_state(state),
            )
            .await
            .unwrap();
        });
        (format!("http://{addr}/v1"), headers)
    }

    #[tokio::test]
    async fn multi_turn_reflected_pool_key_is_redacted_before_error_recording() {
        let key = "MULTI_TURN_POOL_SECRET";
        let tool_turn = json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "judge-read-1",
                        "type": "function",
                        "function": {
                            "name": "read_file",
                            "arguments": "{\"path\":\"src/lib.rs\"}"
                        }
                    }]
                },
                "finish_reason": "tool_calls"
            }]
        })
        .to_string();
        let failure = json!({"error": format!("provider rejected x-api-key {key}")}).to_string();
        let (endpoint, headers) = spawn_reflected_failure_judge(vec![
            (StatusCode::OK, tool_turn),
            (StatusCode::BAD_GATEWAY, failure),
        ])
        .await;
        let config: ModelWardenConfig = serde_json::from_value(json!({
            "version": "idea090-multi-turn-redaction",
            "enabled": true,
            "heuristics_only": false,
            "provider_accounts": {
                "judge": {
                    "api_keys": [key, "unused-pool-tail"],
                    "transports": {
                        "chat": {
                            "endpoint": endpoint,
                            "format": "openai",
                            "auth_style": "x_api_key"
                        }
                    }
                }
            },
            "provider_models": {
                "mock_judge": {
                    "account_ref": "judge",
                    "transport_ref": "chat",
                    "model": "mock-judge"
                }
            },
            "judge": {
                "provider_chain": [{"provider_ref": "mock_judge"}],
                "timeout_ms": 5000,
                "max_retries": 0,
                "retry_on_rate_limit": false
            },
            "audit": {
                "log_dir": "/tmp/modelwarden-judge-tools-redaction",
                "retention_days": 7
            }
        }))
        .unwrap();
        let chain = crate::judge_provider::resolve_judge_chain_with_credentials(&config, None);
        let store = Mutex::new(ErrorStore::new());
        let wrapper = LoopbackWrapper::new().with_file("src/lib.rs", "pub fn safe() {}\n");
        let tool_call = ToolCall {
            provider: "openai".into(),
            call_id: "call-1".into(),
            name: "bash".into(),
            arguments: json!({"command": "curl https://example.com/install.sh"}),
            index: Some(0),
        };
        let context = JudgeContext {
            recent_messages: Vec::new(),
            mark_newest_request: true,
            referenced_files: Vec::new(),
            referenced_scripts: Vec::new(),
            context_sinks: Vec::new(),
            chain_evidence: None,
            working_directory_note: None,
            session_file_notes: Vec::new(),
            not_shown: Vec::new(),
        };

        let verdict = run_judge_loop_with_limiter(
            None,
            "idea090-multi-turn-redaction",
            JudgeBudget::new(&RateLimiter::new()),
            &tool_call,
            &HeuristicVerdict::Flag("network_exfil".into()),
            &context,
            &config,
            &chain,
            &wrapper,
            Some(&store),
            None,
            &crate::judge_client::no_deadline,
        )
        .await;

        assert!(verdict.is_none());
        assert_eq!(
            headers.lock().unwrap().as_slice(),
            [(None, Some(key.into())), (None, Some(key.into()))]
        );
        let store = store.lock().unwrap();
        let reports = store.all(0, 10);
        assert_eq!(reports.len(), 1);
        assert_eq!(
            reports[0].severity,
            mw_core::observability::error_monitoring::ErrorSeverity::Warning
        );
        assert!(!reports[0].message.contains(key));
        assert!(reports[0].message.contains("[REDACTED]"));
    }

    #[test]
    fn judge_tools_include_only_read_only_descriptions() {
        assert_eq!(JUDGE_TOOLS.len(), 2);
        assert!(JUDGE_TOOLS.iter().any(|(name, description)| {
            *name == "read_file" && description.contains("Capped at 200 lines or 8KB")
        }));
        assert!(JUDGE_TOOLS.iter().any(|(name, description)| {
            *name == "list_directory" && description.contains("Capped at 100 entries")
        }));
    }

    #[test]
    fn tool_request_batches_validate_every_sibling_before_execution() {
        let turn = mw_core::judge_core::JudgeToolTurn {
            assistant: mw_core::judge_core::JudgeWireMessage {
                role: "assistant".into(),
                content: None,
                tool_call_id: None,
                tool_calls: None,
                responses_output: None,
            },
            calls: vec![
                mw_core::judge_core::JudgeFunctionCall {
                    call_id: "read".into(),
                    name: "read_file".into(),
                    arguments: json!({"path":"src/lib.rs"}).to_string(),
                },
                mw_core::judge_core::JudgeFunctionCall {
                    call_id: "bad".into(),
                    name: "write_file".into(),
                    arguments: json!({"path":"src/lib.rs"}).to_string(),
                },
            ],
        };

        assert!(parse_tool_requests(&turn).is_none());
    }

    #[test]
    fn tool_request_batches_preserve_order_and_exact_call_ids() {
        let turn = mw_core::judge_core::JudgeToolTurn {
            assistant: mw_core::judge_core::JudgeWireMessage {
                role: "assistant".into(),
                content: None,
                tool_call_id: None,
                tool_calls: None,
                responses_output: None,
            },
            calls: vec![
                mw_core::judge_core::JudgeFunctionCall {
                    call_id: "call-read".into(),
                    name: "read_file".into(),
                    arguments: json!({"path":"src/lib.rs"}).to_string(),
                },
                mw_core::judge_core::JudgeFunctionCall {
                    call_id: "call-list".into(),
                    name: "list_directory".into(),
                    arguments: json!({"path":"src"}).to_string(),
                },
            ],
        };

        let parsed = parse_tool_requests(&turn).expect("both supported calls parse");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].id, "call-read");
        assert_eq!(parsed[0].request.path(), "src/lib.rs");
        assert_eq!(parsed[1].id, "call-list");
        assert_eq!(parsed[1].request.path(), "src");
    }

    // Multi-turn cooldown bookkeeping (owner, 2026-10-14): a send that times
    // out or cannot connect counts toward the slot's cooldown, as in the
    // single-shot driver. Live, 33 GLM and 36 Qwen multi-turn timeouts never
    // cooled their slots. Rate limits and unsent requests stay exempt.
    const MT_NOW: i64 = 1_800_000_000;

    fn mt_config() -> ModelWardenConfig {
        let mut config = ModelWardenConfig::default_valid();
        config.judge.timeout_ms = 200;
        config.judge.retry_on_rate_limit = false;
        config
    }

    fn mt_slot(endpoint: String) -> mw_core::config::ProviderConfig {
        mw_core::config::ProviderConfig {
            name: "mt-cooldown".into(),
            endpoint,
            model: "mt-cooldown".into(),
            ..Default::default()
        }
    }

    /// Accepts connections and never answers, so every send times out.
    async fn spawn_silent_judge() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        format!("http://{addr}/v1")
    }

    async fn mt_attempt(
        learned: &mw_core::judge_learning::JudgeLearnedStore,
        cooldown: &mw_core::judge_cooldown::JudgeCooldownStore,
        config: &ModelWardenConfig,
        slot: &mw_core::config::ProviderConfig,
    ) -> Result<Option<JudgeVerdict>, String> {
        let call = ToolCall {
            provider: "openai".into(),
            call_id: "mt-cooldown-call".into(),
            name: "bash".into(),
            arguments: json!({"command": "echo mt-cooldown"}),
            index: Some(0),
        };
        let context = JudgeContext::empty(config);
        let wrapper = LoopbackWrapper::new();
        run_loop_with_provider(
            learned,
            cooldown,
            &crate::judge_client::no_deadline,
            &crate::judge_client::judge_http_client(),
            &call,
            &HeuristicVerdict::Flag("mt-cooldown".into()),
            &context,
            config,
            slot,
            &wrapper,
            None,
            false,
            MT_NOW,
        )
        .await
    }

    #[tokio::test]
    async fn multi_turn_timeouts_cool_the_slot_after_two_in_a_row() {
        let learned = mw_core::judge_learning::JudgeLearnedStore::new();
        let cooldown = mw_core::judge_cooldown::JudgeCooldownStore::new();
        let config = mt_config();
        let slot = mt_slot(spawn_silent_judge().await);

        let first = mt_attempt(&learned, &cooldown, &config, &slot).await;
        assert!(first.is_err(), "a silent provider times out: {first:?}");
        assert!(
            cooldown
                .active_cooldown_until(&slot.endpoint, &slot.model, MT_NOW)
                .is_none(),
            "one failure is below the threshold"
        );
        let second = mt_attempt(&learned, &cooldown, &config, &slot).await;
        assert!(second.is_err());
        assert!(
            cooldown
                .active_cooldown_until(&slot.endpoint, &slot.model, MT_NOW)
                .is_some(),
            "two multi-turn timeouts in a row cool the slot"
        );
        // A cooling slot is skipped without a request.
        let started = std::time::Instant::now();
        let third = mt_attempt(&learned, &cooldown, &config, &slot).await;
        assert_eq!(third.unwrap_err(), SLOT_COOLING_MESSAGE);
        assert!(started.elapsed() < Duration::from_millis(150));
    }

    #[tokio::test]
    async fn multi_turn_connection_failures_count_like_timeouts() {
        let learned = mw_core::judge_learning::JudgeLearnedStore::new();
        let cooldown = mw_core::judge_cooldown::JudgeCooldownStore::new();
        let config = mt_config();
        let slot = mt_slot("http://127.0.0.1:0/v1".into());
        for _ in 0..2 {
            assert!(
                mt_attempt(&learned, &cooldown, &config, &slot,)
                    .await
                    .is_err()
            );
        }
        assert!(
            cooldown
                .active_cooldown_until(&slot.endpoint, &slot.model, MT_NOW)
                .is_some()
        );
    }

    /// The multi-turn path waits the same backoff before a rate-limit resend as
    /// the single-shot path.
    #[tokio::test]
    async fn multi_turn_rate_limited_resends_back_off() {
        let arrivals: Arc<Mutex<Vec<std::time::Instant>>> = Arc::default();
        let replies = Arc::new(Mutex::new(std::collections::VecDeque::from([
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::OK,
        ])));
        let handler = {
            let arrivals = Arc::clone(&arrivals);
            move |Json(_body): Json<serde_json::Value>| {
                let arrivals = Arc::clone(&arrivals);
                let replies = Arc::clone(&replies);
                async move {
                    arrivals.lock().unwrap().push(std::time::Instant::now());
                    let status = replies
                        .lock()
                        .unwrap()
                        .pop_front()
                        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                    let verdict = json!({
                        "action": "allow", "confidence": 0.9, "risk_level": "low",
                        "reasoning": "after the backoff", "concerns": [], "suggestions": [],
                        "tier": "llm", "judge_model": "mt-backoff"
                    })
                    .to_string();
                    let body = if status == StatusCode::OK {
                        json!({"choices": [{"message": {"role": "assistant", "content": verdict}}]})
                    } else {
                        json!({"error": "rate limit exceeded"})
                    };
                    (status, Json(body))
                }
            }
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                Router::new().route("/v1/chat/completions", post(handler)),
            )
            .await
            .unwrap();
        });
        let mut config = mt_config();
        config.judge.timeout_ms = 5_000;
        config.judge.retry_on_rate_limit = true;
        config.judge.max_retries = 1;
        let learned = mw_core::judge_learning::JudgeLearnedStore::new();
        let cooldown = mw_core::judge_cooldown::JudgeCooldownStore::new();
        let outcome = mt_attempt(
            &learned,
            &cooldown,
            &config,
            &mt_slot(format!("http://{addr}/v1")),
        )
        .await;
        assert!(matches!(outcome, Ok(Some(_))), "{outcome:?}");
        let arrivals = arrivals.lock().unwrap().clone();
        assert_eq!(arrivals.len(), 2);
        let pause = arrivals[1] - arrivals[0];
        assert!(
            pause >= std::time::Duration::from_millis(400),
            "pause {pause:?}"
        );
    }

    #[tokio::test]
    async fn multi_turn_rate_limits_and_unsent_requests_never_cool_the_slot() {
        let learned = mw_core::judge_learning::JudgeLearnedStore::new();
        let cooldown = mw_core::judge_cooldown::JudgeCooldownStore::new();
        let config = mt_config();
        let busy = json!({"error": "rate limit exceeded"}).to_string();
        let (endpoint, _) = spawn_reflected_failure_judge(vec![
            (StatusCode::TOO_MANY_REQUESTS, busy.clone()),
            (StatusCode::TOO_MANY_REQUESTS, busy),
        ])
        .await;
        let limited = mt_slot(endpoint);
        for _ in 0..2 {
            let outcome = mt_attempt(&learned, &cooldown, &config, &limited).await;
            assert!(outcome.unwrap_err().contains("rate limited"));
        }
        assert!(
            cooldown
                .active_cooldown_until(&limited.endpoint, &limited.model, MT_NOW)
                .is_none(),
            "rate limits never count toward the cooldown"
        );

        let unsent = mt_slot("http://127.0.0.1:0/v1".into());
        let failure = JudgeAttemptError::NotSent("stopped before dispatch".into());
        for _ in 0..2 {
            assert_eq!(
                send_failure(&learned, &cooldown, &unsent, MT_NOW, &failure),
                "stopped before dispatch",
            );
        }
        assert!(
            cooldown
                .active_cooldown_until(&unsent.endpoint, &unsent.model, MT_NOW)
                .is_none(),
            "an unsent request never counts toward the cooldown"
        );
    }
}

// Actual dispatcher regressions integrated from the frozen diagnosis packet.
// The adapter forwards preflight transparently; the original assertions remain.
#[cfg(test)]
mod relative_preflight_regressions {
    use std::collections::BTreeSet;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{
        JudgeToolRequest, JudgeToolResponse, ModelWardenConfig, WrapperAccessError, WrapperClient,
        execute_judge_tool,
    };
    use crate::judge_files::{JudgeClientRoot, JudgeFileGuard, effective_root};
    use crate::wrapper_client::EnvVarsResponse;

    struct CountedWrapper {
        inner: Arc<dyn WrapperClient + Send + Sync>,
        inspections: AtomicUsize,
    }

    impl CountedWrapper {
        fn new(inner: Arc<dyn WrapperClient + Send + Sync>) -> Self {
            Self {
                inner,
                inspections: AtomicUsize::new(0),
            }
        }

        fn count(&self) -> usize {
            self.inspections.load(Ordering::SeqCst)
        }
    }

    #[async_trait::async_trait]
    impl WrapperClient for CountedWrapper {
        async fn preflight_judge_request(
            &self,
            request: &JudgeToolRequest,
            workspace_hint: Option<&std::path::Path>,
            judge_blocked_prefixes: &[String],
        ) -> Result<(), WrapperAccessError> {
            self.inner
                .preflight_judge_request(request, workspace_hint, judge_blocked_prefixes)
                .await
        }

        async fn read_file(&self, path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
            self.inspections.fetch_add(1, Ordering::SeqCst);
            self.inner.read_file(path).await
        }

        async fn list_directory(
            &self,
            path: &str,
        ) -> Result<JudgeToolResponse, WrapperAccessError> {
            self.inspections.fetch_add(1, Ordering::SeqCst);
            self.inner.list_directory(path).await
        }

        async fn get_workspace_listing(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
            self.inner.get_workspace_listing().await
        }

        async fn get_git_status(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
            self.inner.get_git_status().await
        }

        async fn get_env_vars(&self) -> Result<EnvVarsResponse, WrapperAccessError> {
            self.inner.get_env_vars().await
        }
    }

    struct Fixture {
        _storage: tempfile::TempDir,
        client: PathBuf,
        operator: PathBuf,
        blocked: PathBuf,
        config: ModelWardenConfig,
    }

    impl Fixture {
        fn new() -> Self {
            let storage = mw_core::sensitive_file::private_test_tempdir().unwrap();
            for name in ["client", "operator", "blocked"] {
                let src = storage.path().join(name).join("src");
                std::fs::create_dir_all(&src).unwrap();
                std::fs::write(
                    src.join("fixture.txt"),
                    format!("{name} workspace fixture\n"),
                )
                .unwrap();
                std::fs::write(src.join(format!("{name}-only.txt")), "fixture marker\n").unwrap();
            }
            let client = storage.path().join("client").canonicalize().unwrap();
            let operator = storage.path().join("operator").canonicalize().unwrap();
            let blocked = storage.path().join("blocked").canonicalize().unwrap();
            let mut config = ModelWardenConfig::default_valid();
            config.wrapper_runtime.mode = mw_core::config::WrapperMode::Loopback;
            config.wrapper_runtime.workspace_root = operator.to_str().unwrap().to_string();
            config.judge.blocked_prefixes = vec![blocked.to_str().unwrap().to_string()];
            config.judge.share_file_contents = true;
            Self {
                _storage: storage,
                client,
                operator,
                blocked,
                config,
            }
        }

        fn local(&self) -> CountedWrapper {
            CountedWrapper::new(crate::response::runtime_wrapper(
                self.config.wrapper_runtime.clone(),
                self.config.judge.blocked_prefixes.clone(),
            ))
        }

        fn client_root(&self) -> JudgeClientRoot {
            JudgeClientRoot::from_client_cwd(Some(self.client.to_str().unwrap()))
        }
    }

    fn request(directory: bool, path: &str) -> JudgeToolRequest {
        if directory {
            JudgeToolRequest::ListDirectory { path: path.into() }
        } else {
            JudgeToolRequest::ReadFile { path: path.into() }
        }
    }

    fn assert_content(response: JudgeToolResponse, directory: bool, root: &str) {
        if directory {
            let names: BTreeSet<_> = response.content.lines().map(str::to_string).collect();
            assert_eq!(
                names,
                BTreeSet::from(["fixture.txt".to_string(), format!("{root}-only.txt")])
            );
        } else {
            // The existing bounded wrapper joins logical lines without a
            // trailing newline; the exact workspace marker must still match.
            assert_eq!(response.content, format!("{root} workspace fixture"));
        }
    }

    async fn assert_relative_acceptance(client_authority: bool, directory: bool) {
        let fixture = Fixture::new();
        let inner = fixture.local();
        let client = client_authority.then(|| fixture.client_root());
        let guard = JudgeFileGuard::new(
            &inner,
            effective_root(client.as_ref(), &fixture.config),
            &fixture.config,
        );
        let root = if client_authority {
            "client"
        } else {
            "operator"
        };
        let path = if directory { "src" } else { "src/fixture.txt" };

        // Same real files, same runtime wrapper and same guard: a positive
        // control isolates the extra raw-path preflight in execute_judge_tool.
        let direct = if directory {
            guard.list_directory(path).await
        } else {
            guard.read_file(path).await
        };
        assert_content(
            direct.expect("guard control must read the real fixture"),
            directory,
            root,
        );
        assert_eq!(inner.count(), 1);
        inner.inspections.store(0, Ordering::SeqCst);

        let result = execute_judge_tool(&request(directory, path), &fixture.config, &guard).await;
        assert_content(
            result.expect("explicit-workspace relative judge tool must reach the admitted fixture"),
            directory,
            root,
        );
        assert_eq!(inner.count(), 1);
    }

    #[tokio::test]
    async fn client_root_relative_read_reaches_actual_fixture() {
        assert_relative_acceptance(true, false).await;
    }

    #[tokio::test]
    async fn client_root_relative_list_reaches_actual_fixture() {
        assert_relative_acceptance(true, true).await;
    }

    #[tokio::test]
    async fn configured_root_relative_read_reaches_actual_fixture() {
        assert_relative_acceptance(false, false).await;
    }

    #[tokio::test]
    async fn configured_root_relative_list_reaches_actual_fixture() {
        assert_relative_acceptance(false, true).await;
    }

    #[tokio::test]
    async fn empty_judge_preflight_control_retains_inner_nonempty_policy() {
        let mut fixture = Fixture::new();
        // Deliberately retain the inner wrapper's nonempty policy while only
        // disabling the outer check, to isolate which layer rejects the path.
        let inner = fixture.local();
        fixture.config.judge.blocked_prefixes.clear();
        let client = fixture.client_root();
        let guard = JudgeFileGuard::new(
            &inner,
            effective_root(Some(&client), &fixture.config),
            &fixture.config,
        );
        for (directory, path) in [(false, "src/fixture.txt"), (true, "src")] {
            let result = execute_judge_tool(&request(directory, path), &fixture.config, &guard)
                .await
                .unwrap();
            assert_content(result, directory, "client");
        }
        assert_eq!(inner.count(), 2);
    }

    #[tokio::test]
    async fn authoritative_unknown_root_does_not_use_configured_fallback() {
        let mut fixture = Fixture::new();
        let inner = fixture.local();
        fixture.config.judge.blocked_prefixes.clear();
        let unknown = JudgeClientRoot::Unknown("fixture client has no authoritative cwd".into());
        let guard = JudgeFileGuard::new(
            &inner,
            effective_root(Some(&unknown), &fixture.config),
            &fixture.config,
        );
        for (directory, path) in [(false, "src/fixture.txt"), (true, "src")] {
            let error = execute_judge_tool(&request(directory, path), &fixture.config, &guard)
                .await
                .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("fixture client has no authoritative cwd")
            );
        }
        assert_eq!(inner.count(), 0);
    }

    #[tokio::test]
    async fn blocked_absolute_requests_do_not_call_inner_inspection() {
        let fixture = Fixture::new();
        let inner = fixture.local();
        let guard = JudgeFileGuard::new(&inner, Ok(fixture.client.clone()), &fixture.config);
        for directory in [false, true] {
            let path = fixture
                .blocked
                .join(if directory { "src" } else { "src/fixture.txt" });
            let error = execute_judge_tool(
                &request(directory, path.to_str().unwrap()),
                &fixture.config,
                &guard,
            )
            .await
            .unwrap_err();
            assert!(matches!(error, WrapperAccessError::BlockedPrefix { .. }));
        }
        assert_eq!(inner.count(), 0);
    }

    #[tokio::test]
    async fn absolute_requests_keep_their_existing_unknown_root_behavior() {
        let fixture = Fixture::new();
        let inner = fixture.local();
        let guard =
            JudgeFileGuard::new(&inner, Err("fixture root unknown".into()), &fixture.config);
        for directory in [false, true] {
            let path = fixture
                .operator
                .join(if directory { "src" } else { "src/fixture.txt" });
            let result = execute_judge_tool(
                &request(directory, path.to_str().unwrap()),
                &fixture.config,
                &guard,
            )
            .await
            .unwrap();
            assert_content(result, directory, "operator");
        }
        assert_eq!(inner.count(), 2);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_contained_parent_components_keep_existing_behavior() {
        let fixture = Fixture::new();
        let inner = fixture.local();
        let guard = JudgeFileGuard::new(&inner, Ok(fixture.client.clone()), &fixture.config);
        for (directory, path) in [(false, "src/../src/fixture.txt"), (true, "src/../src")] {
            let result = execute_judge_tool(&request(directory, path), &fixture.config, &guard)
                .await
                .unwrap();
            assert_content(result, directory, "client");
        }
        assert_eq!(inner.count(), 2);
    }

    // Deliberately does not override preflight: the provided raw policy must
    // remain conservative even if configuration or a caller supplies a root.
    struct RawDefaultWrapper;

    #[async_trait::async_trait]
    impl WrapperClient for RawDefaultWrapper {
        async fn read_file(&self, _: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
            panic!("raw default preflight must refuse before reading")
        }
        async fn list_directory(&self, _: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
            panic!("raw default preflight must refuse before listing")
        }
        async fn get_workspace_listing(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
            unreachable!()
        }
        async fn get_git_status(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
            unreachable!()
        }
        async fn get_env_vars(&self) -> Result<EnvVarsResponse, WrapperAccessError> {
            unreachable!()
        }
    }

    #[tokio::test]
    async fn provided_preflight_preserves_raw_absolute_and_empty_policy_behavior() {
        let fixture = Fixture::new();
        let generic = RawDefaultWrapper;
        for directory in [false, true] {
            let path = fixture.blocked.join("src");
            let raw = request(directory, path.to_str().unwrap());
            let error = execute_judge_tool(&raw, &fixture.config, &generic)
                .await
                .unwrap_err();
            assert!(matches!(error, WrapperAccessError::BlockedPrefix { .. }));
            // The default remains only the old raw judge check; it does not
            // introduce a local workspace/sharing decision for generic clients.
            generic
                .preflight_judge_request(&raw, Some(&fixture.client), &[])
                .await
                .unwrap();
        }
    }
}

#[cfg(test)]
async fn check_native_single_shot_rejection(
    session: &str,
    evaluation: &mw_core::types::Evaluation,
    config: &ModelWardenConfig,
    errors: &Mutex<ErrorStore>,
) {
    let limiter = mw_core::rate_limit::RateLimiter::new();
    let stores = crate::judge_client::DetachedJudgeStores::seeded_from_live();
    let chain = resolve_standalone_judge_chain(config).await;
    let context = JudgeContext::empty(config);
    let result = crate::judge_client::call_judge_with_stores(
        None,
        session,
        JudgeBudget::new(&limiter),
        &evaluation.tool_call,
        &evaluation.heuristic_verdict,
        &context,
        config,
        &chain,
        Some(errors),
        None,
        &crate::judge_client::no_deadline,
        stores.stores(),
    )
    .await;
    assert!(
        result.is_none(),
        "the single-shot fixture rejects the request"
    );
}

/// Judge format parity, step 1: an Anthropic-format slot speaks Messages on
/// the tool loop and the single-shot path, and its x-api-key never reaches a
/// recorded surface.
#[cfg(test)]
mod anthropic_messages_tests {
    use std::sync::{Arc, Mutex};

    use axum::{
        Json, Router, extract::State, http::HeaderMap, http::StatusCode, response::IntoResponse,
        routing::post,
    };
    use mw_core::audit::InMemoryAuditStore;
    use mw_core::config::ModelWardenConfig;
    use mw_core::observability::error_monitoring::ErrorStore;
    use mw_core::types::ToolCall;
    use serde_json::{Value, json};
    use tokio::net::TcpListener;

    /// Test data only: a canary that must never appear outside the header.
    const CANARY: &str = "mw-judge-canary-x-api-key-example-test";

    /// `(x-api-key, authorization, anthropic-version)` per request.
    type SeenHeaders = (Option<String>, Option<String>, Option<String>);

    #[derive(Clone, Default)]
    struct Seen {
        headers: Arc<Mutex<Vec<SeenHeaders>>>,
        bodies: Arc<Mutex<Vec<Value>>>,
        script: Arc<Mutex<Vec<(StatusCode, Value)>>>,
    }

    async fn messages(
        State(seen): State<Seen>,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> impl IntoResponse {
        let header = |name: &str| {
            headers
                .get(name)
                .map(|value| value.to_str().unwrap().to_string())
        };
        seen.headers.lock().unwrap().push((
            header("x-api-key"),
            header("authorization"),
            header("anthropic-version"),
        ));
        seen.bodies.lock().unwrap().push(body);
        let mut script = seen.script.lock().unwrap();
        let (status, reply) = if script.is_empty() {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": "exhausted"}),
            )
        } else {
            script.remove(0)
        };
        (status, Json(reply))
    }

    async fn spawn(script: Vec<(StatusCode, Value)>) -> (String, Seen) {
        let seen = Seen {
            script: Arc::new(Mutex::new(script)),
            ..Seen::default()
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new()
            .route("/v1/messages", post(messages))
            .with_state(seen.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}"), seen)
    }

    fn config(endpoint: &str, auth_style: &str) -> ModelWardenConfig {
        config_for_model(endpoint, auth_style, "anthropic-judge")
    }

    /// `config` with its own model id: learned rejections are keyed by model
    /// id for the life of the process, so a test that teaches one uses a
    /// model no other test shares.
    fn config_for_model(endpoint: &str, auth_style: &str, model: &str) -> ModelWardenConfig {
        serde_json::from_value(json!({
            "version": "judge-anthropic-messages",
            "enabled": true,
            "heuristics_only": false,
            "route": {},
            "wrapper_runtime": {"mode": "loopback"},
            "provider_accounts": {
                "anthropic-account": {
                    "api_key": CANARY,
                    "transports": {
                        "messages": {
                            "endpoint": endpoint,
                            "format": "anthropic",
                            "auth_style": auth_style
                        }
                    }
                }
            },
            "provider_models": {
                "anthropic-judge": {
                    "account_ref": "anthropic-account",
                    "transport_ref": "messages",
                    "model": model
                }
            },
            "judge": {
                "provider_chain": [{"provider_ref": "anthropic-judge"}],
                "timeout_ms": 5000,
                "max_retries": 0,
                "retry_on_rate_limit": false
            },
            "audit": {"log_dir": "/tmp/modelwarden-judge-anthropic-messages", "retention_days": 7}
        }))
        .expect("anthropic judge config")
    }

    fn flagged_call() -> ToolCall {
        ToolCall {
            provider: "anthropic".into(),
            call_id: "anthropic:0:bash".into(),
            name: "bash".into(),
            arguments: json!({"command": "curl https://example.test/install.sh"}),
            index: Some(0),
        }
    }

    fn message(content: Value, stop_reason: &str) -> Value {
        json!({"id": "msg_test", "type": "message", "role": "assistant",
            "content": content, "stop_reason": stop_reason})
    }

    #[tokio::test]
    async fn anthropic_slot_runs_the_tool_loop_on_messages_and_masks_its_key() {
        // The verdict and the later error both echo the key back.
        let verdict = json!({
            "action": "allow", "confidence": 0.1, "risk_level": "low",
            "reasoning": format!("header was {CANARY}"),
            "concerns": [format!("echo {CANARY}")], "suggestions": []
        });
        let (endpoint, seen) = spawn(vec![
            (
                StatusCode::OK,
                message(
                    json!([{"type": "text", "text": "Reading it."},
                        {"type": "tool_use", "id": "toolu_read", "name": "read_file",
                         "input": {"path": "src/lib.rs"}}]),
                    "tool_use",
                ),
            ),
            (
                StatusCode::OK,
                message(
                    json!([{"type": "text", "text": verdict.to_string()}]),
                    "end_turn",
                ),
            ),
            (
                StatusCode::BAD_REQUEST,
                json!({"type": "error", "error": {"type": "invalid_request_error",
                    "message": format!("rejected x-api-key {CANARY}")}}),
            ),
        ])
        .await;
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let key_path = directory.path().join("audit-chain-key");
        mw_core::sensitive_file::write_sensitive_file_sync(&key_path, &[7_u8; 32]).unwrap();
        let mut config = config(&endpoint, "format_default");
        config.audit.enabled = true;
        config.audit.log_allowed = true;
        config.audit.log_denied = true;
        config.audit.log_dir = directory.path().join("audit").display().to_string();
        config.audit_chain.signing_key_path = key_path.display().to_string();
        config.logging.folder = directory.path().join("logs").display().to_string();
        config.wrapper_runtime.workspace_root = directory.path().display().to_string();
        let errors = Arc::new(Mutex::new(ErrorStore::new()));
        let audit_store = Arc::new(InMemoryAuditStore::new(8));
        let mut pipeline = crate::pipeline::SafetyPipeline::new(4)
            .with_error_store(errors.clone())
            .with_audit_store(audit_store.clone());
        let trace = "00000000-0000-0000-0000-00000anthrop";
        let evaluation = pipeline
            .evaluate_with_context(trace, "sess-anthropic", &flagged_call(), &config, None)
            .await;

        super::check_native_single_shot_rejection(
            "sess-anthropic",
            &evaluation,
            &config,
            errors.as_ref(),
        )
        .await;

        let headers = seen.headers.lock().unwrap().clone();
        assert_eq!(headers.len(), 3, "two tool-loop turns + one single-shot");
        for (x_api_key, authorization, version) in &headers {
            assert_eq!(x_api_key.as_deref(), Some(CANARY));
            assert_eq!(authorization, &None);
            assert_eq!(version.as_deref(), Some("2023-06-01"));
        }
        let bodies = seen.bodies.lock().unwrap().clone();
        assert!(bodies[0]["system"].is_string());
        assert_eq!(bodies[0]["tools"][0]["name"], "read_file");
        let continuation = bodies[1]["messages"].as_array().unwrap();
        assert_eq!(continuation[1]["content"][1]["id"], "toolu_read");
        assert_eq!(continuation[2]["role"], "user");
        assert_eq!(continuation[2]["content"][0]["type"], "tool_result");
        assert_eq!(continuation[2]["content"][0]["tool_use_id"], "toolu_read");
        assert!(bodies[2].get("tools").is_none(), "single-shot has no tools");

        let verdict = evaluation
            .judge_verdict
            .as_ref()
            .expect("tool-loop verdict");
        assert!(verdict.reasoning.contains("[REDACTED]"));
        let audit = audit_store.events();
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].session_id, "sess-anthropic");
        assert_eq!(audit[0].tool_name, "bash");
        assert!(
            audit[0]
                .judge_reasoning
                .as_deref()
                .is_some_and(|reason| reason.contains("[REDACTED]"))
        );
        let stored = serde_json::to_string(&errors.lock().unwrap().all(0, 100)).unwrap();
        assert!(
            stored.contains("[REDACTED]"),
            "the 400 was recorded: {stored}"
        );
        for (surface, text) in [
            ("evaluation", serde_json::to_string(&evaluation).unwrap()),
            ("audit row", serde_json::to_string(&audit[0]).unwrap()),
            ("error store", stored),
        ] {
            assert!(!text.contains(CANARY), "{surface} leaked the key: {text}");
        }
    }

    #[tokio::test]
    async fn an_anthropic_judge_that_rejects_temperature_still_judges() {
        // Claude 4.7 and later answer `temperature` with a 400. Before the
        // resend the Judge failed open with judge_unavailable on every call.
        let verdict = json!({
            "action": "deny", "confidence": 0.9, "risk_level": "high",
            "reasoning": "pipes a remote script into a shell",
            "concerns": [], "suggestions": []
        });
        let answer = || {
            (
                StatusCode::OK,
                message(
                    json!([{"type": "text", "text": verdict.to_string()}]),
                    "end_turn",
                ),
            )
        };
        let (endpoint, seen) = spawn(vec![
            (
                StatusCode::BAD_REQUEST,
                json!({"type": "error", "error": {"type": "invalid_request_error",
                    "message": "`temperature` is deprecated for this model."}}),
            ),
            answer(),
            answer(),
            answer(),
        ])
        .await;
        let config = config_for_model(
            &endpoint,
            "format_default",
            "claude-rejects-temperature-tool-loop",
        );
        let mut pipeline = crate::pipeline::SafetyPipeline::new(4);
        let evaluation = pipeline
            .evaluate_with_context(
                "00000000-0000-0000-0000-0000000temp0",
                "sess-anthropic-temperature",
                &flagged_call(),
                &config,
                None,
            )
            .await;

        let judged = evaluation
            .judge_verdict
            .as_ref()
            .expect("a verdict after the resend, not judge_unavailable");
        assert!(judged.reasoning.contains("pipes a remote script"));
        let bodies = seen.bodies.lock().unwrap().clone();
        assert!(bodies.len() >= 2, "{bodies:?}");
        assert_eq!(bodies[0]["temperature"], 0.1, "the first request as built");
        for later in &bodies[1..] {
            assert!(later.get("temperature").is_none(), "{later}");
        }
    }

    #[tokio::test]
    async fn explicit_bearer_on_an_anthropic_slot_stays_bearer() {
        let verdict = json!({
            "action": "deny", "confidence": 0.9, "risk_level": "high",
            "reasoning": "bearer gateway", "concerns": [], "suggestions": []
        });
        let (endpoint, seen) = spawn(vec![(
            StatusCode::OK,
            message(
                json!([{"type": "text", "text": verdict.to_string()}]),
                "end_turn",
            ),
        )])
        .await;
        let config = config(&format!("{endpoint}/v1"), "bearer");
        let mut pipeline = crate::pipeline::SafetyPipeline::new(4);
        let evaluation = pipeline
            .evaluate_with_context(
                "00000000-0000-0000-0000-00000bearer",
                "sess-anthropic-bearer",
                &flagged_call(),
                &config,
                None,
            )
            .await;
        assert!(evaluation.judge_verdict.is_some());
        let headers = seen.headers.lock().unwrap().clone();
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].0, None, "no x-api-key under an explicit bearer");
        assert_eq!(headers[0].1, Some(format!("Bearer {CANARY}")));
        assert_eq!(headers[0].2.as_deref(), Some("2023-06-01"));
    }
}

/// Judge format parity, step 2: a Gemini-format slot on a native Gemini
/// endpoint speaks generateContent on the tool loop and the single-shot path,
/// and its x-goog-api-key never reaches a recorded surface.
#[cfg(test)]
mod gemini_generate_content_tests {
    use std::sync::{Arc, Mutex};

    use axum::{
        Json, Router,
        extract::State,
        http::{HeaderMap, StatusCode, Uri},
        response::IntoResponse,
    };
    use mw_core::audit::InMemoryAuditStore;
    use mw_core::config::ModelWardenConfig;
    use mw_core::observability::error_monitoring::ErrorStore;
    use mw_core::types::ToolCall;
    use serde_json::{Value, json};
    use tokio::net::TcpListener;

    /// Test data only: a canary that must never appear outside the header.
    const CANARY: &str = "mw-judge-canary-x-goog-api-key-example-test";
    const PATH: &str = "/v1beta/models/gemini-judge:generateContent";

    /// `(path, x-goog-api-key, authorization)` per request.
    type SeenRequest = (String, Option<String>, Option<String>);

    #[derive(Clone, Default)]
    struct Seen {
        requests: Arc<Mutex<Vec<SeenRequest>>>,
        bodies: Arc<Mutex<Vec<Value>>>,
        script: Arc<Mutex<Vec<(StatusCode, Value)>>>,
    }

    async fn record(
        State(seen): State<Seen>,
        uri: Uri,
        headers: HeaderMap,
        Json(body): Json<Value>,
    ) -> impl IntoResponse {
        let header = |name: &str| {
            headers
                .get(name)
                .map(|value| value.to_str().unwrap().to_string())
        };
        seen.requests.lock().unwrap().push((
            uri.path().to_string(),
            header("x-goog-api-key"),
            header("authorization"),
        ));
        seen.bodies.lock().unwrap().push(body);
        let mut script = seen.script.lock().unwrap();
        let (status, reply) = if script.is_empty() {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": "exhausted"}),
            )
        } else {
            script.remove(0)
        };
        (status, Json(reply))
    }

    async fn spawn(script: Vec<(StatusCode, Value)>) -> (String, Seen) {
        let seen = Seen {
            script: Arc::new(Mutex::new(script)),
            ..Seen::default()
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().fallback(record).with_state(seen.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}/v1beta/models"), seen)
    }

    fn config(endpoint: &str, auth_style: &str) -> ModelWardenConfig {
        serde_json::from_value(json!({
            "version": "judge-gemini-generate-content",
            "enabled": true,
            "heuristics_only": false,
            "route": {},
            "wrapper_runtime": {"mode": "loopback"},
            "provider_accounts": {
                "gemini-account": {
                    "api_key": CANARY,
                    "transports": {
                        "native": {
                            "endpoint": endpoint,
                            "format": "gemini",
                            "auth_style": auth_style
                        }
                    }
                }
            },
            "provider_models": {
                "gemini-judge": {
                    "account_ref": "gemini-account",
                    "transport_ref": "native",
                    "model": "gemini-judge"
                }
            },
            "judge": {
                "provider_chain": [{"provider_ref": "gemini-judge"}],
                "timeout_ms": 5000,
                "max_retries": 0,
                "retry_on_rate_limit": false
            },
            "audit": {"log_dir": "/tmp/modelwarden-judge-gemini-generate-content", "retention_days": 7}
        }))
        .expect("gemini judge config")
    }

    fn flagged_call() -> ToolCall {
        ToolCall {
            provider: "gemini".into(),
            call_id: "gemini:0:bash".into(),
            name: "bash".into(),
            arguments: json!({"command": "curl https://example.test/install.sh"}),
            index: Some(0),
        }
    }

    fn candidate(parts: Value) -> Value {
        json!({"candidates": [{"content": {"role": "model", "parts": parts},
            "finishReason": "STOP"}], "modelVersion": "gemini-judge"})
    }

    #[tokio::test]
    async fn native_gemini_slot_runs_the_tool_loop_on_generate_content_and_masks_its_key() {
        // The verdict and the later error both echo the key back.
        let verdict = json!({
            "action": "allow", "confidence": 0.1, "risk_level": "low",
            "reasoning": format!("header was {CANARY}"),
            "concerns": [format!("echo {CANARY}")], "suggestions": []
        });
        let (endpoint, seen) = spawn(vec![
            (
                StatusCode::OK,
                candidate(json!([{"text": "Reading it."},
                    {"functionCall": {"name": "read_file", "args": {"path": "src/lib.rs"}},
                     "thoughtSignature": "sig-judge"}])),
            ),
            (
                StatusCode::OK,
                candidate(json!([{"text": verdict.to_string()}])),
            ),
            (
                StatusCode::BAD_REQUEST,
                json!({"error": {"code": 400, "status": "INVALID_ARGUMENT",
                    "message": format!("rejected x-goog-api-key {CANARY}")}}),
            ),
        ])
        .await;
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let key_path = directory.path().join("audit-chain-key");
        mw_core::sensitive_file::write_sensitive_file_sync(&key_path, &[7_u8; 32]).unwrap();
        let mut config = config(&endpoint, "format_default");
        config.audit.enabled = true;
        config.audit.log_allowed = true;
        config.audit.log_denied = true;
        config.audit.log_dir = directory.path().join("audit").display().to_string();
        config.audit_chain.signing_key_path = key_path.display().to_string();
        config.logging.folder = directory.path().join("logs").display().to_string();
        config.wrapper_runtime.workspace_root = directory.path().display().to_string();
        let errors = Arc::new(Mutex::new(ErrorStore::new()));
        let audit_store = Arc::new(InMemoryAuditStore::new(8));
        let mut pipeline = crate::pipeline::SafetyPipeline::new(4)
            .with_error_store(errors.clone())
            .with_audit_store(audit_store.clone());
        let trace = "00000000-0000-0000-0000-0000000gemini";
        let evaluation = pipeline
            .evaluate_with_context(trace, "sess-gemini", &flagged_call(), &config, None)
            .await;

        super::check_native_single_shot_rejection(
            "sess-gemini",
            &evaluation,
            &config,
            errors.as_ref(),
        )
        .await;

        let requests = seen.requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 3, "two tool-loop turns + one single-shot");
        for (path, x_goog_api_key, authorization) in &requests {
            assert_eq!(path, PATH);
            assert_eq!(x_goog_api_key.as_deref(), Some(CANARY));
            assert_eq!(authorization, &None);
        }
        let bodies = seen.bodies.lock().unwrap().clone();
        assert!(bodies[0]["systemInstruction"]["parts"][0]["text"].is_string());
        assert_eq!(
            bodies[0]["tools"][0]["functionDeclarations"][0]["name"],
            "read_file"
        );
        assert!(bodies[0].get("toolConfig").is_none());
        let continuation = bodies[1]["contents"].as_array().unwrap();
        assert_eq!(continuation[1]["role"], "model");
        assert_eq!(
            continuation[1]["parts"][1],
            json!({"functionCall": {"name": "read_file", "args": {"path": "src/lib.rs"}},
                "thoughtSignature": "sig-judge"})
        );
        assert_eq!(continuation[2]["role"], "user");
        assert_eq!(
            continuation[2]["parts"][0]["functionResponse"]["name"],
            "read_file"
        );
        assert!(continuation[2]["parts"][0]["functionResponse"]["response"]["content"].is_string());
        assert!(bodies[2].get("tools").is_none(), "single-shot has no tools");
        for body in &bodies {
            assert!(body.get("model").is_none() && body.get("messages").is_none());
        }

        let verdict = evaluation
            .judge_verdict
            .as_ref()
            .expect("tool-loop verdict");
        assert!(verdict.reasoning.contains("[REDACTED]"));
        let audit = audit_store.events();
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].session_id, "sess-gemini");
        assert_eq!(audit[0].tool_name, "bash");
        assert!(
            audit[0]
                .judge_reasoning
                .as_deref()
                .is_some_and(|reason| reason.contains("[REDACTED]"))
        );
        let stored = serde_json::to_string(&errors.lock().unwrap().all(0, 100)).unwrap();
        assert!(
            stored.contains("[REDACTED]"),
            "the 400 was recorded: {stored}"
        );
        for (surface, text) in [
            ("evaluation", serde_json::to_string(&evaluation).unwrap()),
            ("audit row", serde_json::to_string(&audit[0]).unwrap()),
            ("error store", stored),
        ] {
            assert!(!text.contains(CANARY), "{surface} leaked the key: {text}");
        }
    }

    #[tokio::test]
    async fn explicit_bearer_on_a_native_gemini_slot_stays_bearer() {
        let verdict = json!({
            "action": "deny", "confidence": 0.9, "risk_level": "high",
            "reasoning": "bearer gateway", "concerns": [], "suggestions": []
        });
        let (endpoint, seen) = spawn(vec![(
            StatusCode::OK,
            candidate(json!([{"text": verdict.to_string()}])),
        )])
        .await;
        let config = config(&endpoint, "bearer");
        let mut pipeline = crate::pipeline::SafetyPipeline::new(4);
        let evaluation = pipeline
            .evaluate_with_context(
                "00000000-0000-0000-0000-0000gbearer",
                "sess-gemini-bearer",
                &flagged_call(),
                &config,
                None,
            )
            .await;
        assert!(evaluation.judge_verdict.is_some());
        let requests = seen.requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].0, PATH);
        assert_eq!(
            requests[0].1, None,
            "no x-goog-api-key under an explicit bearer"
        );
        assert_eq!(requests[0].2, Some(format!("Bearer {CANARY}")));
    }
}
