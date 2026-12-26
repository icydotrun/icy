//! Built-in Action Budgets & Loop Brakes: bound how fast one agent can act, fail and export.
//!
//! A crafted tool result can ask for "one more call" indefinitely, and a steered agent keeps its
//! valid identity while it enumerates or exports. Four budgets apply, all counted by icy and never
//! by a model or a tool:
//! - non-refused calls of one tool in one session,
//! - non-refused calls of one agent across every tool and session,
//! - refused attempts of one agent (escalates, then freezes the agent),
//! - result bytes and rows handed to one agent.
//!
//! Each evaluation reserves its action-budget slot atomically before any await so concurrent calls
//! cannot share a single budget slot, and refunds that slot atomically and idempotently if the call
//! is refused (policy/Ring-0/decider deny, owner-denied or timed-out/unapproved ask) without ever
//! weakening the separate refusal counter (`max_refused_per_agent` / `freeze_after_refused`). An
//! exceeded budget raises Cedar's `context.temporal_triggered`, whose floor forbid is proved at
//! policy load. State is in memory: a restart clears at most one window. An agent freeze is
//! persisted by the freeze latch.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use icy_config::LoopBrakeConfig;
use icy_types::CanonicalCall;
use uuid::Uuid;

use crate::error::PdpError;
use crate::temporal::TriggeredTemporalRule;

/// Rule name reported in audit reasons when the built-in loop brake triggers.
pub const LOOP_BRAKE_RULE_NAME: &str = "icy_loop_brake";
/// Rule name reported when an agent exceeds its budget across all tools and sessions.
pub const AGENT_BRAKE_RULE_NAME: &str = "icy_agent_call_brake";
/// Rule name reported when an agent has collected too many refusals.
pub const REFUSAL_BRAKE_RULE_NAME: &str = "icy_refusal_brake";
/// Rule name reported when an agent has received more result data than its export budget.
pub const EXPORT_BRAKE_RULE_NAME: &str = "icy_export_brake";

/// Map size above which idle entries are swept.
const SWEEP_THRESHOLD: usize = 4_096;

/// Minimum interval (in milliseconds) between sweeps so full-map retention cannot degenerate into
/// an O(N) mutex scan on every `reserve()` call when the map holds >= `SWEEP_THRESHOLD` live keys.
const SWEEP_MIN_INTERVAL_MS: i64 = 1_000;

/// Hard upper bound on concurrently tracked refundable reservations. If exceeded, the oldest
/// tracking entry is dropped fail-closed (keeping its consumed budget slot intact).
pub const MAX_ACTIVE_RESERVATIONS: usize = 8_192;

/// Extra over-limit slots retained in a budget deque so concurrent over-limit calls never evict
/// earlier valid slots before their own reservations are refunded.
const MAX_OVER_LIMIT_SLOTS: usize = 1_024;

#[derive(Debug, Clone, Copy)]
struct BudgetSlot {
    slot_id: u64,
    at: i64,
}

#[derive(Debug)]
struct Reservation {
    slot_id: u64,
    at: i64,
    tool_key: Option<(String, String)>,
    agent_id: Option<String>,
}

/// Internal per-evaluation reservation handle returned by [`LoopBrake::reserve`].
#[derive(Debug)]
pub(crate) struct ReservationToken {
    call_id: Uuid,
    slot_id: u64,
    tool_key: Option<(String, String)>,
    agent_id: Option<String>,
}

/// Output of [`LoopBrake::reserve`].
#[derive(Debug)]
pub(crate) struct ReserveOutcome {
    pub(crate) triggered: Vec<TriggeredTemporalRule>,
    pub(crate) reservation: Option<ReservationToken>,
}

/// RAII guard for a `PdpEngine` loop-brake action-budget reservation across `.await` points.
///
/// Call [`Self::commit`] once the call executes or performs durable staged work (keeping the
/// consumed budget slot), or [`Self::refund`] if the call is refused without executing. If the
/// guard is dropped unsettled (for example due to client disconnect, future cancellation, or
/// panic), it settles fail-closed by removing the tracking entry from `active_reservations`
/// while leaving the consumed budget slot intact.
#[derive(Debug)]
pub struct LoopBrakeGuard {
    loop_brake: Arc<LoopBrake>,
    call_id: Uuid,
    settled: bool,
}

impl LoopBrakeGuard {
    pub(crate) fn new(loop_brake: Arc<LoopBrake>, call_id: Uuid) -> Self {
        Self {
            loop_brake,
            call_id,
            settled: false,
        }
    }

    /// Commits all reserved action-budget slots for this call (keeps the slots counted, drops
    /// tracking state).
    pub fn commit(mut self) -> Result<(), PdpError> {
        self.settled = true;
        self.loop_brake.commit(self.call_id)
    }

    /// Refunds all reserved action-budget slots for this call atomically and idempotently.
    /// Never modifies the refusal-hammering counter or export budget.
    pub fn refund(mut self) -> Result<bool, PdpError> {
        self.settled = true;
        self.loop_brake.refund(self.call_id)
    }
}

impl Drop for LoopBrakeGuard {
    fn drop(&mut self) {
        if !self.settled {
            let _ = self.loop_brake.commit(self.call_id);
        }
    }
}

#[derive(Debug)]
struct Export {
    at: i64,
    bytes: u64,
    rows: u64,
}

#[derive(Debug, Default)]
struct AgentLog {
    calls: VecDeque<BudgetSlot>,
    refused: VecDeque<i64>,
    exports: VecDeque<Export>,
}

impl AgentLog {
    fn prune(&mut self, now: i64, cfg: &LoopBrakeConfig) {
        drop_slots_before(&mut self.calls, cutoff(now, cfg.window_secs));
        drop_before(&mut self.refused, cutoff(now, cfg.refused_window_secs));
        let since = cutoff(now, cfg.export_window_secs);
        while self.exports.front().is_some_and(|e| e.at < since) {
            self.exports.pop_front();
        }
    }

    fn is_idle(&self) -> bool {
        self.calls.is_empty() && self.refused.is_empty() && self.exports.is_empty()
    }

    /// Total `(bytes, rows)` in the export window. Call after [`Self::prune`].
    fn exported(&self) -> (u64, u64) {
        self.exports.iter().fold((0, 0), |(bytes, rows), e| {
            (bytes.saturating_add(e.bytes), rows.saturating_add(e.rows))
        })
    }
}

#[derive(Debug, Default)]
struct State {
    next_slot_id: u64,
    last_sweep_ms: Option<i64>,
    attempts: HashMap<(String, String), VecDeque<BudgetSlot>>,
    agents: HashMap<String, AgentLog>,
    /// Supports multiple reservations under the same `call_id` (e.g., when a child agent is
    /// evaluated alongside its `[agents.<id>].parent` ancestor chain).
    active_reservations: HashMap<Uuid, Vec<Reservation>>,
    active_reservation_total: usize,
    reservation_order: VecDeque<(Uuid, u64)>,
}

#[derive(Debug, Default)]
pub(crate) struct LoopBrake {
    state: Mutex<State>,
}

fn cutoff(now: i64, window_secs: u64) -> i64 {
    now.saturating_sub(i64::try_from(window_secs.saturating_mul(1_000)).unwrap_or(i64::MAX))
}

fn drop_before(log: &mut VecDeque<i64>, since: i64) {
    while log.front().is_some_and(|first| *first < since) {
        log.pop_front();
    }
}

fn drop_slots_before(log: &mut VecDeque<BudgetSlot>, since: i64) {
    while log.front().is_some_and(|first| first.at < since) {
        log.pop_front();
    }
}

/// Appends `slot` (up to `limit + MAX_OVER_LIMIT_SLOTS` without evicting earlier valid slots) and
/// returns `(exceeded_limit, inserted)`.
fn push_budget(log: &mut VecDeque<BudgetSlot>, slot: BudgetSlot, limit: u32) -> (bool, bool) {
    let limit = limit as usize;
    let cap = limit.saturating_add(MAX_OVER_LIMIT_SLOTS);
    if log.len() < cap {
        log.push_back(slot);
        (log.len() > limit, true)
    } else {
        // Hard memory cap reached: fail closed without evicting older valid slots.
        (true, false)
    }
}

fn remove_slot(log: &mut VecDeque<BudgetSlot>, slot_id: u64) -> bool {
    if let Some(pos) = log.iter().rposition(|slot| slot.slot_id == slot_id) {
        log.remove(pos);
        true
    } else {
        false
    }
}

fn remove_tracked_slot(state: &mut State, call_id: Uuid, slot_id: u64) -> bool {
    let mut removed = false;
    let mut empty = false;
    if let Some(list) = state.active_reservations.get_mut(&call_id) {
        if let Some(pos) = list.iter().rposition(|res| res.slot_id == slot_id) {
            list.remove(pos);
            removed = true;
        }
        empty = list.is_empty();
    }
    if empty {
        state.active_reservations.remove(&call_id);
    }
    if removed {
        state.active_reservation_total = state.active_reservation_total.saturating_sub(1);
    }
    removed
}

fn refund_reservation_slots(
    state: &mut State,
    slot_id: u64,
    tool_key: Option<&(String, String)>,
    agent_id: Option<&str>,
) -> bool {
    let mut refunded = false;

    if let Some(key) = tool_key
        && let Some(log) = state.attempts.get_mut(key)
    {
        refunded |= remove_slot(log, slot_id);
        if log.is_empty() {
            state.attempts.remove(key);
        }
    }

    if let Some(aid) = agent_id
        && let Some(agent) = state.agents.get_mut(aid)
    {
        refunded |= remove_slot(&mut agent.calls, slot_id);
        // Never remove `agent` while `refused` or `exports` still hold entries.
        if agent.is_idle() {
            state.agents.remove(aid);
        }
    }

    refunded
}

fn count(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

impl LoopBrake {
    /// Atomically reserves this call's action-budget slots and returns every budget currently
    /// exceeded along with a per-call reservation handle for idempotent refund on refusal.
    pub(crate) fn reserve(
        &self,
        call: &CanonicalCall,
        cfg: &LoopBrakeConfig,
    ) -> Result<ReserveOutcome, PdpError> {
        let now = call.received_at.timestamp_millis();
        let since = cutoff(now, cfg.window_secs);
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PdpError::LockPoisoned("LoopBrake::reserve"))?;

        guard.next_slot_id = guard.next_slot_id.wrapping_add(1);
        let slot_id = guard.next_slot_id;
        let slot = BudgetSlot { slot_id, at: now };

        let sweep_due = guard
            .last_sweep_ms
            .is_none_or(|last| now.saturating_sub(last) >= SWEEP_MIN_INTERVAL_MS);
        let needs_sweep = guard.attempts.len() >= SWEEP_THRESHOLD
            || guard.agents.len() >= SWEEP_THRESHOLD
            || guard.active_reservation_total >= SWEEP_THRESHOLD;

        if sweep_due && needs_sweep {
            guard.last_sweep_ms = Some(now);
            let State {
                attempts,
                agents,
                active_reservations,
                active_reservation_total,
                reservation_order,
                ..
            } = &mut *guard;

            if attempts.len() >= SWEEP_THRESHOLD {
                attempts.retain(|_, log| log.back().is_some_and(|last| last.at >= since));
            }
            if agents.len() >= SWEEP_THRESHOLD {
                agents.retain(|_, log| {
                    log.prune(now, cfg);
                    !log.is_idle()
                });
            }
            if *active_reservation_total >= SWEEP_THRESHOLD {
                let mut kept = 0usize;
                active_reservations.retain(|_, list| {
                    list.retain(|res| res.at >= since);
                    kept += list.len();
                    !list.is_empty()
                });
                *active_reservation_total = kept;
                reservation_order.retain(|(id, sid)| {
                    active_reservations
                        .get(id)
                        .is_some_and(|list| list.iter().any(|res| res.slot_id == *sid))
                });
            }
        }

        let State {
            attempts,
            agents,
            active_reservations,
            active_reservation_total,
            reservation_order,
            ..
        } = &mut *guard;

        let mut triggered = Vec::new();
        let mut trigger = |name: &str, observed: i64, threshold: i64, window_secs: u64| {
            triggered.push(TriggeredTemporalRule {
                rule_name: name.to_owned(),
                observed_count: observed,
                threshold,
                window_secs,
                verdict: cfg.verdict,
            });
        };

        let tool_key = (call.session_id.clone(), call.namespaced_tool.clone());
        let log = attempts.entry(tool_key.clone()).or_default();
        drop_slots_before(log, since);
        let (tool_exceeded, tool_inserted) = push_budget(log, slot, cfg.max_calls_per_tool);
        if tool_exceeded {
            let threshold = i64::from(cfg.max_calls_per_tool) + 1;
            let observed = count(log.len() as u64).max(threshold);
            trigger(LOOP_BRAKE_RULE_NAME, observed, threshold, cfg.window_secs);
        }

        let agent = agents.entry(call.agent_id.clone()).or_default();
        agent.prune(now, cfg);
        let (agent_exceeded, agent_inserted) =
            push_budget(&mut agent.calls, slot, cfg.max_calls_per_agent);
        if agent_exceeded {
            let threshold = i64::from(cfg.max_calls_per_agent) + 1;
            let observed = count(agent.calls.len() as u64).max(threshold);
            trigger(AGENT_BRAKE_RULE_NAME, observed, threshold, cfg.window_secs);
        }
        if agent.refused.len() >= cfg.max_refused_per_agent as usize {
            trigger(
                REFUSAL_BRAKE_RULE_NAME,
                count(agent.refused.len() as u64),
                i64::from(cfg.max_refused_per_agent),
                cfg.refused_window_secs,
            );
        }
        let (bytes, rows) = agent.exported();
        if bytes >= cfg.max_export_bytes {
            let max = count(cfg.max_export_bytes);
            trigger(
                EXPORT_BRAKE_RULE_NAME,
                count(bytes),
                max,
                cfg.export_window_secs,
            );
        } else if rows >= cfg.max_export_rows {
            let max = count(cfg.max_export_rows);
            trigger(
                EXPORT_BRAKE_RULE_NAME,
                count(rows),
                max,
                cfg.export_window_secs,
            );
        }

        let reservation = if tool_inserted || agent_inserted {
            let res_tool_key = tool_inserted.then_some(tool_key);
            let res_agent_id = agent_inserted.then(|| call.agent_id.clone());

            // Enforce hard cap on `active_reservations`: evict oldest tracking handle fail-closed
            // (its budget slot stays intact) in O(1) amortized time.
            while *active_reservation_total >= MAX_ACTIVE_RESERVATIONS {
                let Some((old_id, old_sid)) = reservation_order.pop_front() else {
                    break;
                };
                let mut removed = false;
                let mut empty = false;
                if let Some(list) = active_reservations.get_mut(&old_id) {
                    if let Some(pos) = list.iter().position(|res| res.slot_id == old_sid) {
                        list.remove(pos);
                        removed = true;
                    }
                    empty = list.is_empty();
                }
                if empty {
                    active_reservations.remove(&old_id);
                }
                if removed {
                    *active_reservation_total = active_reservation_total.saturating_sub(1);
                }
            }
            if reservation_order.len() > MAX_ACTIVE_RESERVATIONS.saturating_mul(2) {
                reservation_order.retain(|(id, sid)| {
                    active_reservations
                        .get(id)
                        .is_some_and(|list| list.iter().any(|res| res.slot_id == *sid))
                });
            }

            active_reservations
                .entry(call.call_id)
                .or_default()
                .push(Reservation {
                    slot_id,
                    at: now,
                    tool_key: res_tool_key.clone(),
                    agent_id: res_agent_id.clone(),
                });
            *active_reservation_total += 1;
            reservation_order.push_back((call.call_id, slot_id));

            Some(ReservationToken {
                call_id: call.call_id,
                slot_id,
                tool_key: res_tool_key,
                agent_id: res_agent_id,
            })
        } else {
            None
        };

        Ok(ReserveOutcome {
            triggered,
            reservation,
        })
    }

    /// Atomically and idempotently refunds the exact slots reserved by `token`.
    /// Never modifies `refused` or `exports` counters.
    pub(crate) fn refund_token(&self, token: &ReservationToken) -> Result<bool, PdpError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PdpError::LockPoisoned("LoopBrake::refund_token"))?;
        remove_tracked_slot(&mut guard, token.call_id, token.slot_id);
        Ok(refund_reservation_slots(
            &mut guard,
            token.slot_id,
            token.tool_key.as_ref(),
            token.agent_id.as_deref(),
        ))
    }

    /// Drops the tracking handle for `token` fail-closed (keeps the consumed budget slot intact).
    pub(crate) fn commit_token(&self, token: &ReservationToken) -> Result<(), PdpError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PdpError::LockPoisoned("LoopBrake::commit_token"))?;
        remove_tracked_slot(&mut guard, token.call_id, token.slot_id);
        Ok(())
    }

    /// Atomically and idempotently refunds all active action-budget reservations keyed by
    /// `call_id`. Returns `true` if any reserved slot was refunded, `false` if already refunded,
    /// committed, or unknown. Never modifies `refused` or `exports` counters.
    pub(crate) fn refund(&self, call_id: Uuid) -> Result<bool, PdpError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PdpError::LockPoisoned("LoopBrake::refund"))?;
        let Some(list) = guard.active_reservations.remove(&call_id) else {
            return Ok(false);
        };
        guard.active_reservation_total = guard.active_reservation_total.saturating_sub(list.len());
        let mut refunded = false;
        for res in list {
            refunded |= refund_reservation_slots(
                &mut guard,
                res.slot_id,
                res.tool_key.as_ref(),
                res.agent_id.as_deref(),
            );
        }
        Ok(refunded)
    }

    /// Marks `call_id`'s reserved action-budget slots as committed (executed), dropping its
    /// refundable tracking entries so they cannot be refunded later.
    pub(crate) fn commit(&self, call_id: Uuid) -> Result<(), PdpError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PdpError::LockPoisoned("LoopBrake::commit"))?;
        if let Some(list) = guard.active_reservations.remove(&call_id) {
            guard.active_reservation_total =
                guard.active_reservation_total.saturating_sub(list.len());
        }
        Ok(())
    }

    /// Returns the number of currently tracked refundable reservations (for diagnostics and tests).
    pub(crate) fn active_reservation_count(&self) -> usize {
        self.state
            .lock()
            .map(|guard| guard.active_reservation_total)
            .unwrap_or(0)
    }

    /// Counts a refused attempt. Returns `true` when the agent must be frozen, and then starts a
    /// new count, so an owner who lifts the freeze does not trip it again at once.
    pub(crate) fn record_refusal(
        &self,
        agent_id: &str,
        now: DateTime<Utc>,
        cfg: &LoopBrakeConfig,
    ) -> Result<bool, PdpError> {
        let now = now.timestamp_millis();
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PdpError::LockPoisoned("LoopBrake::record_refusal"))?;
        let agent = guard.agents.entry(agent_id.to_owned()).or_default();
        agent.prune(now, cfg);
        agent.refused.push_back(now);
        let freeze = agent.refused.len() >= cfg.freeze_after_refused as usize;
        if freeze {
            agent.refused.clear();
        }
        Ok(freeze)
    }

    /// Charges a result to the agent and reports whether the window total is within both ceilings.
    pub(crate) fn charge_export(
        &self,
        agent_id: &str,
        now: DateTime<Utc>,
        bytes: u64,
        rows: u64,
        cfg: &LoopBrakeConfig,
    ) -> Result<bool, PdpError> {
        let at = now.timestamp_millis();
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PdpError::LockPoisoned("LoopBrake::charge_export"))?;
        let agent = guard.agents.entry(agent_id.to_owned()).or_default();
        agent.prune(at, cfg);
        agent.exports.push_back(Export { at, bytes, rows });
        let (bytes, rows) = agent.exported();
        Ok(bytes <= cfg.max_export_bytes && rows <= cfg.max_export_rows)
    }
}
