//! Ordered, payload-free projections of committed workflow history.
use super::{load, replay, Error, Journal};
use crate::Effect;
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};

/// One in-flight activation. The boot and kernel ID distinguish recycled names.
#[derive(Clone, Debug)]
pub struct Activation {
    pub run: i64,
    pub pid: u32,
    pub boot: String,
    pub cgroup: u64,
    pub started: i64,
    pub accounted: bool,
}

/// Aggregate counters for completed scope teardowns. Peaks are maxima across activations.
#[derive(Clone, Copy, Debug, Default)]
pub struct Usage {
    pub elapsed_ms: i64,
    pub cpu_usec: i64,
    pub memory_peak: i64,
    pub pids_peak: i64,
    pub oom_kills: i64,
    pub pid_denials: i64,
    pub timed_out: bool,
}

fn phase(effect: &Effect) -> &'static str {
    match effect {
        Effect::Parallel { .. } => "parallel",
        Effect::Evaluate(_) => "evaluate",
        Effect::Tool { .. } => "tool",
        Effect::Wait { .. } => "waiting",
        Effect::SleepUntil { .. } => "sleeping",
        Effect::Complete(_) => "completed",
        Effect::Failed(_) => "failed",
        Effect::Cancelled => "cancelled",
    }
}

impl Journal {
    pub fn begin_activation(&mut self, id: i64, boot: String, cgroup: u64) -> Result<(), Error> {
        super::retry_busy(|| {
            self.db.execute(
                "INSERT INTO orch_scopes(run,pid,boot,cgroup,started) VALUES(?1,?2,?3,?4,?5)",
                params![
                    id,
                    std::process::id(),
                    boot,
                    cgroup as i64,
                    self.clock.now_unix_ms() as i64
                ],
            )?;
            Ok(())
        })
    }
    pub fn open_activations(&self) -> Result<Vec<Activation>, Error> {
        let mut stmt = self
            .db
            .prepare("SELECT run,pid,boot,cgroup,started,accounted FROM orch_scopes")?;
        let rows = stmt.query_map([], |r| {
            Ok(Activation {
                run: r.get(0)?,
                pid: r.get(1)?,
                boot: r.get(2)?,
                cgroup: r.get::<_, i64>(3)? as u64,
                started: r.get(4)?,
                accounted: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
    pub fn close_activation(&mut self, id: i64, cgroup: u64, missing: bool) -> Result<(), Error> {
        super::retry_busy(|| {
            let tx = self
                .db
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            if tx.execute(
                "DELETE FROM orch_scopes WHERE run=?1 AND cgroup=?2 AND accounted=?3",
                params![id, cgroup as i64, !missing],
            )? != 1
            {
                return Err(Error::Stale);
            }
            if missing {
                tx.execute("INSERT INTO orch_lost_usage VALUES(?1,1) ON CONFLICT(run) DO UPDATE SET missing=missing+1",[id])?;
            }
            tx.commit()?;
            Ok(())
        })
    }
    pub fn account(&mut self, id: i64, cgroup: u64, u: Usage) -> Result<(), Error> {
        super::retry_busy(|| {
            let tx = self
                .db
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            if tx.execute(
                "UPDATE orch_scopes SET accounted=1 WHERE run=?1 AND cgroup=?2 AND accounted=0",
                params![id, cgroup as i64],
            )? != 1
            {
                return Err(Error::Stale);
            }
            tx.execute("INSERT INTO orch_usage VALUES(?1,1,?2,?3,?4,?5,?6,?7,?8)
            ON CONFLICT(run) DO UPDATE SET activations=activations+1,
            elapsed_ms=elapsed_ms+excluded.elapsed_ms,cpu_usec=cpu_usec+excluded.cpu_usec,
            memory_peak=max(memory_peak,excluded.memory_peak),pids_peak=max(pids_peak,excluded.pids_peak),
            oom_kills=oom_kills+excluded.oom_kills,pid_denials=pid_denials+excluded.pid_denials,
            timeouts=timeouts+excluded.timeouts",
            params![id,u.elapsed_ms,u.cpu_usec,u.memory_peak,u.pids_peak,u.oom_kills,u.pid_denials,u.timed_out])?;
            tx.commit()?;
            Ok(())
        })
    }

    /// The receipt list and the state it explains must come from one snapshot.
    pub fn timeline(&self, id: i64) -> Result<Value, Error> {
        let tx = self.db.unchecked_transaction()?;
        Self::project(&tx, id, true)
    }

    pub fn runs(&self, after: i64, active: bool) -> Result<Vec<Value>, Error> {
        let tx = self.db.unchecked_transaction()?;
        let mut stmt = tx.prepare(
            "SELECT id FROM orch_runs WHERE id>?1 AND (NOT ?2 OR done=0) ORDER BY id LIMIT 256",
        )?;
        let ids = stmt.query_map(rusqlite::params![after, active], |r| r.get::<_, i64>(0))?;
        ids.map(|id| Self::project(&tx, id?, false)).collect()
    }

    fn project(tx: &rusqlite::Connection, id: i64, detail: bool) -> Result<Value, Error> {
        let (saved, claimed) = load(tx, id)?;
        let replay = replay::verify(tx, id, &saved, claimed)?;
        let (name, event): (String, Vec<u8>) = tx.query_row(
            "SELECT r.name,e.body FROM orch_runs r JOIN orch_events e ON e.id=r.event WHERE r.id=?1",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let event: crate::Event = serde_json::from_slice(&event)?;
        let status = if claimed {
            "uncertain"
        } else if saved.is_paused() {
            "paused"
        } else {
            phase(saved.effect()?)
        };
        let mut timeline = json!({
            "run": id,
            "workflow": name,
            "event": {
                "origin": event.origin,
                "source": event.source,
                "id": event.id,
                "topic": event.topic,
            },
            "status": status,
            "sequence": saved.sequence(),
            "imported": replay.imported,
            "tool_calls": saved.calls(),
            "evaluations": saved.evaluations(),
        });
        if detail {
            // Read-only inspection must also work for pre-enforcement journals.
            let metered: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='orch_usage' AND type='table')",
                [], |row| row.get(0),
            )?;
            if metered {
                if tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='orch_scopes')",
                    [],
                    |r| r.get::<_, bool>(0),
                )? {
                    let missing = tx
                        .query_row(
                            "SELECT missing FROM orch_lost_usage WHERE run=?1",
                            [id],
                            |r| r.get::<_, i64>(0),
                        )
                        .optional()?;
                    if let Some(count) = missing {
                        timeline["unmeasured_activations"] = json!(count);
                    }
                    if tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM orch_scopes WHERE run=?1 AND accounted=0)",
                        [id],
                        |r| r.get::<_, bool>(0),
                    )? {
                        timeline["usage_pending"] = json!(true);
                    }
                }
                let usage = tx
                    .query_row(
                        "SELECT activations,elapsed_ms,cpu_usec,memory_peak,pids_peak,
                     oom_kills,pid_denials,timeouts FROM orch_usage WHERE run=?1",
                        [id],
                        |row| {
                            let mut value = json!({});
                            for (i, name) in row.as_ref().column_names().iter().enumerate() {
                                value[*name] = json!(row.get::<_, i64>(i)?);
                            }
                            Ok(value)
                        },
                    )
                    .optional()?;
                if let Some(usage) = usage {
                    timeline["usage"] = usage;
                }
            }
            let mut stmt = tx.prepare(
                "SELECT sequence,kind FROM orch_steps WHERE run=?1 ORDER BY sequence,kind",
            )?;
            let steps = stmt
                .query_map([id], |row| {
                    let sequence: i64 = row.get(0)?;
                    let kind: String = row.get(1)?;
                    Ok(json!({"sequence": sequence, "kind": kind}))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            timeline["steps"] = Value::Array(steps);
        }
        if saved.is_paused() {
            timeline["pending"] = json!(phase(saved.effect()?));
        }
        if let Some(due) = saved.due() {
            timeline["due"] = json!(due);
        }
        if let Effect::Tool { call, .. } = saved.effect()? {
            timeline["tool"] = json!(call.name);
        }

        if let Some(r) = &saved.recovery {
            timeline["recovery"] = json!({"retries":r.retries,"deadline":r.deadline,"compensation":r.failure.is_some(),"backoff":r.retry.is_some()});
        }
        if saved.version() > 1 {
            timeline["version"] = json!(saved.version());
            if let Some(h) = &saved.handoff {
                timeline["migrating_from"] = json!(h.from);
            }
        }
        let path: Vec<_> = saved.child_path().collect();
        if !path.is_empty() {
            timeline["child_path"] = json!(path);
        }
        let branches: Vec<_> = saved
            .branches()
            .map(|(name, e)| json!({"name":name,"status":phase(e)}))
            .collect();
        if !branches.is_empty() {
            timeline["branches"] = json!(branches);
        }
        Ok(timeline)
    }

    pub fn stage_timeline(&self, id: &str) -> Result<Option<Value>, Error> {
        let _snapshot = self.db.unchecked_transaction()?;
        let (_, Some(run), pending) = self.replay_stages(id)? else {
            return Ok(None);
        };
        let steps = run
            .stages
            .iter()
            .enumerate()
            .map(|(sequence, stage)| {
                json!({
                    "sequence": sequence,
                    "kind": stage.kind,
                    "stage": stage.stage_id,
                    "status": stage.status,
                    "duration_ms": stage.duration_ms,
                    "llm_calls": stage.llm_calls,
                    "tool_calls": stage.tool_calls,
                    "next": stage.next_target,
                })
            })
            .collect::<Vec<_>>();
        let partial = run.foreach_partial.iter().map(|(stage, items)| {
            json!({"stage": stage, "indices": items.keys().collect::<Vec<_>>()})
        }).collect::<Vec<_>>();
        Ok(Some(json!({
            "run": id,
            "workflow": run.workflow_name,
            "uncertain":pending.summary(),
            "reconciled":pending.reconciled,
            "effects":self.stage_effects(id)?,
            "turns_used":run.meter.as_ref().map(|m|m.turns_used),
            "spent_usd":run.meter.as_ref().map(|m|m.spent_usd),
            "status": run.status,
            "next": run.next_stage,
            "tool_calls": run.total_tool_calls,
            "llm_calls": run.total_llm_calls,
            "steps": steps,
            "partial": partial,
        })))
    }
}
