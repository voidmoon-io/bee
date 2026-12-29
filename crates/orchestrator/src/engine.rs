//! Shared conversation driver. One outstanding effect owns the turn until its
//! handler returns. Neither a retry nor a tool barrier consumes another turn.
use crate::{budget::Budget, conversation::Turn};
use std::ops::ControlFlow::{self, Break, Continue};
use std::time::Instant;

pub trait Frame {
    fn assistant(&self) -> &Turn;
    /// Top-level receipts in proposal order, including earlier segments of this turn.
    fn receipt_count(&self) -> usize;
    fn receipt_id(&self, index: usize) -> Option<&str>;
}

pub enum Effect<T> {
    Model { index: u32 },
    Reply(Box<T>),
    Tools { frame: Box<T>, next: usize },
    Finalize(Box<T>),
}

/// The host supplies the last committed prefix, including after an interrupted effect.
/// Model attempts are already charged by the atomic authorization transaction.
pub enum Checkpoint<T> {
    Model {
        attempts: u32,
        limit: u32,
        needs_attempt: bool,
    },
    Assistant(Box<T>),
}

pub enum Event<T, S> {
    Committed(Checkpoint<T>),
    Start,
    Assistant(Box<T>),
    Settled(Box<T>),
    Resume,
    Stop(S),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Exit {
    TurnLimit,
    SharedBudget,
    Deadline,
    InvalidTransition,
}

enum Phase {
    New,
    Model,
    Tools {
        next: usize,
        calls: Vec<crate::conversation::ToolCall>,
    },
    End,
    Closed,
}

enum Accounting<'a> {
    Live {
        turns: std::ops::Range<u32>,
        budget: Option<&'a Budget>,
        deadline: Option<Instant>,
    },
    Journal,
}

pub struct Engine<'a> {
    phase: Phase,
    accounting: Accounting<'a>,
}

impl<'a> Engine<'a> {
    pub fn new(limit: u32, budget: Option<&'a Budget>, deadline: Option<Instant>) -> Self {
        Self {
            phase: Phase::New,
            accounting: Accounting::Live {
                turns: 0..limit,
                budget,
                deadline,
            },
        }
    }

    /// The journal supplies charged attempts, deadlines and milestone refills.
    /// Only the first checkpoint can restore an arbitrary verified prefix.
    pub fn journaled() -> Self {
        Self {
            phase: Phase::New,
            accounting: Accounting::Journal,
        }
    }

    fn route<T: Frame>(
        &mut self,
        frame: Box<T>,
        expected: Option<Vec<crate::conversation::ToolCall>>,
    ) -> Result<Effect<T>, Exit> {
        let through = frame.receipt_count();
        let calls = &frame.assistant().tool_calls;
        let count = calls.len();
        if through > count
            || expected.as_ref().is_some_and(|old| old != calls)
            || (0..through).any(|at| frame.receipt_id(at) != Some(calls[at].id.as_str()))
        {
            return Err(Exit::InvalidTransition);
        }
        let (phase, effect) = if count == 0 {
            (Phase::End, Effect::Reply(frame))
        } else if through == count {
            (Phase::End, Effect::Finalize(frame))
        } else {
            (
                Phase::Tools {
                    next: through,
                    calls: expected.unwrap_or_else(|| calls.clone()),
                },
                Effect::Tools {
                    frame,
                    next: through,
                },
            )
        };
        self.phase = phase;
        Ok(effect)
    }

    /// Consume one reply and issue exactly one effect. A protocol error closes the run.
    pub fn advance<T: Frame, S>(
        &mut self,
        event: Event<T, S>,
        now: Instant,
    ) -> ControlFlow<Result<S, Exit>, Effect<T>> {
        let phase = std::mem::replace(&mut self.phase, Phase::Closed);
        let effect = match (&mut self.accounting, phase, event) {
            (
                Accounting::Live {
                    turns,
                    budget,
                    deadline,
                },
                Phase::New,
                Event::Start,
            )
            | (
                Accounting::Live {
                    turns,
                    budget,
                    deadline,
                },
                Phase::End,
                Event::Resume,
            ) => {
                let Some(index) = turns.next() else {
                    return Break(Err(Exit::TurnLimit));
                };
                if deadline.is_some_and(|at| now >= at) {
                    return Break(Err(Exit::Deadline));
                }
                if budget.is_some_and(|pool| !pool.take_turn()) {
                    return Break(Err(Exit::SharedBudget));
                }
                self.phase = Phase::Model;
                Ok(Effect::Model { index })
            }
            (
                Accounting::Journal,
                Phase::New | Phase::End | Phase::Model,
                Event::Committed(Checkpoint::Model {
                    attempts,
                    limit,
                    needs_attempt,
                }),
            ) => {
                if needs_attempt && attempts >= limit {
                    return Break(Err(Exit::TurnLimit));
                }
                self.phase = Phase::Model;
                Ok(Effect::Model { index: attempts })
            }
            (Accounting::Journal, Phase::New, Event::Committed(Checkpoint::Assistant(frame))) => {
                self.route(frame, None)
            }
            (Accounting::Live { .. }, Phase::Model, Event::Assistant(frame))
            | (Accounting::Journal, Phase::Model, Event::Committed(Checkpoint::Assistant(frame)))
                if frame.receipt_count() == 0 =>
            {
                self.route(frame, None)
            }
            (Accounting::Live { .. }, Phase::Tools { next, calls }, Event::Settled(frame))
                if frame.receipt_count() > next =>
            {
                self.route(frame, Some(calls))
            }
            // A child can commit without completing its parent. Only a top-level
            // receipt advances the cursor. Never accept a rollback or a skipped call.
            (
                Accounting::Journal,
                Phase::Tools { next, calls },
                Event::Committed(Checkpoint::Assistant(frame)),
            ) if (next..=next + 1).contains(&frame.receipt_count()) => {
                self.route(frame, Some(calls))
            }
            (_, Phase::Model | Phase::Tools { .. } | Phase::End, Event::Stop(reason)) => {
                return Break(Ok(reason))
            }
            _ => Err(Exit::InvalidTransition),
        };
        match effect {
            Ok(effect) => Continue(effect),
            Err(error) => Break(Err(error)),
        }
    }
}

// Keep the lending async handler local. Passing it through a generic AsyncFnMut
// loses the concrete Send proof needed by recursive delegation.
#[macro_export]
macro_rules! drive_conversation {
    ($engine:expr,$handle:expr) => {
        $crate::drive_conversation!($engine, $handle, $crate::engine::Event::Start)
    };
    ($engine:expr,$handle:expr,$initial:expr) => {{
        let mut engine = $engine;
        let mut handle = $handle;
        let mut event = $initial;
        loop {
            match engine.advance(event, std::time::Instant::now()) {
                std::ops::ControlFlow::Break(result) => break result,
                std::ops::ControlFlow::Continue(effect) => {
                    let phase = $crate::execution::TurnPhase::from(&effect);
                    event = $crate::execution::interpret(phase, Box::pin(handle(effect))).await;
                }
            }
        }
    }};
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conversation::ToolCall;

    struct TestFrame(Turn, Vec<&'static str>);
    impl Frame for TestFrame {
        fn assistant(&self) -> &Turn {
            &self.0
        }
        fn receipt_count(&self) -> usize {
            self.1.len()
        }
        fn receipt_id(&self, i: usize) -> Option<&str> {
            self.1.get(i).copied()
        }
    }
    type Input = Event<TestFrame, ()>;
    fn calls() -> Box<TestFrame> {
        Box::new(TestFrame(
            Turn::calls(
                ["a", "b", "c"]
                    .map(|id| ToolCall {
                        id: id.into(),
                        name: "read".into(),
                        arguments: serde_json::Value::Null,
                        signature: None,
                    })
                    .to_vec(),
            ),
            vec![],
        ))
    }

    #[test]
    fn recovery_resumes_after_verified_parents_and_allows_intermediate_child_commits() {
        let now = Instant::now();
        let checkpoint = |ids| {
            let mut frame = calls();
            frame.1 = ids;
            Input::Committed(Checkpoint::Assistant(frame))
        };
        let mut engine = Engine::journaled();
        for ids in [vec!["a"], vec!["a"]] {
            assert!(matches!(
                engine.advance(checkpoint(ids), now),
                Continue(Effect::Tools { next: 1, .. })
            ));
        }
        assert!(matches!(
            engine.advance(checkpoint(vec!["a", "b"]), now),
            Continue(Effect::Tools { next: 2, .. })
        ));
        assert!(matches!(
            engine.advance(checkpoint(vec!["a", "b", "c"]), now),
            Continue(Effect::Finalize(_))
        ));
        assert!(matches!(
            engine.advance(checkpoint(vec!["a"]), now),
            Break(Err(Exit::InvalidTransition))
        ));
        assert!(matches!(
            Engine::journaled().advance(checkpoint(vec!["b"]), now),
            Break(Err(Exit::InvalidTransition))
        ));
        let mut rollback = Engine::journaled();
        let _ = rollback.advance(checkpoint(vec!["a", "b"]), now);
        assert!(matches!(
            rollback.advance(checkpoint(vec!["a"]), now),
            Break(Err(Exit::InvalidTransition))
        ));
    }

    #[test]
    fn replay_consumes_a_committed_response_at_limit_but_cannot_charge_another_attempt() {
        let now = Instant::now();
        let model = |needs_attempt| {
            Input::Committed(Checkpoint::Model {
                attempts: 1,
                limit: 1,
                needs_attempt,
            })
        };
        assert!(matches!(
            Engine::journaled().advance(model(true), now),
            Break(Err(Exit::TurnLimit))
        ));
        let mut engine = Engine::journaled();
        assert!(matches!(
            engine.advance(model(false), now),
            Continue(Effect::Model { index: 1 })
        ));
        let reply = Box::new(TestFrame(Turn::text("complete"), vec![]));
        assert!(matches!(
            engine.advance(Input::Committed(Checkpoint::Assistant(reply)), now),
            Continue(Effect::Reply(_))
        ));
        assert!(matches!(
            engine.advance(Input::Resume, now),
            Break(Err(Exit::InvalidTransition))
        ));
        assert!(matches!(
            Engine::new(1, None, None).advance(model(false), now),
            Break(Err(Exit::InvalidTransition))
        ));
    }

    #[test]
    fn parallel_receipts_then_barrier_finalize_once_before_another_model_turn() {
        let now = Instant::now();
        let pool = Budget::new(2, now);
        let mut engine = Engine::new(3, Some(&pool), None);
        assert!(matches!(
            engine.advance(Input::Start, now),
            Continue(Effect::Model { index: 0 })
        ));
        let Continue(Effect::Tools { mut frame, next: 0 }) =
            engine.advance(Input::Assistant(calls()), now)
        else {
            panic!("missing first segment")
        };
        frame.1.extend(["a", "b"]);
        let Continue(Effect::Tools { mut frame, next: 2 }) =
            engine.advance(Input::Settled(frame), now)
        else {
            panic!("missing barrier")
        };
        frame.1.push("c");
        assert!(matches!(
            engine.advance(Input::Settled(frame), now),
            Continue(Effect::Finalize(_))
        ));
        assert_eq!(pool.turns_left(), 1);
        assert!(matches!(
            engine.advance(Input::Resume, now),
            Continue(Effect::Model { index: 1 })
        ));
        let reply = Box::new(TestFrame(Turn::text("done"), vec![]));
        assert!(matches!(
            engine.advance(Input::Assistant(reply), now),
            Continue(Effect::Reply(_))
        ));
        assert!(matches!(
            engine.advance(Input::Resume, now),
            Break(Err(Exit::SharedBudget))
        ));
    }

    #[test]
    fn missing_reordered_or_extra_receipts_close_the_run() {
        for receipts in [vec![], vec!["b"], vec!["a", "a"], vec!["a", "b", "c", "d"]] {
            let now = Instant::now();
            let mut engine = Engine::new(2, None, None);
            let _ = engine.advance(Input::Start, now);
            let Continue(Effect::Tools { mut frame, .. }) =
                engine.advance(Input::Assistant(calls()), now)
            else {
                panic!("missing tools")
            };
            frame.1 = receipts;
            assert!(matches!(
                engine.advance(Input::Settled(frame), now),
                Break(Err(Exit::InvalidTransition))
            ));
            assert!(matches!(
                engine.advance(Input::Start, now),
                Break(Err(Exit::InvalidTransition))
            ));
        }
    }

    #[test]
    fn deadline_precedes_reservation_and_stop_cannot_resume() {
        let now = Instant::now();
        let budget = Budget::new(1, now);
        let mut expired = Engine::new(1, Some(&budget), Some(now));
        assert!(matches!(
            expired.advance(Input::Start, now),
            Break(Err(Exit::Deadline))
        ));
        assert_eq!(budget.turns_left(), 1);
        let mut engine = Engine::new(2, None, None);
        let _ = engine.advance(Input::Start, now);
        let _ = engine.advance(Input::Assistant(calls()), now);
        assert!(matches!(
            engine.advance(Input::Stop(()), now),
            Break(Ok(()))
        ));
        assert!(matches!(
            engine.advance(Input::Resume, now),
            Break(Err(Exit::InvalidTransition))
        ));
    }

    #[test]
    fn a_settlement_cannot_rewrite_a_proposal_or_an_earlier_receipt() {
        let now = Instant::now();
        for change_proposal in [true, false] {
            let mut engine = Engine::new(1, None, None);
            let _ = engine.advance(Input::Start, now);
            let _ = engine.advance(Input::Assistant(calls()), now);
            let mut first = calls();
            first.1.push("a");
            let _ = engine.advance(Input::Settled(first), now);
            let mut next = calls();
            next.1 = vec!["a", "b"];
            if change_proposal {
                next.0.tool_calls[2].arguments = serde_json::json!({"changed":true});
            } else {
                next.1[0] = "replaced";
            }
            assert!(matches!(
                engine.advance(Input::Settled(next), now),
                Break(Err(Exit::InvalidTransition))
            ));
        }
    }
}
