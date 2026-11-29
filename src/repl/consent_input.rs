//! Answering consent requests and `ask_user` questions in the inline REPL (024 T058,
//! contracts/operator.md).
//!
//! The REPL has one line reader. While the agent runs, every submitted line is steering unless an
//! interactive prompt owns the reader:
//!
//! - For a **consent** prompt, only `y`, `yes`, `n`, `no` (trimmed, any case) answer; any other
//!   line steers as before and re-shows the prompt.
//! - For an **`ask_user`** prompt, a choice number (`1..=N`), matching option label, `/skip`
//!   (or `/decline`), or free text (when allowed) answers the question.
//! - [`PromptQueue`] serializes both prompt kinds on the single reader so a consent prompt and a
//!   question can never race for stdin, and a reply to one can never satisfy the other.

use std::collections::VecDeque;

use tokio::sync::oneshot;

use crate::operator::{
    ConsentAsk, Decision, QuestionAnswer, QuestionAsk, QuestionOutcome, QuestionRequest,
};
use crate::repl::ReplOutput;

/// The line a consent prompt ends with.
pub const QUESTION: &str = "grant these (within the ceiling)? answer y or n";

/// What the operator sees when a consent answer arrived too late.
pub const TOO_LATE: &str = "consent already timed out — answer dropped";

/// What the operator sees when a question answer arrived too late.
pub const QUESTION_TOO_LATE: &str = "question already timed out — answer dropped";

/// A line that does not answer the prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotAnAnswer;

/// `y`/`yes` grants, `n`/`no` refuses; nothing else answers a consent prompt.
pub fn parse(line: &str) -> Result<Decision, NotAnAnswer> {
    match line.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" => Ok(Decision::Granted),
        "n" | "no" => Ok(Decision::Denied),
        _ => Err(NotAnAnswer),
    }
}

/// Parse one line as an answer to `request`.
///
/// - `/skip` or `/decline` (case-insensitive) declines the question.
/// - When `options` is non-empty, `1..=N` selects that option; an exact case-insensitive label
///   match also selects it.
/// - Otherwise, when `allow_free_text` is true, any non-empty trimmed text becomes a free-text
///   reply.
pub fn parse_question_answer(
    request: &QuestionRequest,
    line: &str,
) -> Result<QuestionOutcome, NotAnAnswer> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err(NotAnAnswer);
    }
    if trimmed.eq_ignore_ascii_case("/skip") || trimmed.eq_ignore_ascii_case("/decline") {
        return Ok(QuestionOutcome::Declined);
    }
    if !request.options.is_empty() {
        if let Ok(n) = trimmed.parse::<usize>() {
            if n >= 1 && n <= request.options.len() {
                let idx = n - 1;
                return Ok(QuestionOutcome::Answered(QuestionAnswer::option(
                    idx,
                    request.options[idx].label.clone(),
                )));
            }
        }
        if let Some((idx, opt)) = request
            .options
            .iter()
            .enumerate()
            .find(|(_, o)| o.label.eq_ignore_ascii_case(trimmed))
        {
            return Ok(QuestionOutcome::Answered(QuestionAnswer::option(
                idx,
                opt.label.clone(),
            )));
        }
    }
    if request.allow_free_text {
        return Ok(QuestionOutcome::Answered(QuestionAnswer::free_text(
            trimmed,
        )));
    }
    Err(NotAnAnswer)
}

/// A consent prompt waiting on the operator.
pub struct Pending {
    lines: Vec<String>,
    reply: oneshot::Sender<Decision>,
}

impl Pending {
    pub fn new(ask: ConsentAsk) -> Self {
        Pending {
            lines: ask.request.render_lines(),
            reply: ask.reply,
        }
    }

    /// Show the request and the question.
    pub fn show(&self, output: &dyn ReplOutput) {
        for line in &self.lines {
            output.info(line);
        }
        output.info(QUESTION);
    }

    /// Refuse it: the operator ended input instead of answering.
    pub fn refuse(self) {
        let _ = self.reply.send(Decision::Denied);
    }
}

/// A clarifying `ask_user` question waiting on the operator.
pub struct PendingQuestion {
    request: QuestionRequest,
    lines: Vec<String>,
    reply: oneshot::Sender<QuestionOutcome>,
}

impl PendingQuestion {
    pub fn new(ask: QuestionAsk) -> Self {
        let lines = ask.request.render_lines();
        PendingQuestion {
            request: ask.request,
            lines,
            reply: ask.reply,
        }
    }

    /// Show the sanitized question, its options, and how to reply.
    pub fn show(&self, output: &dyn ReplOutput) {
        for line in &self.lines {
            output.info(line);
        }
        output.info(&question_hint(&self.request));
    }

    /// Decline the question (e.g. end of input).
    pub fn decline(self) {
        let _ = self.reply.send(QuestionOutcome::Declined);
    }
}

/// The prompt hint shown under a clarifying question in the inline REPL.
pub fn question_hint(request: &QuestionRequest) -> String {
    match (request.options.len(), request.allow_free_text) {
        (0, _) => "type your reply, or /skip to decline".to_string(),
        (1, true) => "answer with 1, type a custom reply, or /skip to decline".to_string(),
        (1, false) => "answer with 1, or /skip to decline".to_string(),
        (n, true) => format!("answer with 1-{n}, type a custom reply, or /skip to decline"),
        (n, false) => format!("answer with 1-{n}, or /skip to decline"),
    }
}

/// Where a submitted line went when routing against a consent prompt.
#[derive(Debug, PartialEq, Eq)]
pub enum Routed {
    /// It answered the waiting question.
    Answered,
    /// It was an answer, but the operator had stopped waiting: dropped.
    TooLate,
    /// It is not an answer, or nothing is waiting: the caller steers with it. A question still
    /// waiting stays in `pending`, to be shown again.
    Steering,
}

/// Route `line` while `pending` may hold a consent question.
pub fn route(pending: &mut Option<Pending>, line: &str) -> Routed {
    let Some(p) = pending.take() else {
        return Routed::Steering;
    };
    match parse(line) {
        Ok(decision) => match p.reply.send(decision) {
            Ok(()) => Routed::Answered,
            Err(_) => Routed::TooLate,
        },
        Err(NotAnAnswer) => {
            if !p.reply.is_closed() {
                *pending = Some(p);
            }
            Routed::Steering
        }
    }
}

/// Where a submitted line went when routing through [`PromptQueue`].
#[derive(Debug, PartialEq, Eq)]
pub enum QueueRouted {
    /// Answered the active consent or `ask_user` prompt.
    Answered,
    /// The prompt timed out before the line arrived; dropped and reported.
    TooLate,
    /// The line did not satisfy a waiting `ask_user` prompt; prompt re-shown, do not steer.
    Reprompt,
    /// No prompt consumed the line: treat it as steering (and call [`PromptQueue::reshow`] after).
    Steering,
}

enum ActivePrompt {
    Consent(Pending),
    Question(PendingQuestion),
}

impl ActivePrompt {
    fn is_closed(&self) -> bool {
        match self {
            ActivePrompt::Consent(p) => p.reply.is_closed(),
            ActivePrompt::Question(q) => q.reply.is_closed(),
        }
    }

    fn show(&self, output: &dyn ReplOutput) {
        match self {
            ActivePrompt::Consent(p) => p.show(output),
            ActivePrompt::Question(q) => q.show(output),
        }
    }

    fn dismiss(self) {
        match self {
            ActivePrompt::Consent(p) => p.refuse(),
            ActivePrompt::Question(q) => q.decline(),
        }
    }
}

/// Single-reader prompt serializer for the inline REPL: holds at most one active consent or
/// `ask_user` prompt on screen and queues any others in FIFO order so they never race for stdin.
#[derive(Default)]
pub struct PromptQueue {
    active: Option<ActivePrompt>,
    queued: VecDeque<ActivePrompt>,
}

impl PromptQueue {
    pub fn new() -> Self {
        PromptQueue::default()
    }

    /// Enqueue a consent prompt, displaying it immediately if no other prompt is active.
    pub fn push_consent(&mut self, ask: ConsentAsk, output: &dyn ReplOutput) {
        self.push(ActivePrompt::Consent(Pending::new(ask)), output);
    }

    /// Enqueue an `ask_user` question, displaying it immediately if no other prompt is active.
    pub fn push_question(&mut self, ask: QuestionAsk, output: &dyn ReplOutput) {
        self.push(ActivePrompt::Question(PendingQuestion::new(ask)), output);
    }

    fn push(&mut self, prompt: ActivePrompt, output: &dyn ReplOutput) {
        self.prune_closed(output);
        if self.active.is_none() {
            prompt.show(output);
            self.active = Some(prompt);
        } else {
            self.queued.push_back(prompt);
        }
    }

    /// Route one submitted line from the single terminal reader.
    pub fn route(&mut self, line: &str, output: &dyn ReplOutput) -> QueueRouted {
        let Some(active) = self.active.take() else {
            return QueueRouted::Steering;
        };
        match active {
            ActivePrompt::Consent(p) => match parse(line) {
                Ok(decision) => {
                    let res = if p.reply.send(decision).is_ok() {
                        QueueRouted::Answered
                    } else {
                        output.info(TOO_LATE);
                        QueueRouted::TooLate
                    };
                    self.promote_next(output);
                    res
                }
                Err(NotAnAnswer) => {
                    if !p.reply.is_closed() {
                        self.active = Some(ActivePrompt::Consent(p));
                    } else {
                        self.promote_next(output);
                    }
                    QueueRouted::Steering
                }
            },
            ActivePrompt::Question(q) => {
                if q.reply.is_closed() {
                    output.info(QUESTION_TOO_LATE);
                    self.promote_next(output);
                    return QueueRouted::TooLate;
                }
                match parse_question_answer(&q.request, line) {
                    Ok(outcome) => {
                        let res = if q.reply.send(outcome).is_ok() {
                            QueueRouted::Answered
                        } else {
                            output.info(QUESTION_TOO_LATE);
                            QueueRouted::TooLate
                        };
                        self.promote_next(output);
                        res
                    }
                    Err(NotAnAnswer) => {
                        q.show(output);
                        self.active = Some(ActivePrompt::Question(q));
                        QueueRouted::Reprompt
                    }
                }
            }
        }
    }

    /// Re-show the active prompt (if still open) after a steering line was printed.
    pub fn reshow(&mut self, output: &dyn ReplOutput) {
        self.prune_closed(output);
        if let Some(active) = &self.active {
            active.show(output);
        }
    }

    /// Refuse all pending consent prompts and decline all pending questions (e.g. on EOF).
    pub fn dismiss_all(&mut self) {
        if let Some(active) = self.active.take() {
            active.dismiss();
        }
        while let Some(next) = self.queued.pop_front() {
            next.dismiss();
        }
    }

    fn prune_closed(&mut self, output: &dyn ReplOutput) {
        if self.active.as_ref().is_some_and(ActivePrompt::is_closed) {
            self.active = None;
            self.promote_next(output);
        }
        self.queued.retain(|p| !p.is_closed());
    }

    fn promote_next(&mut self, output: &dyn ReplOutput) {
        while let Some(next) = self.queued.pop_front() {
            if !next.is_closed() {
                next.show(output);
                self.active = Some(next);
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::grants::GrantOrigin;
    use crate::operator::{ConsentRequest, QuestionOption};

    #[derive(Default)]
    struct CaptureOutput(Mutex<Vec<String>>);

    impl CaptureOutput {
        fn lines(&self) -> Vec<String> {
            self.0.lock().unwrap().clone()
        }
    }

    impl ReplOutput for CaptureOutput {
        fn assistant_delta(&self, _: &str) {}
        fn assistant_end(&self) {}
        fn tool_call(&self, _: &str, _: &serde_json::Value) {}
        fn tool_result(&self, _: &crate::tools::ToolResult, _: &[bee_core::AuditEvent]) {}
        fn error(&self, msg: &str) {
            self.0.lock().unwrap().push(format!("err:{msg}"));
        }
        fn info(&self, msg: &str) {
            self.0.lock().unwrap().push(msg.to_string());
        }
    }

    fn consent_ask() -> (ConsentAsk, oneshot::Receiver<Decision>) {
        let (reply, rx) = oneshot::channel();
        let ask = ConsentAsk {
            request: ConsentRequest {
                origin: GrantOrigin::Explicit,
                tools: vec!["bash".into()],
                filesystem: Default::default(),
                exec: Vec::new(),
                net: Vec::new(),
                http_targets: Vec::new(),
                turn: 1,
            },
            reply,
        };
        (ask, rx)
    }

    fn question_ask(allow_free_text: bool) -> (QuestionAsk, oneshot::Receiver<QuestionOutcome>) {
        let (reply, rx) = oneshot::channel();
        let ask = QuestionAsk {
            request: QuestionRequest {
                question: "Pick a DB".into(),
                options: vec![
                    QuestionOption {
                        label: "PostgreSQL".into(),
                        description: Some("SQL".into()),
                    },
                    QuestionOption {
                        label: "SQLite".into(),
                        description: None,
                    },
                ],
                allow_free_text,
                subagents: Vec::new(),
            },
            reply,
        };
        (ask, rx)
    }

    fn pending() -> (Option<Pending>, oneshot::Receiver<Decision>) {
        let (ask, rx) = consent_ask();
        (Some(Pending::new(ask)), rx)
    }

    #[test]
    fn only_yes_and_no_answer() {
        for yes in ["y", "Y", "yes", " YES ", "Yes\n"] {
            assert_eq!(parse(yes), Ok(Decision::Granted), "{yes:?}");
        }
        for no in ["n", "N", "no", " No "] {
            assert_eq!(parse(no), Ok(Decision::Denied), "{no:?}");
        }
        for other in ["", "yep", "nope", "y please", "ok", "sure", "1", "yes!"] {
            assert_eq!(parse(other), Err(NotAnAnswer), "{other:?}");
        }
    }

    #[test]
    fn an_answer_reaches_the_question() {
        let (mut p, mut rx) = pending();
        assert_eq!(route(&mut p, "y"), Routed::Answered);
        assert!(p.is_none());
        assert_eq!(rx.try_recv(), Ok(Decision::Granted));
    }

    #[test]
    fn anything_else_steers_and_keeps_the_question() {
        let (mut p, mut rx) = pending();
        assert_eq!(route(&mut p, "also check /var"), Routed::Steering);
        assert!(p.is_some(), "the question is still waiting");
        assert!(rx.try_recv().is_err(), "and unanswered");
        assert_eq!(route(&mut p, "no"), Routed::Answered);
        assert_eq!(rx.try_recv(), Ok(Decision::Denied));
    }

    #[test]
    fn a_late_answer_is_dropped_and_not_steered() {
        let (mut p, rx) = pending();
        drop(rx); // the operator stopped waiting
        assert_eq!(route(&mut p, "yes"), Routed::TooLate);
        assert!(p.is_none());
    }

    #[test]
    fn once_the_question_is_gone_a_line_is_just_steering() {
        let (mut p, rx) = pending();
        drop(rx);
        assert_eq!(route(&mut p, "keep going"), Routed::Steering);
        assert!(p.is_none(), "a dead question is not shown again");
        assert_eq!(route(&mut p, "y"), Routed::Steering);
    }

    #[test]
    fn question_accepts_number_label_free_text_and_skip() {
        let (ask, _rx) = question_ask(true);
        assert_eq!(
            parse_question_answer(&ask.request, "2"),
            Ok(QuestionOutcome::Answered(QuestionAnswer::option(
                1, "SQLite"
            )))
        );
        assert_eq!(
            parse_question_answer(&ask.request, "postgresql"),
            Ok(QuestionOutcome::Answered(QuestionAnswer::option(
                0,
                "PostgreSQL"
            )))
        );
        assert_eq!(
            parse_question_answer(&ask.request, "DuckDB instead"),
            Ok(QuestionOutcome::Answered(QuestionAnswer::free_text(
                "DuckDB instead"
            )))
        );
        assert_eq!(
            parse_question_answer(&ask.request, "/skip"),
            Ok(QuestionOutcome::Declined)
        );
        assert_eq!(parse_question_answer(&ask.request, "   "), Err(NotAnAnswer));

        let (strict, _rx) = question_ask(false);
        assert_eq!(
            parse_question_answer(&strict.request, "custom"),
            Err(NotAnAnswer)
        );
        assert_eq!(
            parse_question_answer(&strict.request, "1"),
            Ok(QuestionOutcome::Answered(QuestionAnswer::option(
                0,
                "PostgreSQL"
            )))
        );
    }

    #[test]
    fn prompt_queue_serializes_consent_and_questions_without_crossing_answers() {
        let out = CaptureOutput::default();
        let mut q = PromptQueue::new();

        // Question arrives first, then a consent request arrives while the question is active.
        let (q_ask, mut q_rx) = question_ask(true);
        let (c_ask, mut c_rx) = consent_ask();
        q.push_question(q_ask, &out);
        q.push_consent(c_ask, &out);

        // Typing "yes" answers the active question as free text — it MUST NOT grant the queued
        // consent prompt!
        assert_eq!(q.route("yes", &out), QueueRouted::Answered);
        assert_eq!(
            q_rx.try_recv(),
            Ok(QuestionOutcome::Answered(QuestionAnswer::free_text("yes")))
        );
        assert!(
            c_rx.try_recv().is_err(),
            "queued consent must not be answered by question reply"
        );
        // The queued consent prompt was promoted and shown.
        assert!(out.lines().iter().any(|l| l.contains(QUESTION)));

        // Now "n" refuses the promoted consent prompt.
        assert_eq!(q.route("n", &out), QueueRouted::Answered);
        assert_eq!(c_rx.try_recv(), Ok(Decision::Denied));
    }

    #[test]
    fn prompt_queue_reprompts_on_invalid_strict_choice_and_drops_timed_out_question() {
        let out = CaptureOutput::default();
        let mut q = PromptQueue::new();
        let (q_ask, mut q_rx) = question_ask(false);
        q.push_question(q_ask, &out);

        assert_eq!(q.route("invalid", &out), QueueRouted::Reprompt);
        assert!(q_rx.try_recv().is_err());

        // Drop receiver (timeout), then operator types an answer: dropped with QUESTION_TOO_LATE.
        drop(q_rx);
        assert_eq!(q.route("1", &out), QueueRouted::TooLate);
        assert!(out.lines().iter().any(|l| l == QUESTION_TOO_LATE));
    }
}
