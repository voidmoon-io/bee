//! Wakeups: an agent asks to be started again later, in the same conversation.
//!
//! The agent leaves itself a note and a time with `wake_create`, ends its turn, and costs nothing
//! until then. When the time comes the front-end (the TUI, or `bee acp`) takes the wakeup with
//! [`Wakeups::take_due`] and runs a turn whose message is the note, under the session's own policy and
//! consent — a wakeup grants nothing.
//!
//! Waiting is one timer for the earliest due time and a bell for changes ([`Wakeups::due`]); there is
//! no tick. Wakeups are saved ([`store`]), so one that comes due while its session is closed runs when
//! the session is next resumed, marked late.

use std::fs::File;
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::Notify;

pub mod store;
pub mod timer;
pub mod when;

use store::{State, Wakeup, WakeupStore};
use when::When;

/// The most wakeups one session may have waiting.
pub const MAX_ACTIVE: usize = 20;
pub const MAX_NOTE_CHARS: usize = 4000;
/// Finished wakeups kept for `wake_list`.
const KEEP_FINISHED: usize = 20;
/// A wakeup that runs at most this long after its time is not called late.
const LATE_AFTER_SECS: i64 = 60;

/// One session's wakeups, shared by the `wake_*` tools and the front-end that runs them.
pub struct Wakeups {
    store: WakeupStore,
    /// Rung when the earliest due time may have changed.
    changed: Notify,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    session_id: Option<String>,
    /// Held for as long as this process runs the session's wakeups.
    lease: Option<File>,
    wakeups: Vec<Wakeup>,
}

impl Inner {
    /// The next wakeup this process is to run, by index, and when. `None` without the lease.
    fn earliest(&self) -> Option<(usize, i64)> {
        self.lease.as_ref()?;
        self.wakeups
            .iter()
            .enumerate()
            .filter(|(_, w)| w.state == State::Active)
            .map(|(i, w)| (i, w.due_at))
            .min_by_key(|(_, due_at)| *due_at)
    }
}

/// A wakeup whose time has come, already recorded as run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fired {
    pub id: String,
    /// The message that starts the turn.
    pub prompt: String,
    /// One line for the operator.
    pub notice: String,
}

/// What [`Wakeups::create`] made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Created {
    pub wakeup: Wakeup,
    pub now: i64,
}

impl Wakeups {
    pub fn new(store: WakeupStore) -> Arc<Wakeups> {
        Arc::new(Wakeups {
            store,
            changed: Notify::new(),
            inner: Mutex::default(),
        })
    }

    /// Serve `session_id`: take its lease and load what it has waiting. Returns lines the operator
    /// should see.
    pub fn attach(&self, session_id: &str) -> Vec<String> {
        let mut notices = Vec::new();
        let now = timer::now_unix();
        {
            let mut inner = self.lock();
            *inner = Inner {
                session_id: Some(session_id.to_string()),
                ..Inner::default()
            };
            // A session that never had a wakeup leaves nothing on disk until its first one.
            if self.store.exists(session_id) {
                match self.take_over(&mut inner, session_id) {
                    Ok(problems) => notices.extend(problems),
                    Err(e) => notices.push(format!("wakeups are unavailable: {e}")),
                }
                let active = inner
                    .wakeups
                    .iter()
                    .filter(|w| w.state == State::Active)
                    .count();
                if active > 0 && inner.lease.is_none() {
                    notices.push(format!(
                        "this session is open in another bee, which runs its {active} wakeup(s)"
                    ));
                }
            }
        }
        for w in self.store.waiting_elsewhere(session_id, now) {
            notices.push(format!(
                "session {} has {} wakeup(s) waiting, {} overdue; they run when you open it: bee \
                 repl --resume {}",
                w.session_id, w.count, w.overdue, w.session_id
            ));
        }
        self.changed.notify_waiters();
        notices
    }

    /// Become the process that runs the session's wakeups, unless another bee is, and load them.
    /// Returns a line for each that could not be read.
    fn take_over(&self, inner: &mut Inner, session_id: &str) -> Result<Vec<String>, String> {
        // A bee starting elsewhere holds the lease for an instant to see whether anyone does
        // (`WakeupStore::waiting_elsewhere`), so one refusal is not an answer.
        for attempt in 0..5 {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            inner.lease = self.store.lease(session_id)?;
            if inner.lease.is_some() {
                break;
            }
        }
        // Read under the lease, so nothing the last holder wrote is missed.
        let (wakeups, problems) = self.store.load(session_id)?;
        inner.wakeups = wakeups;
        Ok(problems)
    }

    /// Save a wakeup. The error is for the agent: it says what to change.
    pub fn create(
        &self,
        when: &When,
        note: &str,
        timezone: Option<&str>,
        until: Option<&str>,
    ) -> Result<Created, String> {
        let now = timer::now_unix_ceil();
        let note = note.trim();
        if note.is_empty() {
            return Err("`note` is empty: write what to do when you wake, and why".into());
        }
        if note.chars().count() > MAX_NOTE_CHARS {
            return Err(format!("`note` is longer than {MAX_NOTE_CHARS} characters"));
        }
        let (tz, tz_name) = when::zone(timezone)?;
        let (schedule, due_at) = when::resolve(when, now, &tz)?;
        let until = match (until, schedule.repeats()) {
            (Some(_), false) => return Err("`until` only applies to `cron` and `every`".into()),
            (Some(u), true) => {
                let u = when::parse_time(u, &tz)?;
                if u < due_at {
                    return Err(format!(
                        "`until` is before the first run, {}",
                        when::describe(due_at, &tz)
                    ));
                }
                if u - now > when::MAX_HORIZON_SECS {
                    return Err("`until` is more than five years away".into());
                }
                Some(u)
            }
            (None, true) => Some(due_at + when::DEFAULT_REPEAT_SECS),
            (None, false) => None,
        };

        let mut inner = self.lock();
        let Some(session_id) = inner.session_id.clone() else {
            return Err("this session cannot hold wakeups".into());
        };
        if inner.lease.is_none() {
            self.take_over(&mut inner, &session_id)?;
        }
        if inner.lease.is_none() {
            return Err(
                "this session is open in another bee, which runs its wakeups; create it there"
                    .into(),
            );
        }
        let active = inner
            .wakeups
            .iter()
            .filter(|w| w.state == State::Active)
            .count();
        if active >= MAX_ACTIVE {
            return Err(format!(
                "this session already has {MAX_ACTIVE} wakeups waiting; cancel one with wake_cancel"
            ));
        }
        let number = inner.wakeups.iter().map(Wakeup::number).max().unwrap_or(0) + 1;
        let wakeup = Wakeup {
            timezone: tz_name,
            created_at: now,
            due_at,
            until,
            ..Wakeup::new(format!("w{number}"), session_id, note.into(), schedule)
        };
        self.store.save(&wakeup)?;
        inner.wakeups.push(wakeup.clone());
        self.prune(&mut inner);
        drop(inner);
        self.changed.notify_waiters();
        Ok(Created { wakeup, now })
    }

    /// Cancel an active wakeup.
    pub fn cancel(&self, id: &str) -> Result<Wakeup, String> {
        let mut inner = self.lock();
        if inner.lease.is_none() {
            return Err("this session is open in another bee, which runs its wakeups".into());
        }
        let Some(w) = inner.wakeups.iter_mut().find(|w| w.id == id) else {
            return Err(format!("no wakeup '{id}' in this session; see wake_list"));
        };
        if w.state != State::Active {
            return Err(format!("wakeup {id} is not waiting any more"));
        }
        let mut cancelled = w.clone();
        cancelled.state = State::Cancelled;
        self.store.save(&cancelled)?;
        *w = cancelled.clone();
        drop(inner);
        self.changed.notify_waiters();
        Ok(cancelled)
    }

    /// Every wakeup of the session still known, in id order.
    pub fn list(&self) -> Vec<Wakeup> {
        self.lock().wakeups.clone()
    }

    /// Wait until a wakeup is due. Cancel-safe, and returns at once while one is due.
    pub async fn due(&self) {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            // Registered before the state is read, so a change in between is not missed.
            changed.as_mut().enable();
            let next = self.lock().earliest().map(|(_, due_at)| due_at);
            match next {
                None => changed.await,
                Some(at) if at <= timer::now_unix() => return,
                Some(at) => tokio::select! {
                    () = changed => {}
                    () = timer::sleep_until(at) => {}
                },
            }
        }
    }

    /// The earliest wakeup that is due, recorded as run before it is returned, so a crash during its
    /// turn does not run it again.
    pub fn take_due(&self) -> Option<Fired> {
        let now = timer::now_unix();
        let mut inner = self.lock();
        let (index, _) = inner.earliest().filter(|(_, due_at)| *due_at <= now)?;
        let w = inner.wakeups.get_mut(index)?;
        let due_at = w.due_at;
        let tz = w.tz();
        let next = w
            .schedule
            .next_after(due_at, now, &tz)
            .filter(|next| w.until.is_none_or(|u| *next <= u));
        w.runs += 1;
        w.last_fired_at = Some(now);
        match next {
            Some(next) => w.due_at = next,
            None => w.state = State::Done,
        }
        let mut fired = fired(w, due_at, now, &tz);
        if let Err(e) = self.store.save(w) {
            fired.notice = format!("{} ({e}; it may run again after a restart)", fired.notice);
        }
        Some(fired)
    }

    fn prune(&self, inner: &mut Inner) {
        let finished = inner
            .wakeups
            .iter()
            .filter(|w| w.state != State::Active)
            .count();
        let mut extra = finished.saturating_sub(KEEP_FINISHED);
        inner.wakeups.retain(|w| {
            let drop = extra > 0 && w.state != State::Active;
            if drop {
                extra -= 1;
                self.store.remove(w);
            }
            !drop
        });
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The turn's message. It is the agent's own note, but it arrives where the operator's messages do, so
/// it says who it is from: nobody has just asked for anything, and nobody may be watching.
fn fired(w: &Wakeup, due_at: i64, now: i64, tz: &jiff::tz::TimeZone) -> Fired {
    let late = now - due_at;
    let late = if late > LATE_AFTER_SECS {
        format!(", {} late", when::human_secs(late))
    } else {
        String::new()
    };
    let repeat = match (w.schedule.repeats(), w.state) {
        (false, _) => String::new(),
        (true, State::Active) => format!(
            " It repeats; next run {}. Cancel it with wake_cancel once it is no longer needed.",
            when::describe(w.due_at, tz)
        ),
        (true, _) => " This was its last run; create a new one if you still need it.".into(),
    };
    Fired {
        id: w.id.clone(),
        prompt: format!(
            "[bee wakeup {id}] This message is from bee, not from the user, who may be away. You \
             set this wakeup on {set}; it was due {due}{late}. It is now {now}.{repeat}\n\nYour \
             note to yourself:\n{note}",
            id = w.id,
            set = when::describe(w.created_at, tz),
            due = when::describe(due_at, tz),
            now = when::describe(now, tz),
            note = w.note,
        ),
        notice: format!("wakeup {}{late}: {}", w.id, first_line(&w.note)),
    }
}

/// The note's first line, shortened for a one-line display.
pub fn first_line(note: &str) -> String {
    const MAX: usize = 100;
    let line = crate::safe_text::safe_line(note.lines().next().unwrap_or_default()).into_owned();
    if line.chars().count() <= MAX {
        return line;
    }
    line.chars().take(MAX - 1).collect::<String>() + "…"
}

/// Wait until one of `wakeups` is due, or forever when the session has none: a `select!` branch.
pub async fn due(wakeups: Option<&Arc<Wakeups>>) {
    match wakeups {
        Some(w) => w.due().await,
        None => std::future::pending().await,
    }
}

/// Offer the `wake_*` tools named in `enabled`, backed by `wakeups`, to the session's registry.
pub fn install(
    registry: &mut crate::tools::ToolRegistry,
    wakeups: &Arc<Wakeups>,
    enabled: &[String],
) {
    let mut deps = (**registry.deps()).clone();
    deps.wakeups = Some(wakeups.clone());
    registry.set_deps(Arc::new(deps));
    for name in crate::tools::WAKE_TOOLS {
        if enabled.iter().any(|t| t == name) {
            // Every name in `WAKE_TOOLS` is known.
            let _ = registry.register(name);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn open() -> (tempfile::TempDir, Arc<Wakeups>) {
        let tmp = tempfile::tempdir().unwrap();
        let w = reopen(&tmp, "s1");
        (tmp, w)
    }

    fn reopen(tmp: &tempfile::TempDir, session: &str) -> Arc<Wakeups> {
        let w = Wakeups::new(WakeupStore::new(&tmp.path().join("wakeups"), tmp.path()));
        w.attach(session);
        w
    }

    fn after(s: &str) -> When {
        When {
            after: Some(s.into()),
            ..When::default()
        }
    }

    fn every(s: &str) -> When {
        When {
            every: Some(s.into()),
            ..When::default()
        }
    }

    /// Move a saved wakeup into the past, as if bee had been closed when it came due.
    fn age(w: &Wakeups, id: &str, secs: i64) {
        let mut inner = w.lock();
        let x = inner.wakeups.iter_mut().find(|x| x.id == id).unwrap();
        x.due_at -= secs;
        w.store.save(x).unwrap();
    }

    async fn is_due(w: &Wakeups) -> bool {
        tokio::time::timeout(Duration::from_millis(100), w.due())
            .await
            .is_ok()
    }

    #[tokio::test]
    async fn a_wakeup_comes_due_once_and_carries_the_note() {
        let (_tmp, w) = open();
        let start = std::time::Instant::now();
        w.create(&after("2s"), "check the scan\nthen report", None, None)
            .unwrap();
        assert!(w.take_due().is_none(), "not yet");
        tokio::time::timeout(Duration::from_secs(6), w.due())
            .await
            .expect("due soon after its time");
        assert!(start.elapsed() >= Duration::from_secs(2), "cut short");
        let fired = w.take_due().unwrap();
        assert!(fired.prompt.contains("not from the user"));
        assert!(fired.prompt.ends_with("check the scan\nthen report"));
        assert!(!fired.prompt.contains("late"));
        assert_eq!(fired.notice, "wakeup w1: check the scan");
        assert!(w.take_due().is_none());
        assert!(!is_due(&w).await);
    }

    #[tokio::test]
    async fn a_waiter_hears_of_an_earlier_wakeup_and_of_a_cancelled_one() {
        let (_tmp, w) = open();
        w.create(&after("1h"), "later", None, None).unwrap();
        let waiter = tokio::spawn({
            let w = w.clone();
            async move { w.due().await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        w.create(&after("1s"), "sooner", None, None).unwrap();
        tokio::time::timeout(Duration::from_secs(4), waiter)
            .await
            .expect("the new wakeup re-arms the wait")
            .unwrap();
        w.cancel("w2").unwrap();
        assert!(!is_due(&w).await, "a cancelled wakeup never comes due");
        assert!(w.cancel("w2").is_err());
        assert!(w.cancel("w9").is_err());
    }

    #[tokio::test]
    async fn one_missed_while_closed_runs_late_on_resume_and_only_once() {
        let (tmp, w) = open();
        w.create(&after("1h"), "n", None, None).unwrap();
        age(&w, "w1", 3 * 3600 + 30);
        drop(w);

        let w = reopen(&tmp, "s1");
        assert!(is_due(&w).await);
        let fired = w.take_due().unwrap();
        assert!(fired.prompt.contains("2h late"), "{}", fired.prompt);
        drop(w);
        assert!(
            !is_due(&reopen(&tmp, "s1")).await,
            "recorded before the turn"
        );
    }

    #[tokio::test]
    async fn a_repeat_runs_once_however_many_it_missed_and_stops_at_its_end() {
        let (_tmp, w) = open();
        w.create(&every("10m"), "n", None, None).unwrap();
        age(&w, "w1", 2 * 3600);
        let fired = w.take_due().unwrap();
        assert!(fired.prompt.contains("It repeats; next run"));
        assert!(w.take_due().is_none(), "missed runs collapse into one");

        // By default a repeat ends; its last run says so.
        age(&w, "w1", 3600);
        w.lock().wakeups[0].until = Some(timer::now_unix());
        let fired = w.take_due().unwrap();
        assert!(fired.prompt.contains("last run"), "{}", fired.prompt);
        assert_eq!(w.list()[0].state, State::Done);
        assert_eq!(w.list()[0].runs, 2);
    }

    #[tokio::test]
    async fn only_the_bee_holding_the_session_runs_its_wakeups() {
        let (tmp, w) = open();
        w.create(&after("1h"), "n", None, None).unwrap();
        age(&w, "w1", 2 * 3600);
        let second = Wakeups::new(WakeupStore::new(&tmp.path().join("wakeups"), tmp.path()));
        let notices = second.attach("s1");
        assert!(notices.iter().any(|n| n.contains("another bee")));
        assert!(!is_due(&second).await);
        assert!(second.take_due().is_none());
        assert!(second.create(&after("1h"), "n", None, None).is_err());
        assert!(second.cancel("w1").is_err());
        assert!(w.take_due().is_some());
    }

    #[test]
    fn a_session_without_wakeups_leaves_nothing_on_disk() {
        let (tmp, w) = open();
        assert!(!tmp.path().join("wakeups").exists());
        w.create(&after("1h"), "n", None, None).unwrap();
        assert!(w.store.exists("s1"));
    }

    #[test]
    fn another_sessions_waiting_wakeups_are_announced() {
        let (tmp, w) = open();
        w.create(&after("1h"), "n", None, None).unwrap();
        drop(w);
        let other = Wakeups::new(WakeupStore::new(&tmp.path().join("wakeups"), tmp.path()));
        let notices = other.attach("s2");
        assert!(
            notices.iter().any(|n| n.contains("bee repl --resume s1")),
            "{notices:?}"
        );
    }

    #[test]
    fn limits_hold_and_finished_wakeups_are_pruned_without_reusing_ids() {
        let (_tmp, w) = open();
        assert!(w.create(&after("1h"), "  ", None, None).is_err());
        assert!(w
            .create(&after("1h"), "n", None, Some("2099-01-01"))
            .is_err());
        assert!(w
            .create(&after("1h"), "n", Some("Mars/Base"), None)
            .is_err());
        for _ in 0..MAX_ACTIVE {
            w.create(&after("1h"), "n", None, None).unwrap();
        }
        let e = w.create(&after("1h"), "n", None, None).unwrap_err();
        assert!(e.contains("wake_cancel"), "{e}");
        for n in 1..=MAX_ACTIVE {
            w.cancel(&format!("w{n}")).unwrap();
        }
        for n in 0..5 {
            let c = w.create(&after("1h"), "n", None, None).unwrap();
            assert_eq!(c.wakeup.id, format!("w{}", MAX_ACTIVE + 1 + n));
            w.cancel(&c.wakeup.id).unwrap();
        }
        assert!(w.list().len() <= KEEP_FINISHED + 1);
        let (on_disk, _) = w.store.load("s1").unwrap();
        assert_eq!(on_disk, w.list());
    }
}
