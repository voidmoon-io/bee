//! Sleep until a wall-clock time without polling.
//!
//! A monotonic timer, which is what `tokio::time::sleep` uses, stops while the machine is suspended,
//! so "wake me at nine" set on a laptop would come hours late. On Linux this arms one absolute
//! `CLOCK_REALTIME` timer: the kernel wakes bee exactly once, and it accounts for suspend and for
//! clock changes. Elsewhere it falls back to re-reading the clock every minute.

/// Return once the wall clock reaches `unix` seconds. Cancel-safe.
pub async fn sleep_until(unix: i64) {
    #[cfg(target_os = "linux")]
    if linux::wait(unix).await.is_ok() {
        return;
    }
    coarse(unix).await;
}

/// The wall clock, in Unix seconds.
pub fn now_unix() -> i64 {
    jiff::Timestamp::now().as_second()
}

/// The wall clock, rounded up to a whole second: a wait counted from here is never cut short.
pub fn now_unix_ceil() -> i64 {
    let now = jiff::Timestamp::now();
    now.as_second() + i64::from(now.subsec_nanosecond() > 0)
}

async fn coarse(unix: i64) {
    loop {
        let left = unix - now_unix();
        if left <= 0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_secs(left.min(60) as u64)).await;
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use tokio::io::unix::AsyncFd;
    use tokio::io::Interest;

    pub async fn wait(unix: i64) -> io::Result<()> {
        // SAFETY: the `OwnedFd` is open, and the `AsyncFd` owns it until both are dropped.
        let fd = unsafe { AsyncFd::register_with_interest(arm(unix)?, Interest::READABLE)? };
        // The timer fires once, so readiness is the whole answer; the count in it is not needed.
        fd.readable().await?.retain_ready();
        Ok(())
    }

    fn arm(unix: i64) -> io::Result<OwnedFd> {
        // SAFETY: no pointers; the result is checked before use.
        let raw = unsafe {
            libc::timerfd_create(libc::CLOCK_REALTIME, libc::TFD_NONBLOCK | libc::TFD_CLOEXEC)
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` was just created, is valid, and nothing else owns it.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let spec = libc::itimerspec {
            it_interval: libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
            // All zeroes would disarm the timer, so a time at or before the epoch is one nanosecond
            // after it: already past, and fires at once.
            it_value: libc::timespec {
                tv_sec: unix.max(0) as libc::time_t,
                tv_nsec: i64::from(unix <= 0) as _,
            },
        };
        // SAFETY: `fd` is an open timerfd, `spec` outlives the call, and a null old value is allowed.
        let rc = unsafe {
            libc::timerfd_settime(
                fd.as_raw_fd(),
                libc::TFD_TIMER_ABSTIME,
                &spec,
                std::ptr::null_mut(),
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fd)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[tokio::test]
    async fn it_waits_for_the_wall_clock_and_returns_at_once_for_the_past() {
        let start = Instant::now();
        sleep_until(now_unix() - 5).await;
        sleep_until(0).await;
        assert!(start.elapsed() < Duration::from_millis(500));

        let target = now_unix() + 2;
        sleep_until(target).await;
        assert!(now_unix() >= target, "woke before the time");
        assert!(start.elapsed() < Duration::from_secs(4), "woke late");
    }
}
