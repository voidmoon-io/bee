//! Retry provider requests before they produce output. Stream consumption stays with the caller.

use std::{
    future::Future,
    time::{Duration, Instant},
};

use super::{Conversation, EventStream, Model, ModelError, ToolChoice, ToolSchema, Turn};

/// The longest wait a provider may ask for (`Retry-After`, or a delay named in an error body) that
/// is slept inline: 120 seconds, the REPL's stream idle limit (`DEFAULT_STREAM_IDLE_SECS`), which
/// is the longest bee otherwise waits on a provider that says nothing. The wait is whatever the
/// endpoint answers, so a longer one is never slept: the request fails and names the wait.
pub(crate) const MAX_RETRY_AFTER: Duration = Duration::from_secs(120);

pub(crate) async fn request<T, F, Fut>(
    mut send: F,
    max_retries: u32,
    deadline: Option<Instant>,
) -> Result<T, String>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, ModelError>>,
{
    let deadline = deadline.map(tokio::time::Instant::from_std);
    for attempt in 0..=max_retries {
        let reply = if let Some(deadline) = deadline {
            if tokio::time::Instant::now() >= deadline {
                return Err("episode deadline exceeded".into());
            }
            tokio::time::timeout_at(deadline, send())
                .await
                .map_err(|_| "episode deadline exceeded".to_string())?
        } else {
            send().await
        };
        match reply {
            Ok(value) => return Ok(value),
            Err(ModelError::Transient {
                status,
                retry_after,
            }) => {
                if attempt == max_retries {
                    return Err(format!(
                        "transient provider error (status {status}) after {attempt} retries"
                    ));
                }
                if let Some(wait) = retry_after.filter(|wait| *wait > MAX_RETRY_AFTER) {
                    return Err(format!(
                        "transient provider error (status {status}): the provider asked for a \
                         {}s wait before a retry, over the {}s bee waits",
                        wait.as_secs(),
                        MAX_RETRY_AFTER.as_secs()
                    ));
                }
                let delay = retry_after.unwrap_or_else(|| {
                    crate::schedule::retry::backoff(attempt.saturating_add(1), 6)
                });
                if let Some(deadline) = deadline {
                    if delay >= deadline.saturating_duration_since(tokio::time::Instant::now()) {
                        tokio::time::sleep_until(deadline).await;
                        return Err("episode deadline exceeded".into());
                    }
                }
                tokio::time::sleep(delay).await;
            }
            Err(ModelError::Auth) => return Err("provider authentication failed".into()),
            Err(ModelError::Request(m)) => return Err(format!("provider rejected request: {m}")),
            Err(ModelError::Decode(m)) => return Err(format!("could not decode response: {m}")),
            Err(e @ ModelError::ContextOverflow(_)) => return Err(e.to_string()),
            Err(e @ ModelError::ContentFilter(_)) => return Err(e.to_string()),
        }
    }
    unreachable!("the last attempt always returns")
}

/// One provider round-trip with bounded exponential backoff on transient errors (FR-017). Never
/// sleeps past `deadline`. Returns a human-readable detail string on terminal failure.
pub async fn complete_with_retry(
    model: &dyn Model,
    convo: &Conversation,
    schemas: &[ToolSchema],
    max_retries: u32,
    deadline: Instant,
) -> Result<Turn, String> {
    request(
        || {
            crate::execution::complete(
                crate::execution::Purpose::Conversation,
                model,
                convo,
                schemas,
                None,
            )
        },
        max_retries,
        Some(deadline),
    )
    .await
}

pub async fn summarize_with_retry(
    model: &dyn Model,
    convo: &Conversation,
    schemas: &[ToolSchema],
    choice: Option<&ToolChoice>,
    max_retries: u32,
    deadline: Instant,
) -> Result<Turn, String> {
    request(
        || {
            crate::execution::complete(
                crate::execution::Purpose::Compaction,
                model,
                convo,
                schemas,
                choice,
            )
        },
        max_retries,
        Some(deadline),
    )
    .await
}

/// Open one provider stream with bounded exponential backoff on transient (429/5xx) errors. Only the
/// stream-open call is retried; once tokens have been rendered a mid-stream failure is surfaced, not
/// retried. There is no wall-clock deadline — the user is waiting and can always re-send — so this
/// simply caps the number of attempts.
pub async fn stream_with_retry(
    model: &dyn Model,
    convo: &Conversation,
    schemas: &[ToolSchema],
    max_retries: u32,
) -> Result<EventStream, String> {
    request(
        || crate::execution::stream(model, convo, schemas),
        max_retries,
        None,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[tokio::test(start_paused = true)]
    async fn transient_failure_can_recover() {
        let calls = Cell::new(0);
        let value = request(
            || {
                calls.set(calls.get() + 1);
                let attempt = calls.get();
                async move {
                    if attempt == 1 {
                        Err(ModelError::Transient {
                            status: 503,
                            retry_after: None,
                        })
                    } else {
                        Ok("recovered")
                    }
                }
            },
            1,
            None,
        )
        .await
        .unwrap();
        assert_eq!(value, "recovered");
        assert_eq!(calls.get(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn deadline_cancels_inflight_request() {
        let result: Result<(), _> = request(
            std::future::pending,
            3,
            Some(Instant::now() + Duration::from_secs(1)),
        )
        .await;
        assert_eq!(result.unwrap_err(), "episode deadline exceeded");
    }

    #[tokio::test(start_paused = true)]
    async fn honors_retry_after_and_retry_limit() {
        let calls = Cell::new(0);
        let start = tokio::time::Instant::now();
        let result: Result<(), _> = request(
            || {
                calls.set(calls.get() + 1);
                async {
                    Err(ModelError::Transient {
                        status: 429,
                        retry_after: Some(Duration::from_secs(3)),
                    })
                }
            },
            2,
            None,
        )
        .await;
        assert!(result.unwrap_err().contains("after 2 retries"));
        assert_eq!(calls.get(), 3);
        assert_eq!(start.elapsed(), Duration::from_secs(6));
    }

    #[tokio::test(start_paused = true)]
    async fn deadline_stops_backoff_without_another_request() {
        let calls = Cell::new(0);
        let result: Result<(), _> = request(
            || {
                calls.set(calls.get() + 1);
                async {
                    Err(ModelError::Transient {
                        status: 503,
                        retry_after: Some(Duration::from_secs(30)),
                    })
                }
            },
            3,
            Some(Instant::now() + Duration::from_secs(1)),
        )
        .await;
        assert_eq!(result.unwrap_err(), "episode deadline exceeded");
        assert_eq!(calls.get(), 1);
    }

    /// The wait is the endpoint's to name. One over the ceiling is never slept, with or without a
    /// deadline; one at the ceiling still is.
    #[tokio::test(start_paused = true)]
    async fn a_retry_after_over_the_ceiling_fails_without_sleeping() {
        for deadline in [None, Some(Instant::now() + Duration::from_secs(7_200))] {
            let calls = Cell::new(0);
            let start = tokio::time::Instant::now();
            let result: Result<(), _> = request(
                || {
                    calls.set(calls.get() + 1);
                    async {
                        Err(ModelError::Transient {
                            status: 503,
                            retry_after: Some(Duration::from_secs(99_999_999)),
                        })
                    }
                },
                5,
                deadline,
            )
            .await;
            let err = result.unwrap_err();
            assert!(
                err.contains("status 503")
                    && err.contains("99999999s wait")
                    && err.contains("120s"),
                "{err}"
            );
            assert_eq!(calls.get(), 1, "no retry after a refused wait");
            assert_eq!(start.elapsed(), Duration::ZERO, "nothing was slept");
        }

        let calls = Cell::new(0);
        let start = tokio::time::Instant::now();
        let value = request(
            || {
                calls.set(calls.get() + 1);
                let attempt = calls.get();
                async move {
                    if attempt == 1 {
                        Err(ModelError::Transient {
                            status: 429,
                            retry_after: Some(MAX_RETRY_AFTER),
                        })
                    } else {
                        Ok("recovered")
                    }
                }
            },
            1,
            None,
        )
        .await
        .unwrap();
        assert_eq!(value, "recovered");
        assert_eq!(start.elapsed(), MAX_RETRY_AFTER);
    }

    #[tokio::test]
    async fn permanent_errors_are_not_retried() {
        let calls = Cell::new(0);
        let result: Result<(), _> = request(
            || {
                calls.set(calls.get() + 1);
                async { Err(ModelError::Auth) }
            },
            5,
            None,
        )
        .await;
        assert_eq!(result.unwrap_err(), "provider authentication failed");
        assert_eq!(calls.get(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn cumulative_backoffs_respect_deadline_on_virtual_clock() {
        let calls = Cell::new(0);
        let start = tokio::time::Instant::now();
        let result: Result<(), _> = request(
            || {
                calls.set(calls.get() + 1);
                async {
                    Err(ModelError::Transient {
                        status: 503,
                        retry_after: Some(Duration::from_millis(600)),
                    })
                }
            },
            5,
            Some(Instant::now() + Duration::from_secs(1)),
        )
        .await;
        assert_eq!(result.unwrap_err(), "episode deadline exceeded");
        // Attempt 1 sleeps 600ms (400ms left); attempt 2 sees 600ms >= 400ms and stops at ~1.0s.
        assert_eq!(calls.get(), 2);
        assert!(
            start.elapsed() >= Duration::from_secs(1)
                && start.elapsed() < Duration::from_millis(1_100),
            "expected ~1s elapsed on virtual clock, got {:?}",
            start.elapsed()
        );
    }
}
