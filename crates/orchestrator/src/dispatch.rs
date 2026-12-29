//! Ordered effect scheduling for assistant turns. Re-plan the uncommitted
//! suffix after each barrier because grants and tool availability can change.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lane {
    Exclusive,
    Parallel,
    Delegate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    pub lane: Lane,
    pub end: usize,
}

/// Only adjacent calls of the same class can overlap. A single call always
/// uses the sequential executor, including a lone delegation.
pub fn next_segment<T>(
    calls: &[T],
    next: usize,
    parallelism: usize,
    delegates: usize,
    classify: impl Fn(&T) -> Lane,
) -> Option<Segment> {
    let lane = classify(calls.get(next)?);
    let limit = match lane {
        Lane::Exclusive => 1,
        Lane::Parallel => parallelism.max(1),
        Lane::Delegate => delegates.max(1),
    };
    let count = 1 + calls[next + 1..]
        .iter()
        .take(limit - 1)
        .take_while(|call| classify(call) == lane)
        .count();
    Some(Segment {
        lane: if count == 1 { Lane::Exclusive } else { lane },
        end: next + count,
    })
}

#[cfg(test)]
mod tests {
    use super::{next_segment, Lane::*, Segment};
    #[test]
    fn bounded_parallel_groups_never_cross_a_barrier() {
        let calls = [
            Parallel, Parallel, Parallel, Exclusive, Delegate, Delegate, Parallel,
        ];
        let plan = |at| next_segment(&calls, at, 2, 4, |lane| *lane);
        assert_eq!(
            plan(0),
            Some(Segment {
                lane: Parallel,
                end: 2
            })
        );
        assert_eq!(
            plan(2),
            Some(Segment {
                lane: Exclusive,
                end: 3
            })
        );
        assert_eq!(
            plan(3),
            Some(Segment {
                lane: Exclusive,
                end: 4
            })
        );
        assert_eq!(
            plan(4),
            Some(Segment {
                lane: Delegate,
                end: 6
            })
        );
        assert_eq!(
            plan(6),
            Some(Segment {
                lane: Exclusive,
                end: 7
            })
        );
        assert_eq!(plan(7), None);
    }
}
