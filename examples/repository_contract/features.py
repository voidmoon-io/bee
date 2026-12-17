"""Feature requests and independent examples, fixed before generating contracts."""

FEATURES = {
    "gap_runs": (
        "Group sorted distinct integers into maximal lists. Keep consecutive input values in the same group if at most n integers are missing between them.",
        [
            ([], 1, []),
            ([-5, -3, -1, 3], 1, [[-5, -3, -1], [3]]),
            ([1, 4, 8, 10], 2, [[1, 4], [8, 10]]),
            ([9], 2, [[9]]),
        ],
    ),
    "tail_windows": (
        "Return every full length-n contiguous window as a list, advancing one position. Then include exactly one shorter nonempty trailing window starting one position after the last full window. If no full window fits, return the whole nonempty input as one window.",
        [
            ([], 2, []),
            ([4, 5], 3, [[4, 5]]),
            ([1, 2, 3], 3, [[1, 2, 3], [2, 3]]),
            ([1, 2, 3, 4], 2, [[1, 2], [2, 3], [3, 4], [4]]),
            ([1, 2], 1, [[1], [2]]),
        ],
    ),
    "bounded_runs": (
        "Run-length encode consecutive equal values as [value,count] pairs. Split long runs into as many count-n pairs as possible followed by any nonzero remainder.",
        [
            ([], 2, []),
            ([0, 0, 0, 0, 1, 0], 2, [[0, 2], [0, 2], [1, 1], [0, 1]]),
            ([-1, -1, -1], 2, [[-1, 2], [-1, 1]]),
            ([3, 3], 1, [[3, 1], [3, 1]]),
        ],
    ),
    "repeat_distance": (
        "For each element return its distance in positions to the nearest previous occurrence of that value, or zero when no such occurrence is within the previous n positions. Count all input positions.",
        [
            ([], 1, []),
            ([1, 2, 1, 3, 2, 1], 2, [0, 0, 2, 0, 0, 0]),
            ([0, 0, 0, 1, 0], 1, [0, 1, 1, 0, 0]),
            ([-2, 3, -2, -2], 3, [0, 0, 2, 1]),
        ],
    ),
    "balanced_blocks": (
        "Partition the input into the fewest nonempty contiguous lists of length at most n whose lengths differ by at most one. Put longer lists first.",
        [
            ([], 3, []),
            ([1, 2, 3, 4, 5], 4, [[1, 2, 3], [4, 5]]),
            (list(range(10)), 4, [[0, 1, 2, 3], [4, 5, 6], [7, 8, 9]]),
            ([1, 2], 1, [[1], [2]]),
        ],
    ),
    "budget_groups": (
        "Greedily pack nonnegative integers in order into lists with sum at most n. Include zeros even when the current list sums to n. An oversized value must stand alone, including when zeros follow it.",
        [
            ([], 1, []),
            ([2, 0, 0, 3, 0, 1], 2, [[2, 0, 0], [3], [0, 1]]),
            ([0, 5, 4, 0], 3, [[0], [5], [4], [0]]),
            ([0, 0], 2, [[0, 0]]),
        ],
    ),
    "zero_neighborhoods": (
        "For every zero take the inclusive interval of positions within n places of it, clipped to the input. Merge overlapping intervals but keep merely adjacent intervals separate. Return [start,end] index pairs in ascending order.",
        [
            ([], 2, []),
            ([1, 1], 1, []),
            ([0, 1, 1, 0], 1, [[0, 1], [2, 3]]),
            ([0, 1, 0, 1, 0], 1, [[0, 4]]),
            ([3, 0], 4, [[0, 1]]),
        ],
    ),
    "every_nth_unique": (
        "Keep the nth, 2nth, 3nth and later multiples of n occurrences of each value independently. Return those values in the order in which the qualifying occurrences arrive.",
        [
            ([], 2, []),
            ([1, 2, 2, 1, 1, 1, 2], 2, [2, 1, 1]),
            ([1, -1, 1], 1, [1, -1, 1]),
            ([0, 0, 1, 0], 3, [0]),
        ],
    ),
    "circular_chunks": (
        "Take nonoverlapping length-n blocks in order. Fill a short final block by cycling through the entire original input from the beginning as many times as needed. Return no blocks for empty input.",
        [
            ([], 2, []),
            ([1, 2], 7, [[1, 2, 1, 2, 1, 2, 1]]),
            ([1, 2, 3, 4], 2, [[1, 2], [3, 4]]),
            ([1, 2, 3, 4], 3, [[1, 2, 3], [4, 1, 2]]),
        ],
    ),
    "trim_streaks": (
        "Remove a run of equal values at either boundary only if that run has length at least n. Decide using the original boundaries exactly once. Keep all interior runs. If one run spans the whole input apply the same rule once.",
        [
            ([], 1, []),
            ([1, 1], 3, [1, 1]),
            ([0, 0, 0], 3, []),
            ([1, 1, 2, 2, 2, 3, 3], 2, [2, 2, 2]),
            ([1, 2, 2, 3], 1, [2, 2]),
            ([1, 2, 2], 2, [1]),
        ],
    ),
}
