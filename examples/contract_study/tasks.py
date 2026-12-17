"""Public requests. No reference implementations or scoring data."""

STATE = {
    "lru": "An empty LRU cache holds n distinct positive keys. Positive x reads/inserts x and makes it newest, negative x deletes abs(x), zero clears. On overflow evict the oldest. Emit the evicted key on overflow and 0 otherwise, including deletes.",
    "undo": "Start with value 0 and empty undo/redo stacks. Positive x adds x to the value, recording the previous value for undo and clearing redo. -1 undoes one edit, -2 redoes one, 0 clears both stacks without changing value, other negatives do nothing. Ignore unavailable actions. Cap undo history at n, dropping oldest. Emit value.",
    "cooldown": "Positive x requests key x at this zero-based position. Accept only if not accepted in previous n input positions. Negative x forgets abs(x), zero forgets everything. Emit 1 on acceptance and 0 otherwise. Rejections do not refresh history. Every command counts as a position.",
    "expiry": "Positive x sets key x to expire immediately before position i+n for current position i, refreshing any previous expiry. Negative x deletes abs(x), zero only advances time. Emit active key count after every command.",
    "queue": "Empty FIFO capacity n. Positive x enqueues if absent and room exists. Negative x moves abs(x) to the front only if already present. Zero dequeues the front if any. Emit the front after each command, or 0 when empty.",
    "ledger": "Start balance 0 with no transaction. Every positive x adds x. -1 begins a nested transaction if depth below n. -2 rolls back innermost transaction, -3 commits innermost, both close that level. A later outer rollback undoes inner commits. Ignore other commands or invalid actions. Emit balance.",
    "streak": "Read positives as observations. Emit 1 once when the run of the same positive value first reaches n, else 0. Zero pauses the run without changing it. A negative value resets the run. A different positive starts a new run.",
    "quota": "Capacity n, initially full. Before each command except the first, refill one up to capacity. Positive x consumes x only if affordable. Negative x refunds abs(x) up to capacity. Zero empties bucket. Emit remaining capacity.",
}
TRANSFORM = {
    "waterfill": "Allocate exactly n units proportionally to absolute values using largest remainders. Floor each exact share then distribute the remaining units in descending fractional order, ties by earlier index. If all weights zero use equal weights. Empty gives [].",
    "spans": "Return sorted disjoint closed integer intervals [start,end] covering every integer within n of any input value. Merge intervals even if merely adjacent (no integer gap).",
    "zigzag": "Return the length-n contiguous window with largest absolute sum. Ties prefer smaller signed sum then earliest start. If fewer than n values return the entire list.",
    "cancellation": "Read values left to right, immediately deleting the last n retained values whenever they are all equal. Continue with the remaining stack, allowing cascades across deletions. Return the retained values.",
    "dense_rank": "Return one rank per value. Rank distinct values by descending frequency, ties by earliest first occurrence. Ranks start at 1. Replace ranks greater than n by 0.",
    "rotation": "Return the lexicographically smallest cyclic left rotation among shifts k*n for all nonnegative integers k including 0. Empty gives [].",
    "greedy": "Choose n values at most. Repeatedly select the largest remaining value, tie by earlier original index, removing it and its immediate original neighbors if present. Return selected original zero-based indices sorted ascending.",
    "local_extrema": "Return indices i in ascending order where xs[i] is the maximum within n places either side, clipped to the list, breaking ties in favor of the leftmost index in that neighborhood.",
}
COMPAT = {
    "aliases": "Choose first PRESENT of new, old, v. Explicit null stops fallback and means n. Missing all means n. Preserve zero and negatives.",
    "overlay": "First present of new, old, v in each record updates the current value. Null resets to n. Initially n. Missing all leaves current unchanged. Emit current.",
    "limits": "Use first NON-NULL of new, old, v, default n. Negative means unlimited, encoded as -1. Otherwise cap at n. Zero is valid.",
    "units": "new is milliseconds. If missing, old is seconds and v is minutes, in that priority. Explicit null stops fallback and means n milliseconds. Clamp final value at zero.",
    "flags": "Use new unless missing or null. Otherwise legacy old is inverted (zero maps to 1 and nonzero to 0), ignoring null. Last fallback v, default n, treating null v as absent. Non-inverted values map zero to 0 and nonzero to 1.",
    "deltas": "Start at n. A present new replaces current (null resets to n). Otherwise non-null old is a delta added to current. Otherwise non-null v is subtracted. Clamp current to at least zero after every step and emit current.",
    "versions": "Prefer non-null new for even n, non-null old for odd n. If preferred missing or null try the other, then non-null v, then 0. Multiply only a selected old value by n.",
    "range": "For each record new is the value (default n), old is lower bound (default 0), v is upper (default 2*n). Null equals missing. Swap bounds if reversed, then clamp the value.",
}
MODULES = {
    "pages": (
        "Return lists of up to n consecutive items per page, keeping the short last page.",
        "Return the last item of each page, omitting pages whose sum is negative.",
    ),
    "batch": (
        "Return maximal consecutive equal runs as [value,count] pairs, including short runs.",
        "Expand only runs of length at least n back to their original repeated values in order.",
    ),
    "ranges": (
        "Sort unique values and group into ascending lists, starting a new list when the difference from previous exceeds n.",
        "Return [first,last,length] per group, in order.",
    ),
    "diffs": (
        "Return [index,current minus value n positions before] for each index >= n.",
        "Return indices of the two largest absolute differences (or fewer if unavailable), ties earlier index, output in descending magnitude then earlier index order.",
    ),
    "prefix": (
        "Return running sums, resetting to zero on each occurrence of n (do not add the delimiter). Include a zero for every reset.",
        "Return indices of strict new positive record highs across the entire resulting sequence. Resets do not reset the record.",
    ),
    "buckets": (
        "Return [floor(value/n),value] for every input, retaining order.",
        "Group by bucket in first appearance order. Return [bucket, sum of original values] per group.",
    ),
    "runs": (
        "Split on zeros, preserving empty fields including leading and trailing. Empty input gives one empty field.",
        "Return a list with the sum of each field of length at least n, or null (Python None) in its place if shorter.",
    ),
    "cycle": (
        "Return each length-n sliding window as a list, allowing circular wrap as many times as necessary, one per starting position. Empty gives [].",
        "Return the first zero-based start index for each distinct window in first appearance order.",
    ),
}
TASKS = {
    name: group
    for group, tasks in [
        ("state", STATE),
        ("transform", TRANSFORM),
        ("compat", COMPAT),
        ("modules", MODULES),
    ]
    for name in tasks
}


def spec(name):
    group = TASKS[name]
    base = "n is a positive integer. xs is a Python list of integers. Return lists, use zero-based indices. "
    if group == "state":
        return (
            base
            + "Process xs as commands and emit one integer per command, returning a list. "
            + STATE[name]
        )
    if group == "transform":
        return base + TRANSFORM[name]
    if group == "compat":
        return (
            "n is a positive integer. xs is a Python list of dicts with any subset of keys new, old, v each an integer or None. Return one integer per record as a list. "
            + COMPAT[name]
        )
    core, app = MODULES[name]
    return (
        base
        + "Edit both modules. In core.py implement process(xs,n). "
        + core
        + " In app.py implement solve(xs,n) using core.process. "
        + app
        + " Both functions will be tested."
    )


def prompt(name):
    if TASKS[name] == "modules":
        return (
            spec(name)
            + " Return exactly two Python sources separated by a line containing # APP. First core.py then app.py (import core). No markdown or other text."
        )
    return (
        spec(name)
        + " Implement solve(xs,n) in Python. Return only Python source. No markdown or explanation."
    )
