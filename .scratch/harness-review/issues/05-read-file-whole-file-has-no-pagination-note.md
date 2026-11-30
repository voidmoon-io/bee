# read_file with no range returns the whole file; the context cap then cuts it blind

Status: fixed-unverified (not compiled — verify at restart)
Severity: medium (wastes ~24 KB of context per read; loses line numbers)

## Probe
`read_file /tmp/beeprobe/big.txt` (5000 lines, 48,893 bytes), no offset/limit.
→ lines 1–1310, then `[bee: 24910 bytes (2491 lines) cut from the middle; result was 48893
bytes …]`, then lines 3802–5000. No `[lines a-b of N; continue with offset=…]` note.

## Problem
The model can't tell which line numbers were dropped without counting, and the generic
context-cap marker doesn't name an offset to resume from. The tool description promises a
`continue with offset=` note "when less than the whole file is shown"; that note only comes
from the worker, which shows the whole file.

## Expected
read_file sets `max_bytes` (fileops `ReadRequest::max_bytes`) to the context's result cap, so the
worker stops on a line boundary itself and emits `[lines 1-N of 5000; continue with offset=N+1]`.
The context cap then never has to elide a read_file result.

## Comments
- Fixed: `ContextManager::prepare` publishes `result_cap()` (`tools::files::set_read_budget`);
  `read_file` sets `max_bytes = min(cap, DEFAULT_OUTPUT_CAP) - 1024` (floor 2 KiB), so the worker
  stops on a line and emits `[lines 1-N of M; continue with offset=N+1]`.
  Test: `tools::files::tests::a_read_fits_the_published_context_cap_with_room_for_its_note`.
- Live check: `read_file /tmp/beeprobe/big.txt` (5000 lines) → no `[bee: … cut from the middle]`
  marker; ends with a continue note.
