# Ghostty in a Ratatui pane

This isolated Cargo workspace exercises a real PTY with a fixed echo child.
It neither launches a shell nor uses Bee's execution supervisor. Nothing in
the application depends on this crate.

## Run

From this directory, use Bee's stable Rust toolchain and Zig 0.17.x on Linux.
Set `ZIG` to the absolute compiler path if the default Zig is older. The first
build downloads pinned Ghostty release files and checks their hashes. Cargo's
lockfile alone is insufficient for a disconnected build.

```sh
cargo run --locked
```

Type a line and press Enter. The child reports the pane's interior dimensions
and echoes the text. Resize the host and repeat. Escape closes the demo.

```sh
cargo test --locked
cargo build --locked
python3 smoke.py
```

The Unix smoke test requires Python's `pexpect` and the default Cargo target
directory. It drives the outer terminal, then checks the response from the
child inside the second PTY.

## Integration notes

- The UI thread owns Ghostty's thread-local handles. A reader thread passes
  bounded chunks over a bounded queue. For Bee, use its existing event loop
  with a wakeup on output and keep blocking PTY writes off the UI thread.
- Ghostty interprets output. Only terminal replies go back to the child.
  The host receives Ratatui cells, with no passthrough of clipboard, title,
  or notification requests.
- Copy every visible row into each fresh Ratatui frame. If profiling justifies
  dirty-row updates, cache the converted rows and still paint the full pane.
  See the [Ghostty rendering guide](https://lib.ghostty.org/vt/guide-rendering.html).
- The demo maps printable text, Backspace and Enter. Production needs focus
  routing, modifiers, paste, mouse reporting, scrollback navigation, a broader
  style mapping and tests for disagreements about emoji cell width.
- Keep PTY allocation and child lifetime under Bee's supervisor before enabling
  any real command. Start with a read-only tool pane. Interactive input needs
  explicit ownership, including revocation when consent or another modal opens.

## Packaging

The pinned third-party `ghostty-vt` 0.9 binding targets libghostty-vt 1.0.1.
Its [sys crate](https://crates.io/crates/ghostty-vt-sys) builds a static library
from source on Linux and by default on Windows MSVC. macOS and Windows GNU
use prebuilt archives. Windows MSVC also has a prebuilt option requiring lld.
Only Linux x86-64 was exercised. Verify native CI builds and release packaging
on each target before opting Bee into this dependency.

## Local results

On Linux x86-64 with Rust 1.100 and Zig 0.17.0, the initial debug build
took 5m14s with some Rust dependencies already cached. A subsequent warm
build took 0.31s wall time. These are single observations on this machine.
`ldd` showed no runtime dependency on a Ghostty shared library.

Three Rust tests passed, covering fragmented UTF-8, wide and combining
characters, truecolor, cursor placement and visibility, clean-frame redraw,
alternate screens, resize and mode-aware key encoding. The PTY smoke test
passed at 80×24 and 62×16 with the child reporting 78×22 and 60×14 after
subtracting the border. This establishes feasibility for a text pane.
It does not measure throughput or exercise Bee's process confinement.
