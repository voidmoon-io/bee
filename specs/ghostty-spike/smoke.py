"""Exercise the outer TUI and its inner PTY on Unix. Requires pexpect."""
from pathlib import Path

import pexpect

binary = Path(__file__).parent / "target/debug/bee-ghostty-spike"
with pexpect.spawn(str(binary.resolve()), dimensions=(24, 80), timeout=5) as ui:
    ui.expect_exact("界".encode())
    ui.send("hello界\r".encode())
    # Ratatui can replace spaces with cursor movement between words.
    ui.expect_exact(b"received")
    ui.expect_exact(b"[78x22]")
    ui.expect_exact("hello界".encode())
    ui.setwinsize(16, 62)
    ui.expect_exact(b"\x1b[2J")
    ui.send(b"resized\r")
    ui.expect_exact(b"received")
    ui.expect_exact(b"[60x14]")
    ui.expect_exact(b"resized")
    ui.send(b"\x1b")
    ui.expect(pexpect.EOF)
    ui.close()
    assert ui.exitstatus == 0
print("PTY input, Unicode, resize and exit passed")
