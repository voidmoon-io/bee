# write_file fails when the parent directory does not exist

Status: fixed-unverified (not compiled — verify at restart)
Severity: medium (frequent friction; forces a bash `mkdir -p` round trip)

## Probe
```
write_file /tmp/beeprobe/newdir/deep/file.txt "hello"
→ write_file: …: No such file or directory (os error 2)
```

## Expected
Create missing parent directories (within the sandbox's write scope), and say so:
`wrote 5 bytes to …/file.txt (created newdir/deep/)`. Policy checks must apply to every
directory created, not just the leaf.

## Comments
- Fixed in `fileops::run_write` (`create_parents`): mkdirs run in the worker, inside the scope, so
  Landlock (`MAKE_DIR`) / eBPF (`path_mkdir`) decide each one. Result: `wrote N bytes to P (created a/, a/b/)`.
  Test: `fileops::tests::a_write_creates_missing_parent_directories_and_says_so`.
- Check at restart under the enforced sandbox, not just host: a denied parent must fail with
  `creating directory …: Permission denied`, not silently.
