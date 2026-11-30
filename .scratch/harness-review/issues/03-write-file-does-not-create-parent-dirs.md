# write_file fails when the parent directory does not exist

Status: ready-for-agent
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
