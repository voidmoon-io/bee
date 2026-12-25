#!/bin/sh
# Run Blood offline formal verification models (`test/models/`).
# Uses system `clang` when available, or adapts `zig cc` when Zig is installed without Clang.
set -eu

dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
# The .Blood verify dependency in package.lock is tied to the compiler tag.
blood_bin=${BLOOD:-"$HOME/.blood/toolchains/v0.0.19/blood"}
if [ -z "${BLOOD:-}" ] && [ ! -x "$blood_bin" ]; then
    blood_bin=$(command -v blood 2>/dev/null || printf '%s' "$HOME/.blood/bin/blood")
fi
if [ ! -x "$blood_bin" ]; then
    echo "blood 0.0.19 compiler not found (set BLOOD or install into \$HOME/.blood/bin/blood)" >&2
    exit 1
fi

wrapper=""
cleanup() {
    [ -n "$wrapper" ] && rm -f "$wrapper" 2>/dev/null || :
}
trap cleanup EXIT

if [ -z "${BLOOD_CC:-}" ] && ! command -v clang >/dev/null 2>&1; then
    zig_bin=$(command -v zig 2>/dev/null || true)
    if [ -n "$zig_bin" ]; then
        wrapper=$(mktemp "${TMPDIR:-/tmp}/blood-zig-cc.XXXXXX")
        cat > "$wrapper" <<EOF
#!/bin/sh
i=1
n=\$#
while [ "\$i" -le "\$n" ]; do
  arg=\$1
  shift
  case "\$arg" in
    --|-Wl,--push-state|-Wl,--pop-state) ;;
    --target=x86_64-unknown-linux-gnu) set -- "\$@" "--target=x86_64-linux-gnu" ;;
    --target=aarch64-unknown-linux-gnu) set -- "\$@" "--target=aarch64-linux-gnu" ;;
    -march=x86-64-v3) set -- "\$@" "-march=x86_64_v3" ;;
    -march=x86-64) set -- "\$@" "-march=x86_64" ;;
    *) set -- "\$@" "\$arg" ;;
  esac
  i=\$((i + 1))
done
exec "$zig_bin" cc "\$@"
EOF
        chmod +x "$wrapper"
        export BLOOD_CC="$wrapper"
    fi
fi

cd "$dir"
"$blood_bin" check
"$blood_bin" lint src/call_lifecycle.blood src/durable_recovery.blood
"$blood_bin" test "$@"
