#!/usr/bin/env bash
# Run the live enforcement matrix in a fresh, unprivileged QEMU/KVM guest.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../.."
cache=${XDG_CACHE_HOME:-$HOME/.cache}/bee/kvm
mkdir -p "$cache"
export PATH="$cache/bin:$cache/tools/usr/bin:$HOME/.cargo/bin:$PATH"
[[ -r /dev/kvm && -w /dev/kvm ]] || { echo 'Need read/write access to /dev/kvm' >&2; exit 1; }
for cmd in qemu-system-x86_64 qemu-img genisoimage ssh ssh-keygen python3 curl sha256sum; do
    command -v "$cmd" >/dev/null || { echo "Missing $cmd" >&2; exit 1; }
done

run=$(mktemp -d "$cache/run.XXXXXXXX")
tmp=$(mktemp -d)
echo "Logs: $run"
cleanup() {
    if [[ -n ${pid:-} ]]; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" || true
    fi
    rm -rf -- "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
mode=${1:-matrix}
case "$mode" in
    matrix) bin=${BEE_BIN:-} ;;
    durable|codemode) bin='' ;;
    *) echo 'usage: local.sh [matrix|durable|codemode]' >&2; exit 2 ;;
esac
if [[ -z $bin ]]; then
    # Newer host libm versions can bind atan2f to GLIBC_2.43, absent on Noble.
    # Limit the extra linker search path to the guest's math library.
    if [[ ! -e $cache/lib/libm.so ]]; then
        curl -fsSL --retry 3 https://archive.ubuntu.com/ubuntu/pool/main/g/glibc/libc6_2.39-0ubuntu8_amd64.deb -o "$tmp/libc.deb"
        echo "af36c7ac770770fe3d3c10e85d6bc538e76e57570ba7db7d397fb9f654783ef3  $tmp/libc.deb" | sha256sum -c -
        dpkg-deb -x "$tmp/libc.deb" "$tmp/noble"
        mkdir -p "$cache/lib"
        mv "$tmp/noble/usr/lib/x86_64-linux-gnu/libm.so.6" "$cache/lib/libm.so"
    fi
    if [[ $mode != matrix ]]; then
        PATH="$cache/bin:$HOME/.cargo/bin:/usr/bin:/bin:$PATH" CARGO_PROFILE_DEV_DEBUG=0 \
            CARGO_TARGET_DIR="$cache/build" LIBRARY_PATH="$cache/lib" \
            bash "$here/build-kernel.sh" "$tmp" "${mode}_kernel"
        bin=$tmp/bee
    else
        PATH="$cache/bin:$HOME/.cargo/bin:/usr/bin:/bin:$PATH" CARGO_PROFILE_DEV_DEBUG=0 \
            cargo rustc --target-dir "$cache/build" --locked --bin bee \
            --release --features concurrent,sec,vm-test,acp,wire -- -L "native=$cache/lib"
        bin=$cache/build/release/bee
    fi
fi
[[ -x $bin ]] || { echo "Missing executable $bin" >&2; exit 1; }
image=$cache/noble-20261215.img
digest=8b30889c4dd7210ebb9a875fb57ea0a678064afcbeea2c73fc921352dacf8757
if [[ ! -f $image ]]; then
    curl -fsSL --retry 3 https://cloud-images.ubuntu.com/noble/20261215/noble-server-cloudimg-amd64.img -o "$tmp/base"
    echo "$digest  $tmp/base" | sha256sum -c -
    mv "$tmp/base" "$image"
fi
echo "$digest  $image" | sha256sum -c -
qemu-img create -q -f qcow2 -F qcow2 -b "$image" "$tmp/disk" 12G
ssh-keygen -q -t ed25519 -N '' -f "$tmp/key"
echo 'instance-id: bee-local' > "$tmp/meta-data"
cat > "$tmp/user-data" <<CLOUD
#cloud-config
ssh_authorized_keys:
  - $(cat "$tmp/key.pub")
ssh_pwauth: false
write_files:
  - path: /etc/default/grub.d/99-bee.cfg
    content: |
      GRUB_CMDLINE_LINUX="lsm=landlock,lockdown,yama,integrity,apparmor,bpf"
runcmd:
  - update-grub
power_state:
  mode: reboot
  delay: now
CLOUD
genisoimage -quiet -output "$tmp/seed.iso" -volid cidata -joliet -rock "$tmp/user-data" "$tmp/meta-data"
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
qemu-system-x86_64 -accel kvm -cpu host -smp 4 -m 4096 -display none -monitor none \
    -serial "file:$run/console.log" -drive "file=$tmp/disk,if=virtio,format=qcow2" \
    -cdrom "$tmp/seed.iso" -nic "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:$port-:22" \
    >"$run/qemu.log" 2>&1 &
pid=$!
guest() {
    ssh -F /dev/null -p "$port" -i "$tmp/key" -o BatchMode=yes -o IdentitiesOnly=yes \
        -o ConnectTimeout=3 -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$tmp/hosts" \
        -o ServerAliveInterval=10 -o ServerAliveCountMax=3 ubuntu@127.0.0.1 "$@"
}
echo 'Waiting for cloud-init reboot and BPF LSM'
ready=false
for _ in {1..90}; do
    kill -0 "$pid" || { cat "$run/qemu.log" >&2; exit 1; }
    if guest 'sudo grep -qw bpf /sys/kernel/security/lsm && test -e /sys/kernel/btf/vmlinux' 2>>"$run/ssh.log"; then
        ready=true
        break
    fi
    sleep 2
done
"$ready" || { echo "Guest not ready; see $run/console.log" >&2; exit 1; }
guest 'set -e; uname -r; sudo cat /sys/kernel/security/lsm; echo; command -v nc; command -v curl; command -v python3; command -v openssl'
guest 'cat >bee && chmod 755 bee && ./bee --version' < "$bin"
if [[ $mode == durable ]]; then
    guest 'cat >durable_kernel && chmod 755 durable_kernel' < "$tmp/durable_kernel"
    guest 'cat >remote-durable.sh' < "$here/remote-durable.sh"
    guest 'sudo timeout 45m bash /home/ubuntu/remote-durable.sh' 2>&1 | tee "$run/results.log"
    exit 0
fi
if [[ $mode == codemode ]]; then
    guest 'mkdir -p deps && cat >deps/codemode_kernel && chmod 755 deps/codemode_kernel' < "$tmp/codemode_kernel"
    tar -C "$here" -cf - codemode-cases.txt remote-codemode.sh | guest 'tar xf -'
    status=0
    guest 'sudo timeout 50m bash /home/ubuntu/remote-codemode.sh /home/ubuntu' >"$run/results.log" 2>"$run/stderr.log" || status=$?
    python3 "$here/validate_results.py" --manifest "$here/codemode-cases.txt" --guest-status "$status" <"$run/results.log"
    exit 0
fi
tar -C "$here" -cf - cases.txt remote-matrix.sh wire-session.py | guest 'tar xf -'
status=0
# Leave headroom for nested virtualization on hosted runners.
guest 'sudo timeout 35m bash /home/ubuntu/remote-matrix.sh' >"$run/results.log" 2>"$run/stderr.log" || status=$?
grep -E '^RESULT\|[^|]+\|(FAIL|SKIP)\||^SUMMARY' "$run/results.log" || true
python3 "$here/validate_results.py" --guest-status "$status" <"$run/results.log"
