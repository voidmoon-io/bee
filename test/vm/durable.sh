#!/usr/bin/env bash
# Real-kernel durable executor recovery; requires the VM described in README.md.
set -euo pipefail
cd "$(dirname "$0")/../.."
NS=${NS:-ac-matrix}
VM=${VM:-ac-matrix-vm}
KEY=${KEY:-$HOME/.ssh/ac-matrix-vm}
TARGET="ubuntu@vmi/$VM/$NS"
SSHOPTS=(--identity-file="$KEY" --local-ssh-opts="-o StrictHostKeyChecking=no" --local-ssh-opts="-o UserKnownHostsFile=/dev/null")
guest() { virtctl ssh "$TARGET" "${SSHOPTS[@]}" -c "$1"; }
stage=$(mktemp -d)
remote=''
cleanup() {
    if [[ $remote =~ ^/home/ubuntu/bee-durable\.[A-Za-z0-9]+$ ]]; then
        guest "sudo rm -rf -- '$remote'" || echo "Could not remove $remote" >&2
    fi
    rm -rf -- "$stage"
}
trap cleanup EXIT
bash test/vm/build-kernel.sh "$stage" durable_kernel
remote=$(guest 'mktemp -d /home/ubuntu/bee-durable.XXXXXXXX')
[[ $remote =~ ^/home/ubuntu/bee-durable\.[A-Za-z0-9]+$ ]] || exit 1
for file in "$stage/bee" "$stage/durable_kernel" test/vm/remote-durable.sh; do
    virtctl scp "$file" "$TARGET:$remote/${file##*/}" "${SSHOPTS[@]}"
done
guest "chmod +x '$remote/bee' '$remote/durable_kernel' && sudo timeout 20m bash '$remote/remote-durable.sh'"
