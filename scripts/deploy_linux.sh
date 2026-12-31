#!/usr/bin/env bash
# Deploy static Linux binary and verification script over SSH.
# Usage: DEPLOY_HOST=host.example.com DEPLOY_USER=alice [DEPLOY_KEY=~/.ssh/id_ed25519] [REMOTE_DIR=~/pocket-agent] bash scripts/deploy_linux.sh
set -euo pipefail
export LC_ALL=C
umask 077

fail() { printf 'deploy: %s\n' "$*" >&2; exit 1; }
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
src=$here
if [[ ${here##*/} == scripts && ! -f $here/pocket-agent ]]; then
    src=$(cd -- "$here/../dist/cloud-linux" && pwd -P)
fi
host=${DEPLOY_HOST:-}
user=${DEPLOY_USER:-}
dir=${REMOTE_DIR:-'~/pocket-agent'}
[[ -n $host && -n $user ]] ||
    fail 'set DEPLOY_HOST and DEPLOY_USER (e.g. DEPLOY_HOST=host.example.com DEPLOY_USER=alice)'
[[ $host =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*$ && $user =~ ^[a-zA-Z_][a-zA-Z0-9_-]*$ ]] ||
    fail 'invalid DEPLOY_HOST or DEPLOY_USER'
# Only a literal path can cross the SSH command-string boundary.
[[ $dir =~ ^(~\/|/)?[a-zA-Z0-9_.-]+(/[a-zA-Z0-9_.-]+)*/?$ ]] ||
    fail 'REMOTE_DIR must be a simple directory path'
[[ /$dir/ != */../* && /$dir/ != */./* ]] || fail 'invalid path component'

opts=(-T)
if [[ -n ${DEPLOY_KEY:-} ]]; then
    [[ -f $DEPLOY_KEY ]] || fail 'DEPLOY_KEY must point to a key file'
    [[ $DEPLOY_KEY == /* || $DEPLOY_KEY == ?:/* ]] || DEPLOY_KEY="$PWD/$DEPLOY_KEY"
    opts+=(-o IdentitiesOnly=yes -i "$DEPLOY_KEY")
fi
files=(pocket-agent SHA256SUMS.txt verify_linux.sh)
cd -- "$src"
for name in "${files[@]}"; do
    [[ -f $name && ! -L $name ]] || fail "missing or linked file: $name"
done
# A manifest must not be able to direct sha256sum outside this package.
mapfile -t manifest < SHA256SUMS.txt
[[ ${#manifest[@]} == 1 && ${manifest[0]} =~ ^[0-9a-f]{64}'  pocket-agent'$ ]] ||
    fail 'expected a single SHA-256 entry for pocket-agent'
sha256sum -c SHA256SUMS.txt
remote=$(cat <<'REMOTE'
set -eu
umask 077
case "$requested" in
    '~/'*) dest="$HOME/${requested#*/}" ;;
    /*)    dest="$requested" ;;
    *)     dest="$HOME/$requested" ;;
esac
dest=${dest%/}
[ ! -L "$dest" ] || exit 1
if [ ! -d "$dest" ]; then
    parent=$(dirname -- "$dest")
    [ "$(cd -- "$parent" && pwd -P)" = "$parent" ] || exit 1
    mkdir -- "$dest"
fi
cd -- "$dest"
[ "$(pwd -P)" = "$dest" ] || exit 1
stage=$(mktemp -d .deploy.XXXXXXXX)
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM
tar -xf - -C "$stage" --no-same-owner --no-same-permissions
(
    cd "$stage"
    sha256sum -c --strict SHA256SUMS.txt
    chmod 700 pocket-agent verify_linux.sh
    chmod 600 SHA256SUMS.txt
)
for name in pocket-agent SHA256SUMS.txt verify_linux.sh; do
    mv -fT -- "$stage/$name" "./$name"
done
sha256sum -c --strict SHA256SUMS.txt
printf 'RESULT deploy=ok dir=%s\n' "$dest"
REMOTE
)
tar -cf - -- "${files[@]}" | ssh "${opts[@]}" "$user@$host" "requested='$dir'
$remote"
