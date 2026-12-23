#!/usr/bin/env bash
# IMAGE BUILD STEP (operator, on a throwaway builder VM; never inside a customer run).
#
#   bash build-image.sh <40-hex commit SHA>
#
# Installs everything guest-run.sh needs, so the guest installs and downloads NOTHING while
# the customer's credentials are in memory: node 22 (NodeSource), postgresql-client-17 (PGDG),
# zstd/git/openssl, and the production npm dependencies from the COMMITTED package-lock.json
# (`npm ci`) into /opt/pb-deps. The lockfile's sha256 is recorded next to it; guest-run.sh
# refuses to run if the checkout's lockfile differs. Snapshot the builder disk into the guest
# image afterwards (this script does not build or publish an image).
#
# Pins: apt repo keys are verified against the fingerprints below before they are trusted.
# Verify the fingerprints against the vendors' published values before the first image build,
# and bump a pin only after checking the new value the same way.
set -euo pipefail
umask 022

NODESOURCE_KEY_URL="https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key"
NODESOURCE_KEY_FPR="6F71F525282841EEDAF851B42F59B5F99B1BE0B4"
PGDG_KEY_URL="https://www.postgresql.org/media/keys/ACCC4CF8.asc"
PGDG_KEY_FPR="B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8"
# Version pins (apt "package=version"); override via env only when bumping deliberately.
NODE_PIN="${NODE_PIN:-nodejs=22.*}"
PG_PIN="${PG_PIN:-postgresql-client-17}"

REPO_URL="https://github.com/lcapece/portabase.dev"
DEPS="/opt/pb-deps"
SRC="$(mktemp -d /var/tmp/pbbuild.XXXXXX)"
trap 'rm -rf "$SRC"' EXIT

SHA="${1:-}"
[[ "$SHA" =~ ^[0-9a-f]{40}$ ]] || { echo "usage: $0 <full 40-hex commit SHA>" >&2; exit 2; }

. /etc/os-release
export DEBIAN_FRONTEND=noninteractive
sudo apt-get update -qq
sudo apt-get install -y -qq ca-certificates curl gnupg >/dev/null
sudo install -d -m 0755 /usr/share/keyrings

# fetch_key <url> <expected-fingerprint> <keyring-out>: download, check the fingerprint, then dearmor.
fetch_key() {
  local url="$1" fpr="$2" out="$3" tmp
  tmp="$(mktemp)"
  curl -fsSL "$url" -o "$tmp"
  local got
  got="$(gpg --show-keys --with-colons "$tmp" | awk -F: '$1=="fpr"{print $10}')"
  if ! printf '%s\n' "$got" | grep -qx "$fpr"; then
    echo "key from $url does not carry pinned fingerprint $fpr" >&2
    rm -f "$tmp"; exit 1
  fi
  sudo gpg --dearmor --yes -o "$out" < "$tmp"
  rm -f "$tmp"
}
fetch_key "$NODESOURCE_KEY_URL" "$NODESOURCE_KEY_FPR" /usr/share/keyrings/nodesource.gpg
fetch_key "$PGDG_KEY_URL" "$PGDG_KEY_FPR" /usr/share/keyrings/pgdg.gpg
echo "deb [signed-by=/usr/share/keyrings/nodesource.gpg] https://deb.nodesource.com/node_22.x nodistro main" \
  | sudo tee /etc/apt/sources.list.d/nodesource.list >/dev/null
echo "deb [signed-by=/usr/share/keyrings/pgdg.gpg] https://apt.postgresql.org/pub/repos/apt ${VERSION_CODENAME}-pgdg main" \
  | sudo tee /etc/apt/sources.list.d/pgdg.list >/dev/null
sudo apt-get update -qq
sudo apt-get install -y -qq "$NODE_PIN" "$PG_PIN" zstd git openssl >/dev/null

# Dependencies from the committed lockfile at the pinned commit.
git -C "$SRC" init -q
git -C "$SRC" remote add origin "$REPO_URL"
git -C "$SRC" fetch -q --depth 1 origin "$SHA"
git -C "$SRC" checkout -q --detach FETCH_HEAD
[ -f "$SRC/package-lock.json" ] || { echo "pinned commit has no package-lock.json" >&2; exit 1; }
# --ignore-scripts: no dependency install script runs. --omit=dev: runtime deps only.
(cd "$SRC" && npm ci --ignore-scripts --omit=dev --no-audit --no-fund --loglevel=error >/dev/null)
sudo rm -rf "$DEPS"
sudo install -d -m 0755 "$DEPS"
sudo cp -a "$SRC/node_modules" "$DEPS/node_modules"
sha256sum "$SRC/package-lock.json" | cut -d' ' -f1 | sudo tee "$DEPS/package-lock.sha256" >/dev/null
sudo chown -R root:root "$DEPS"
echo "deps for $SHA installed in $DEPS (lockfile sha256 $(cat "$DEPS/package-lock.sha256"))"
echo "node $(node --version)  $(psql --version)  $(zstd --version | head -n1)"
