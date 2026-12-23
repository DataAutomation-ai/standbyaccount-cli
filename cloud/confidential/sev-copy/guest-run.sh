#!/usr/bin/env bash
# Runs INSIDE the SEV-SNP guest (copied over IAP SSH by the operator):
#
#   bash guest-run.sh <40-hex commit SHA> --confirm-target <targetRef> --streaming [bench flags...]
#
# Optional env:
#   GIT_ARCHIVE=/path/portabase.tar[.gz]   `git archive` tarball already copied to the VM
#                                          (use when the repo is private). Requires
#   EXPECTED_TREE=<40-hex>                 the operator's `git rev-parse <sha>^{tree}`; the
#                                          extracted files are hashed into a git tree and
#                                          must match it exactly.
#   PB_PG_CA=<path>                        CA bundle for Postgres TLS, a file INSIDE the
#                                          checkout/archive (relative to its root, or an
#                                          absolute path under it). Turns on
#                                          sslmode=verify-full. Nothing is downloaded.
#                                          Unset: sslmode=require + a warning (MITM-able).
#   SECRET_NAME=...                        defaults to "<this instance name>-env" (legacy mode)
#   PB_RELAY_URL / PB_RUN_ID / PB_AGENT_TOKEN  KEY HAND-OFF MODE (preferred): no Secret Manager.
#                                          guest-handoff.mjs makes an ephemeral ECDH key, binds it
#                                          to a Confidential Computing attestation token (gotpm),
#                                          publishes both via the Portabase relay, and opens the
#                                          customer's browser-sealed passphrase + credentials in
#                                          memory. The run log is sealed with the CUSTOMER'S
#                                          passphrase (run.log.sealed.json), not a throwaway key.
#
# Secrets: fetched from Secret Manager with the VM's own SA token by guest-env.mjs
# (pinned checkout), validated, the secret version destroyed, the file kept in /dev/shm
# (tmpfs in SEV-encrypted guest memory) until guest-env.mjs exec reads and removes it.
# The file is NEVER sourced by bash; only the bench gets the variables. No set -x.
set -euo pipefail
umask 077
ulimit -c 0   # no core dumps (they would hold the env and memory) on the boot disk

REPO_URL="https://github.com/lcapece/portabase.dev"
WORK="/var/tmp/pbsrc"
STAGE="/var/tmp/pbstage"            # disk (boot disk: Google-managed encryption, see README)
OUT="/var/lib/pbcopy"
ENVFILE="/dev/shm/pbenv"
KEYFILE="/dev/shm/pbkey"
FIFO="/dev/shm/pbsummary.fifo"

SHA="${1:-}"
if ! [[ "$SHA" =~ ^[0-9a-f]{40}$ ]]; then
  echo "usage: $0 <full 40-hex commit SHA> [bench flags...]" >&2
  exit 2
fi
shift
for arg in "$@"; do
  [ "$arg" = "--stage-dir" ] && { echo "--stage-dir is fixed to $STAGE by this script" >&2; exit 2; }
done

cleanup() {
  [ -e "$ENVFILE" ] && shred -u "$ENVFILE" 2>/dev/null || rm -f "$ENVFILE"
  [ -e "$KEYFILE" ] && shred -u "$KEYFILE" 2>/dev/null || rm -f "$KEYFILE"
  rm -f "$FIFO"
  rm -rf "$STAGE"
  [ -n "${TREE_GIT_DIR:-}" ] && rm -rf "$TREE_GIT_DIR"
  return 0
}
trap cleanup EXIT

# 1. Toolchain: baked into the image by build-image.sh. NOTHING is installed or downloaded
#    here (fresh dependency code must never run next to the customer's credentials): a
#    missing tool is a hard error.
for tool in node psql pg_dump zstd git openssl; do
  command -v "$tool" >/dev/null || { echo "image is missing $tool: rebuild it with build-image.sh (this script installs nothing)" >&2; exit 1; }
done
echo "node $(node --version)  $(psql --version)  $(zstd --version | head -n1)"

# 2. Source at the pinned commit.
rm -rf "$WORK"
mkdir -p "$WORK"
if [ -n "${GIT_ARCHIVE:-}" ]; then
  if ! [[ "${EXPECTED_TREE:-}" =~ ^[0-9a-f]{40}$ ]]; then
    echo "GIT_ARCHIVE needs EXPECTED_TREE=<40-hex> (operator: git rev-parse $SHA^{tree})" >&2
    exit 2
  fi
  case "$GIT_ARCHIVE" in
    *.tar.gz|*.tgz) tar_commit="$(gzip -dc "$GIT_ARCHIVE" | git get-tar-commit-id || true)"
                    tar -xzf "$GIT_ARCHIVE" -C "$WORK" ;;
    *)              tar_commit="$(git get-tar-commit-id < "$GIT_ARCHIVE" || true)"
                    tar -xf "$GIT_ARCHIVE" -C "$WORK" ;;
  esac
  if [ "$tar_commit" != "$SHA" ]; then
    echo "GIT_ARCHIVE commit id (${tar_commit:-none}) does not match $SHA" >&2
    exit 1
  fi
  # The pax commit id above is only a header comment anyone can write. The real check:
  # hash the extracted files into a git tree and compare with EXPECTED_TREE. A `.git`
  # entry anywhere would be skipped by `git add` (unhashed content, or a config/hook),
  # so refuse it. The repository lives OUTSIDE the work tree; hooks/fsmonitor off.
  if [ -n "$(find "$WORK" -name .git -print -quit)" ]; then
    echo "GIT_ARCHIVE contains a .git entry: refused" >&2
    exit 1
  fi
  TREE_GIT_DIR="$(mktemp -d /var/tmp/pbtree.XXXXXX)"
  tree_git() {
    GIT_DIR="$TREE_GIT_DIR" GIT_WORK_TREE="$WORK" GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null \
      git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.autocrlf=false \
          -c core.filemode=true -c core.symlinks=true "$@"
  }
  tree_git init -q
  tree_git add -A --force
  actual_tree="$(tree_git write-tree)"
  rm -rf "$TREE_GIT_DIR"; TREE_GIT_DIR=""
  if [ "$actual_tree" != "$EXPECTED_TREE" ]; then
    echo "GIT_ARCHIVE tree $actual_tree does not match EXPECTED_TREE $EXPECTED_TREE" >&2
    exit 1
  fi
  echo "archive tree $actual_tree verified"
else
  git -C "$WORK" init -q
  git -C "$WORK" remote add origin "$REPO_URL"
  git -C "$WORK" fetch -q --depth 1 origin "$SHA"
  git -C "$WORK" checkout -q --detach FETCH_HEAD
  [ "$(git -C "$WORK" rev-parse HEAD)" = "$SHA" ] || { echo "checkout is not $SHA" >&2; exit 1; }
fi
echo "source $SHA"
# Dependencies come from the image (/opt/pb-deps, built from the committed lockfile by
# build-image.sh). Used only if the checkout's lockfile is byte-identical to the image's.
DEPS="/opt/pb-deps"
if [ -f "$WORK/package-lock.json" ]; then
  [ -d "$DEPS/node_modules" ] && [ -f "$DEPS/package-lock.sha256" ] \
    || { echo "image has no prebuilt dependencies in $DEPS: rebuild it with build-image.sh" >&2; exit 1; }
  lock_sha="$(sha256sum "$WORK/package-lock.json" | cut -d' ' -f1)"
  [ "$lock_sha" = "$(cat "$DEPS/package-lock.sha256")" ] \
    || { echo "package-lock.json ($lock_sha) differs from the image's: rebuild the image for $SHA" >&2; exit 1; }
  ln -s "$DEPS/node_modules" "$WORK/node_modules"
fi
GUEST_ENV="$WORK/cloud/confidential/sev-copy/guest-env.mjs"
[ -f "$GUEST_ENV" ] || { echo "pinned commit has no cloud/confidential/sev-copy/guest-env.mjs" >&2; exit 1; }

# 2b. Postgres TLS (H1). Only a CA file shipped in the pinned checkout/archive is accepted.
if [ -n "${PB_PG_CA:-}" ]; then
  case "$PB_PG_CA" in /*) ca_path="$PB_PG_CA" ;; *) ca_path="$WORK/$PB_PG_CA" ;; esac
  ca_real="$(realpath -e -- "$ca_path" 2>/dev/null || true)"
  work_real="$(realpath -e -- "$WORK")"
  case "$ca_real" in
    "$work_real"/*) ;;
    *) echo "PB_PG_CA must name an existing file inside the pinned checkout/archive" >&2; exit 2 ;;
  esac
  [ -f "$ca_real" ] || { echo "PB_PG_CA is not a regular file" >&2; exit 2; }
  export PB_PG_CA="$ca_real"
  echo "postgres tls: sslmode=verify-full, CA ${ca_real#"$work_real"/}"
else
  unset PB_PG_CA
  echo "WARNING: PB_PG_CA not set: Postgres TLS uses sslmode=require (encrypted, server certificate NOT verified). The host or anything on the network path could impersonate the database (MITM) and read credentials and data. See README."
fi

HANDOFF=0
if [ -n "${PB_RELAY_URL:-}" ]; then
  HANDOFF=1
  [ -n "${PB_RUN_ID:-}" ] && [ -n "${PB_AGENT_TOKEN:-}" ] || { echo "key hand-off needs PB_RUN_ID and PB_AGENT_TOKEN" >&2; exit 2; }
fi
GUEST_HANDOFF="$WORK/cloud/confidential/sev-copy/guest-handoff.mjs"

if [ "$HANDOFF" -eq 0 ]; then
  echo "no PB_RELAY_URL: the key hand-off is the only supported path (set PB_RELAY_URL, PB_RUN_ID, PB_AGENT_TOKEN)." >&2
  exit 2
fi

# 5. Run the bench. Full stdout+stderr -> AES-256 encrypted log; in parallel (tee -> fifo)
#    a strict allowlist filter writes the plaintext summary. Anything not matching a
#    whole-line pattern below (table names, errors, URLs, ...) never reaches the summary.
#    PHASES mirrors PHASES in scripts/md5-fanout-bench.mjs (+ total). PROGRESS is the numbers-only
#    status lines (stage name + counts, never names or paths) that guest-handoff.mjs also turns
#    into out-only relay events (lineToEvent): db_dump percent, files done/total.
PHASES='locker_read|dump|dump_stream|backup_check|storage_clear|inventory|storage_stage|storage_stream|archive|split|transfer|reassemble_verify|unpack|clean|restore|routine_fixup|source_counts|db_verify|storage|verify|locker|total'
PROGRESS='progress (db_dump [0-9]{1,3}|files [0-9]{1,9} [0-9]{1,9})'
ALLOW="^(${PHASES}) +[0-9]+\\.[0-9] s\$"
ALLOW+="|^${PROGRESS}\$"
ALLOW+="|^routine_fixup +routines_cr_restored [0-9]+  acl_revokes [0-9]+\$"
ALLOW+="|^rows +tables [0-9]+  source [0-9]+  dest [0-9]+  mismatched [0-9]+\$"
ALLOW+="|^result +(match|fail( \\([a-z0-9_]+\\))?)\$"

sudo install -d -m 0700 -o "$(id -u)" -g "$(id -g)" "$OUT"
rm -rf "$STAGE"; mkdir -p "$STAGE"

set +e
if [ "$HANDOFF" -eq 1 ]; then
  [ -f "$GUEST_HANDOFF" ] || { echo "pinned commit has no guest-handoff.mjs" >&2; exit 1; }
  (cd "$WORK" && PB_RELAY_URL="$PB_RELAY_URL" PB_RUN_ID="$PB_RUN_ID" PB_AGENT_TOKEN="$PB_AGENT_TOKEN" \
     node "$GUEST_HANDOFF" run --out "$OUT" --allow "$ALLOW" -- node scripts/md5-fanout-bench.mjs --stage-dir "$STAGE" "$@")
  statuses=("$?" 0 0)
fi
set -e
bench_status="${statuses[0]}"
[ "${statuses[2]}" -eq 0 ] || echo "warning: log encryption exited ${statuses[2]}" >&2

echo "=== summary ($OUT/summary.txt)"
cat "$OUT/summary.txt"
echo "bench exit $bench_status"

echo "=== SEV evidence"
sudo dmesg | grep -iE 'sev|snp|memory encryption' || echo "(no matching dmesg lines)"
if [ -e /dev/sev-guest ]; then echo "/dev/sev-guest: present"; else echo "/dev/sev-guest: absent"; fi

# 6. Destroy the log key. run.log.enc can no longer be decrypted; it is NOT proof of
#    anything (without the key it is indistinguishable from random bytes). This only
#    means the full log was not kept in readable form on this VM.
rm -rf "$STAGE"
echo "run log sealed with the customer's passphrase: $OUT/run.log.sealed.json (open with cloud/confidential/open-sealed.mjs)"
exit "$bench_status"
