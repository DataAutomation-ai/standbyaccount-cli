#!/usr/bin/env bash
# Shared resource names for launch.sh / teardown.sh (sourced, not executed).
# Every resource is derived from RUN_ID so teardown can find exactly what launch made.
set -euo pipefail

PROJECT_ID="${PROJECT_ID:-portabase-dev}"
ZONE="${ZONE:-us-central1-a}"
REGION="${REGION:-${ZONE%-*}}"
NETWORK="${NETWORK:-default}"
RUN_ID="${RUN_ID:?set RUN_ID (lowercase letters/digits/hyphens, max 19 chars)}"

# SA ids are 6-30 chars: "pb-sevcopy-" (11) + RUN_ID (<=19).
if ! [[ "$RUN_ID" =~ ^[a-z0-9]([a-z0-9-]{0,17}[a-z0-9])?$ ]]; then
  echo "RUN_ID must be 1-19 chars of [a-z0-9-], not starting/ending with '-'" >&2
  exit 2
fi

BASE="pb-sevcopy-${RUN_ID}"
VM_NAME="$BASE"
SA_ID="$BASE"
SA_EMAIL="${SA_ID}@${PROJECT_ID}.iam.gserviceaccount.com"
SECRET_NAME="${BASE}-env"
ROUTER_NAME="${BASE}-router"
NAT_NAME="${BASE}-nat"
FW_ALLOW_IAP="${BASE}-allow-iap-ssh"
FW_DENY_ALL="${BASE}-deny-ingress"
NET_TAG="$BASE"
LABELS="purpose=enclave-copy,temporary=true,run=${RUN_ID}"
IAP_RANGE="35.235.240.0/20"
