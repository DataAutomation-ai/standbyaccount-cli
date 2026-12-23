#!/usr/bin/env bash
# Launch one AMD SEV-SNP Confidential VM for a single streaming-copy run.
#
#   RUN_ID=r20261031a ./launch.sh < copy.env
#
# The env file (SUPABASE_DB_URL=..., PORTABASE_TARGET_DB_URL=..., one KEY=value per
# line, shell-quoted; parsed by guest-env.mjs in the guest, never sourced) is read from
# STDIN only and goes straight into Secret Manager. It is never an argument, an env var of this script, or a file written by it.
# Prints only resource names. See README.md for the threat model.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=names.sh
. "$HERE/names.sh"

IMAGE="${IMAGE:-ubuntu-2404-noble-amd64-v20261024}"   # pinned by name, never a family
IMAGE_PROJECT="${IMAGE_PROJECT:-ubuntu-os-cloud}"
MACHINE_TYPE="${MACHINE_TYPE:-n2d-standard-4}"
# Hard VM lifetime: GCE deletes the VM (and its auto-delete boot disk) after this even if
# nobody runs teardown.sh. The SA, secret, router/NAT and firewall rules still need teardown.
MAX_RUN_DURATION="${MAX_RUN_DURATION:-4h}"
if ! [[ "$MAX_RUN_DURATION" =~ ^([0-9]+[dhms])+$ ]]; then
  echo "MAX_RUN_DURATION must look like 4h, 90m, 1h30m" >&2
  exit 2
fi

# Key hand-off only (docs/KEY_HANDOFF.md): no secret is created; the guest receives the customer's
# browser-sealed credentials via guest-handoff.mjs. Credentials on stdin are refused.
if [ ! -t 0 ] && [ -n "$(timeout 1 head -c1 2>/dev/null || true)" ]; then
  echo "refusing credentials on stdin: key hand-off mode never handles plaintext credentials. Use the browser hand-off." >&2
  exit 2
fi
echo "mode            key hand-off (no Secret Manager secret; run guest-run.sh with PB_RELAY_URL/PB_RUN_ID/PB_AGENT_TOKEN)"

# Once armed (below), any failure or Ctrl-C runs teardown.sh, so a half-made run never
# leaves the credential secret, SA, NAT or firewall rules behind.
on_exit() {
  local rc=$?
  trap - EXIT
  if [ "$rc" -ne 0 ]; then
    echo "launch failed (exit $rc): running teardown.sh for run=${RUN_ID}" >&2
    RUN_ID="$RUN_ID" PROJECT_ID="$PROJECT_ID" ZONE="$ZONE" REGION="$REGION" NETWORK="$NETWORK" \
      "$HERE/teardown.sh" >&2 || echo "teardown.sh did not finish: run it again for run=${RUN_ID}" >&2
  fi
  exit "$rc"
}

# gcloud: errors only on stderr, nothing on stdout.
g() { gcloud "$@" --project="$PROJECT_ID" --quiet --verbosity=error >/dev/null; }

# 1. Dedicated service account. No project roles are granted, ever.
g iam service-accounts create "$SA_ID" \
  --display-name="Portabase SEV copy ${RUN_ID}" \
  --description="purpose=enclave-copy temporary=true run=${RUN_ID}"
echo "service-account $SA_EMAIL"
# Armed only once this run's SA exists: if RUN_ID collides with another run, the create
# above fails first and that run's resources are not torn down.
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# 3. Cloud NAT so the VM (no external address) can reach apt/npm/GitHub/Supabase.
#    NOTE: --nat-all-subnet-ip-ranges gives EVERY private VM in this region's $NETWORK
#    network internet egress while it exists, and egress is not filtered (README M4/M5).
g compute routers create "$ROUTER_NAME" --network="$NETWORK" --region="$REGION"
echo "router          $ROUTER_NAME"
g compute routers nats create "$NAT_NAME" --router="$ROUTER_NAME" --region="$REGION" \
  --auto-allocate-nat-external-ips --nat-all-subnet-ip-ranges
echo "nat             $NAT_NAME"

# 4. Firewall: IAP SSH only (900); deny all other ingress (1000), which beats the
#    project's default-allow-ssh/rdp/icmp (65534) for this tag.
g compute firewall-rules create "$FW_ALLOW_IAP" --network="$NETWORK" --direction=INGRESS \
  --action=ALLOW --rules=tcp:22 --source-ranges="$IAP_RANGE" --target-tags="$NET_TAG" --priority=900
echo "firewall        $FW_ALLOW_IAP"
g compute firewall-rules create "$FW_DENY_ALL" --network="$NETWORK" --direction=INGRESS \
  --action=DENY --rules=all --source-ranges=0.0.0.0/0 --target-tags="$NET_TAG" --priority=1000
echo "firewall        $FW_DENY_ALL"

# 5. The SEV-SNP Confidential VM.
g compute instances create "$VM_NAME" --zone="$ZONE" \
  --machine-type="$MACHINE_TYPE" \
  --confidential-compute-type=SEV_SNP \
  --min-cpu-platform="AMD Milan" \
  --maintenance-policy=TERMINATE \
  --max-run-duration="$MAX_RUN_DURATION" --instance-termination-action=DELETE \
  --shielded-secure-boot --shielded-vtpm --shielded-integrity-monitoring \
  --image="$IMAGE" --image-project="$IMAGE_PROJECT" \
  --boot-disk-size=200GB --boot-disk-type=pd-balanced --boot-disk-auto-delete \
  --no-address \
  --service-account="$SA_EMAIL" --scopes=cloud-platform \
  --metadata=enable-oslogin=TRUE,block-project-ssh-keys=TRUE,serial-port-enable=FALSE \
  --tags="$NET_TAG" \
  --labels="$LABELS"
echo "instance        $VM_NAME"
# The boot disk shares the instance name; label it too.
g compute disks add-labels "$VM_NAME" --zone="$ZONE" --labels="$LABELS"
echo "disk            $VM_NAME"
echo "max run         $MAX_RUN_DURATION (then the VM is deleted)"
