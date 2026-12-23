#!/usr/bin/env bash
# Delete everything launch.sh created for RUN_ID, then prove nothing is left.
#
#   RUN_ID=r20261031a ./teardown.sh
#
# Safe to re-run: resources that are already gone are skipped. Exits 1 if anything remains.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=names.sh
. "$HERE/names.sh"

g() { gcloud "$@" --project="$PROJECT_ID" --quiet --verbosity=error >/dev/null; }
# Run a delete; a missing resource is fine, any other failure is reported (and teardown continues).
failed=0
del() {
  local what="$1"; shift
  local err
  if err="$(g "$@" 2>&1)"; then
    echo "deleted  $what"
  elif grep -qiE 'not ?found|was not found|does not exist' <<<"$err"; then
    echo "absent   $what"
  else
    echo "FAILED   $what" >&2
    printf '%s\n' "$err" >&2
    failed=1
  fi
}

del "instance $VM_NAME"   compute instances delete "$VM_NAME" --zone="$ZONE" --delete-disks=all
del "disk $VM_NAME"       compute disks delete "$VM_NAME" --zone="$ZONE"   # if the instance delete left it
del "secret $SECRET_NAME" secrets delete "$SECRET_NAME"
del "service-account $SA_EMAIL" iam service-accounts delete "$SA_EMAIL"
del "nat $NAT_NAME"       compute routers nats delete "$NAT_NAME" --router="$ROUTER_NAME" --region="$REGION"
del "router $ROUTER_NAME" compute routers delete "$ROUTER_NAME" --region="$REGION"
del "firewall $FW_ALLOW_IAP" compute firewall-rules delete "$FW_ALLOW_IAP"
del "firewall $FW_DENY_ALL"  compute firewall-rules delete "$FW_DENY_ALL"

# Proof: list each resource type filtered on this RUN_ID (anchored, so r1 never matches r10).
RX="pb-sevcopy-${RUN_ID}(-|$|@)"
remaining=0
check() {
  local kind="$1"; shift
  local out
  out="$(gcloud "$@" --project="$PROJECT_ID" --format='value(name)' 2>/dev/null || echo "LIST_FAILED")"
  if [ -n "$out" ]; then
    echo "REMAINS  $kind: $out"
    remaining=1
  else
    echo "none     $kind"
  fi
}
echo "--- remaining resources for run=${RUN_ID}"
check instances       compute instances list --filter="name~^${RX}"
check disks           compute disks list --filter="name~^${RX}"
check secrets         secrets list --filter="name~/${RX}"
check service-accounts iam service-accounts list --filter="email~^${RX}"
check routers         compute routers list --filter="name~^${RX}"
check firewall-rules  compute firewall-rules list --filter="name~^${RX}"
# NATs live inside routers; once the router is gone its NAT is gone too.
# Copies of the run's disk would hold the staged dump/objects: snapshots and images whose
# source disk is the run disk, and machine images of the instance. Reported, never deleted
# here (someone made them on purpose; delete them yourself after checking).
DISK_RX="/zones/${ZONE}/disks/${VM_NAME}\$"
check snapshots       compute snapshots list --filter="sourceDisk~${DISK_RX}"
check images          compute images list --no-standard-images --filter="sourceDisk~${DISK_RX}"
check machine-images  compute machine-images list --filter="sourceInstance~/instances/${VM_NAME}\$"

if [ "$failed" -ne 0 ] || [ "$remaining" -ne 0 ]; then
  echo "teardown incomplete for run=${RUN_ID}" >&2
  exit 1
fi
echo "teardown complete for run=${RUN_ID}"
