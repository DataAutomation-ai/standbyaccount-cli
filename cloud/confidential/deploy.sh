#!/usr/bin/env bash
# Portabase Confidential Space runner: build, pin the image digest, open the session port, launch.
# The passphrase is NOT stored in GCP: the customer seals it to the attested VM with client.mjs.
# Review each step. Run from the repo root. Never stage anything on F:.
set -euo pipefail

PROJECT_ID="${PROJECT_ID:-your-gcp-project}"
PROJECT_NUMBER="${PROJECT_NUMBER:-$(gcloud projects describe "$PROJECT_ID" --format='value(projectNumber)')}"
REGION="${REGION:-us-central1}"
ZONE="${ZONE:-us-central1-a}"
REPO="${REPO:-portabase}"
IMAGE_NAME="${IMAGE_NAME:-portabase-confidential}"
IMAGE="${REGION}-docker.pkg.dev/${PROJECT_ID}/${REPO}/${IMAGE_NAME}"
POOL="${POOL:-portabase-cs-pool}"
PROVIDER="${PROVIDER:-portabase-cs-provider}"
WORKLOAD_SA="${WORKLOAD_SA:-portabase-cs-workload}"   # VM identity; holds NO secret access
VM_NAME="${VM_NAME:-portabase-cs-$(date +%s)}"
JOB_FILE="${JOB_FILE:-job.json}"                       # non-secret job (see README)
SESSION_PORT="${SESSION_PORT:-8443}"
SESSION_TAG="${SESSION_TAG:-portabase-cs-session}"
SESSION_SOURCE_RANGES="${SESSION_SOURCE_RANGES:?set to the customer client IP/CIDR, e.g. 203.0.113.7/32}"
SESSION_AUDIENCE="${SESSION_AUDIENCE:-https://portabase.dev/passphrase-session}"

# 0. APIs (requires approval; uncomment deliberately). secretmanager/sts/iamcredentials
#    are only needed for the optional secretEnv credential release.
# gcloud services enable artifactregistry.googleapis.com compute.googleapis.com \
#   confidentialcomputing.googleapis.com iamcredentials.googleapis.com secretmanager.googleapis.com \
#   sts.googleapis.com --project "$PROJECT_ID"

# 1. Artifact Registry
gcloud artifacts repositories describe "$REPO" --location "$REGION" --project "$PROJECT_ID" >/dev/null 2>&1 \
  || gcloud artifacts repositories create "$REPO" --repository-format=docker --location "$REGION" --project "$PROJECT_ID"

# 2. Build + push, then pin the digest (the digest, not the tag, is what gets trusted)
gcloud auth configure-docker "${REGION}-docker.pkg.dev" --quiet
docker build -f cloud/confidential/Dockerfile -t "${IMAGE}:latest" .
docker push "${IMAGE}:latest"
DIGEST="$(gcloud artifacts docker images describe "${IMAGE}:latest" --format='value(image_summary.digest)')"
echo "IMAGE DIGEST: ${DIGEST}"

# 3. OPTIONAL (only if the job uses secretEnv or report.gcsUri): WIF pool + provider trusting
#    only this attested image. Set USE_WIF=1. The passphrase never goes through this path.
if [[ "${USE_WIF:-0}" == 1 ]]; then
gcloud iam workload-identity-pools describe "$POOL" --location=global --project "$PROJECT_ID" >/dev/null 2>&1 \
  || gcloud iam workload-identity-pools create "$POOL" --location=global --project "$PROJECT_ID"
CONDITION="assertion.swname=='CONFIDENTIAL_SPACE' \
&& assertion.submods.container.image_digest=='${DIGEST}' \
&& assertion.hwmodel=='GCP_INTEL_TDX' \
&& 'STABLE' in assertion.submods.confidential_space.support_attributes \
&& assertion.dbgstat=='disabled-since-boot'"
if gcloud iam workload-identity-pools providers describe "$PROVIDER" --workload-identity-pool="$POOL" \
  --location=global --project "$PROJECT_ID" >/dev/null 2>&1; then
  gcloud iam workload-identity-pools providers update-oidc "$PROVIDER" --workload-identity-pool="$POOL" \
    --location=global --project "$PROJECT_ID" --attribute-condition="$CONDITION"
else
  gcloud iam workload-identity-pools providers create-oidc "$PROVIDER" --workload-identity-pool="$POOL" \
    --location=global --project "$PROJECT_ID" \
    --issuer-uri="https://confidentialcomputing.googleapis.com/" \
    --allowed-audiences="https://sts.googleapis.com" \
    --attribute-mapping="google.subject=\"gcpcs::\"+assertion.submods.container.image_digest+\"::\"+assertion.submods.gce.project_number+\"::\"+assertion.submods.gce.instance_id,attribute.image_digest=assertion.submods.container.image_digest" \
    --attribute-condition="$CONDITION"
fi

PRINCIPAL_SET="principalSet://iam.googleapis.com/projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${POOL}/*"
# 4. Grant each credential secret named in secretEnv (DB URL, vault keys; never the passphrase):
#   gcloud secrets add-iam-policy-binding src-db-url --project "$PROJECT_ID" --member="$PRINCIPAL_SET" --role=roles/secretmanager.secretAccessor
# Report upload bucket:
#   gcloud storage buckets add-iam-policy-binding gs://REPORT_BUCKET --member="$PRINCIPAL_SET" --role=roles/storage.objectCreator
fi

# 5. VM identity: may attest and write logs; no secret access
gcloud iam service-accounts describe "${WORKLOAD_SA}@${PROJECT_ID}.iam.gserviceaccount.com" --project "$PROJECT_ID" >/dev/null 2>&1 \
  || gcloud iam service-accounts create "$WORKLOAD_SA" --project "$PROJECT_ID"
gcloud projects add-iam-policy-binding "$PROJECT_ID" --condition=None \
  --member="serviceAccount:${WORKLOAD_SA}@${PROJECT_ID}.iam.gserviceaccount.com" --role=roles/confidentialcomputing.workloadUser
gcloud projects add-iam-policy-binding "$PROJECT_ID" --condition=None \
  --member="serviceAccount:${WORKLOAD_SA}@${PROJECT_ID}.iam.gserviceaccount.com" --role=roles/logging.logWriter
gcloud artifacts repositories add-iam-policy-binding "$REPO" --location "$REGION" --project "$PROJECT_ID" \
  --member="serviceAccount:${WORKLOAD_SA}@${PROJECT_ID}.iam.gserviceaccount.com" --role=roles/artifactregistry.reader

# 6. Firewall: only the customer's client may reach the session port, only on tagged VMs.
#    No TLS by design: the client verifies the attestation token and seals to the attested key.
gcloud compute firewall-rules describe "${SESSION_TAG}-allow" --project "$PROJECT_ID" >/dev/null 2>&1 \
  || gcloud compute firewall-rules create "${SESSION_TAG}-allow" --project "$PROJECT_ID" \
    --direction=INGRESS --action=allow --rules="tcp:${SESSION_PORT}" \
    --target-tags="$SESSION_TAG" --source-ranges="$SESSION_SOURCE_RANGES"

# 7. Launch one TDX VM per job (production image, not debug). Commas in the job
#    JSON would break --metadata, so pass it via a ^~^ delimiter.
JOB_JSON="$(node -e 'process.stdout.write(JSON.stringify(JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"))))' "$JOB_FILE")"
gcloud compute instances create "$VM_NAME" --project "$PROJECT_ID" --zone "$ZONE" \
  --machine-type=c3-standard-4 \
  --confidential-compute-type=TDX \
  --shielded-secure-boot \
  --maintenance-policy=TERMINATE \
  --image-project=confidential-space-images \
  --image-family=confidential-space \
  --boot-disk-size=200GB \
  --service-account="${WORKLOAD_SA}@${PROJECT_ID}.iam.gserviceaccount.com" \
  --scopes=cloud-platform \
  --tags="$SESSION_TAG" \
  --metadata="^~^tee-image-reference=${IMAGE}@${DIGEST}~tee-container-log-redirect=false~tee-restart-policy=Never~tee-env-PORTABASE_SESSION_PORT=${SESSION_PORT}~tee-env-PORTABASE_JOB_JSON=${JOB_JSON}"

VM_IP="$(gcloud compute instances describe "$VM_NAME" --project "$PROJECT_ID" --zone "$ZONE" --format='value(networkInterfaces[0].accessConfigs[0].natIP)')"
echo "Launched ${VM_NAME} (${VM_IP}). Customer sends the passphrase (after the container starts) with:"
echo "  node cloud/confidential/client.mjs send-passphrase http://${VM_IP}:${SESSION_PORT} --digest ${DIGEST} --audience ${SESSION_AUDIENCE}"
echo "Verify the run afterwards with:"
echo "  node cloud/confidential/verify-report.mjs attestation.jwt --digest ${DIGEST} --nonce <job nonce> --report report.json --receipt <passphraseReceipt>"
