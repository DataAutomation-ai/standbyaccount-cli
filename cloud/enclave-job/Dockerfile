# Portabase per-job enclave workload (Confidential Space, AMD SEV / Intel TDX).
# Build from the repo root (smoke.sh does this):
#   docker build -f cloud/enclave-job/Dockerfile --build-arg PB_PROJECT_NUMBER=<number> -t <repo>/pb-enclave-job .
# The DIGEST of the pushed image is what gets trusted: the launcher only launches
# allowlisted digests, and each pb-job-* secret is readable only by an attested
# workload running that digest.

# node:24-bookworm-slim (multi-arch index), pinned by digest. Bump deliberately.
FROM node:24-bookworm-slim@sha256:c86ecead9e55a5210ac1727de38a4ca840bf03dcaf34dc9749addbf383b1920c

# Baked in (part of the digest), never a launch-time override: selects the WIF
# provider and the pb-job-* secret's project.
ARG PB_PROJECT_NUMBER
RUN echo "${PB_PROJECT_NUMBER}" | grep -Eq '^[0-9]{6,20}$' || { echo "build-arg PB_PROJECT_NUMBER is required" >&2; exit 1; }
ENV PB_PROJECT_NUMBER=${PB_PROJECT_NUMBER}

# PostgreSQL 17 client tools (pg_dump/psql) from PGDG, key checked by fingerprint; zstd for the stream.
ARG PGDG_KEY_FPR=B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8
# Supabase CLI for Edge Functions (download/deploy --use-api, docs/FULL-PROJECT-COPY-PLAN.md): pinned by version and the
# SHA-256 published in that release's checksums.txt.
ARG SUPABASE_CLI_VERSION=2.116.0
ARG SUPABASE_CLI_SHA256=5b3031cb297d51b25be4c284e4c852254460ec722ec221d3b81b07d55acfd158
RUN set -eux; \
  apt-get update; \
  apt-get install -y --no-install-recommends ca-certificates curl gnupg zstd; \
  install -d -m 0755 /usr/share/postgresql-common/pgdg; \
  curl -fsSL https://www.postgresql.org/media/keys/ACCC4CF8.asc -o /tmp/pgdg.asc; \
  gpg --show-keys --with-colons /tmp/pgdg.asc | grep -q "^fpr:::::::::${PGDG_KEY_FPR}:"; \
  gpg --dearmor -o /usr/share/postgresql-common/pgdg/apt.postgresql.org.gpg /tmp/pgdg.asc; \
  echo "deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.gpg] https://apt.postgresql.org/pub/repos/apt bookworm-pgdg main" \
    > /etc/apt/sources.list.d/pgdg.list; \
  apt-get update; \
  apt-get install -y --no-install-recommends postgresql-client-17; \
  curl -fsSL "https://github.com/supabase/cli/releases/download/v${SUPABASE_CLI_VERSION}/supabase_${SUPABASE_CLI_VERSION}_linux_amd64.tar.gz" -o /tmp/supabase.tgz; \
  echo "${SUPABASE_CLI_SHA256}  /tmp/supabase.tgz" | sha256sum -c -; \
  tar -xzf /tmp/supabase.tgz -C /usr/local/bin supabase supabase-go; \
  rm -f /tmp/supabase.tgz; supabase --version; \
  apt-get purge -y curl gnupg; apt-get autoremove -y; \
  rm -rf /var/lib/apt/lists/* /tmp/pgdg.asc /root/.gnupg; \
  /usr/lib/postgresql/17/bin/pg_dump --version
ENV PATH=/usr/lib/postgresql/17/bin:${PATH}

WORKDIR /opt/portabase
COPY package.json package-lock.json ./
# Lockfile-exact runtime deps; no install scripts run.
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund --loglevel=error && npm cache clean --force
COPY utility ./utility
COPY cloud/runner ./cloud/runner
COPY cloud/confidential/attestation.mjs cloud/confidential/release-secret.mjs cloud/confidential/key-handoff-runner.mjs ./cloud/confidential/
# Sealed copy: the browser-to-copier key hand-off (WebCrypto, no dependencies).
COPY src/lib/key-handoff.js src/lib/nitro-attestation.js src/lib/nitro-cbor.js src/lib/copy-selection.js src/lib/runner-key.js src/lib/object-picker.js src/lib/full-copy-confirm.js ./src/lib/
# Sign-in copy: the copier finishes the customer's Supabase sign-in and makes its own temporary logins (same code as the control plane).
COPY netlify/shared/copy-resolve.mjs netlify/shared/copy-db.mjs netlify/shared/supabase-ca.mjs netlify/shared/destination-capacity.mjs ./netlify/shared/
# Sealed lookups: the fixed read-only statements for sizes, features, inventory and bucket files (same modules the website used to run).
COPY netlify/shared/copy-inventory.mjs netlify/shared/project-size.mjs netlify/shared/project-features.mjs netlify/shared/project-inventory.mjs ./netlify/shared/
COPY cloud/helper/pb-inventory/handler.mjs ./cloud/helper/pb-inventory/
# Supabase Root 2021 CA (public, byte-identical to the one embedded in supabase-ca.mjs: a test checks). PB_PG_CA makes psql and pg_dump
# use sslmode=verify-full against it (cloud/runner/child-env.mjs); the job refuses to start without it (pg_ca_unavailable).
COPY netlify/shared/supabase-prod-ca-2021.crt ./netlify/shared/
COPY cloud/enclave-job/job.mjs cloud/enclave-job/ping.mjs cloud/enclave-job/main.mjs cloud/enclave-job/sealed-copy.mjs cloud/enclave-job/signin-copy.mjs cloud/enclave-job/signin-preflight.mjs cloud/enclave-job/failure-report.mjs cloud/enclave-job/early-tests.mjs cloud/enclave-job/schedule-bundle.mjs cloud/enclave-job/capsule-job.mjs cloud/enclave-job/lookups.mjs ./cloud/enclave-job/

ENV NODE_ENV=production PB_STAGE_DIR=/tmp/pb-stage PB_PG_CA=/opt/portabase/netlify/shared/supabase-prod-ca-2021.crt
RUN chmod 0644 /opt/portabase/netlify/shared/supabase-prod-ca-2021.crt
RUN install -d -m 0700 -o node -g node /tmp/pb-stage

# Confidential Space launch policy (Google "Launch policies" reference):
# - allow_env_override must list EVERY tee-env-* the launcher sets (else it is
#   ignored). The launcher sets exactly one: tee-env-PB_JOB_ID.
# - no cmd override; no container logs (stdout never reaches Cloud Logging, the
#   smoke proof is an attested callback); no memory monitoring.
# - nonroot_container=nonrootonly: the image must run as a non-root user (USER
#   node) and the VM sets metadata tee-nonroot-container=true (needs a
#   confidential-space image >= 261001; the launcher checks).
# No EXPOSE: the workload takes no inbound connections.
LABEL "tee.launch_policy.allow_env_override"="PB_JOB_ID"
LABEL "tee.launch_policy.allow_cmd_override"="false"
LABEL "tee.launch_policy.log_redirect"="never"
LABEL "tee.launch_policy.monitoring_memory_allow"="never"
LABEL "tee.launch_policy.nonroot_container"="nonrootonly"

USER node
ENTRYPOINT ["node", "cloud/enclave-job/main.mjs"]
