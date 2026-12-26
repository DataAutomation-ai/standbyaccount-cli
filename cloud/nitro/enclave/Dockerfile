# Nitro Enclave copier image. Build context: the repo root.
#   docker build -f cloud/nitro/enclave/Dockerfile -t pb-nitro-copier:<commit> .
#   nitro-cli build-enclave --docker-uri pb-nitro-copier:<commit> --output-file copier.eif
# The PCR0 printed by build-enclave is THE trust anchor: publish it in
# src/data/nitro-images.js and in the KMS key policy (terraform/region)
# before the launcher is allowed to start this image. The EIF that was
# measured is the EIF that is uploaded; it is never rebuilt for a release.

# --- NSM helper: the only code that touches /dev/nsm (Rust, static deps). ---
FROM rust:1-bookworm AS nsm
WORKDIR /src
COPY cloud/nitro/enclave/nsm-helper/ ./
RUN cargo build --release && strip target/release/pb-nsm-attest

# --- Copier: same base, Postgres client and Supabase CLI pins as the Google
# image (cloud/enclave-job/Dockerfile), so the copier behaves the same. ---
FROM node:24-bookworm-slim@sha256:c86ecead9e55a5210ac1727de38a4ca840bf03dcaf34dc9749addbf383b1920c

ARG PGDG_KEY_FPR=B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8
ARG SUPABASE_CLI_VERSION=2.116.0
ARG SUPABASE_CLI_SHA256=5b3031cb297d51b25be4c284e4c852254460ec722ec221d3b81b07d55acfd158
RUN set -eux; \
  apt-get update; \
  apt-get install -y --no-install-recommends ca-certificates curl gnupg zstd socat iproute2 tar; \
  install -d -m 0755 /usr/share/postgresql-common/pgdg; \
  curl -fsSL https://www.postgresql.org/media/keys/ACCC4CF8.asc -o /tmp/pgdg.asc; \
  gpg --show-keys --with-colons /tmp/pgdg.asc | grep -q "^fpr:::::::::${PGDG_KEY_FPR}:"; \
  gpg --dearmor -o /usr/share/postgresql-common/pgdg/apt.postgresql.org.gpg /tmp/pgdg.asc; \
  echo "deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.gpg] https://apt.postgresql.org/pub/repos/apt bookworm-pgdg main" \
    > /etc/apt/sources.list.d/pgdg.list; \
  apt-get update; \
  apt-get install -y --no-install-recommends \
    postgresql-client-17 \
    postgresql-17 \
    postgresql-17-pgvector \
    postgresql-17-postgis-3 \
    postgresql-17-cron; \
  rm -rf /var/lib/postgresql/17/main /etc/postgresql/17/main; \
  curl -fsSL "https://github.com/supabase/cli/releases/download/v${SUPABASE_CLI_VERSION}/supabase_${SUPABASE_CLI_VERSION}_linux_amd64.tar.gz" -o /tmp/supabase.tgz; \
  echo "${SUPABASE_CLI_SHA256}  /tmp/supabase.tgz" | sha256sum -c -; \
  tar -xzf /tmp/supabase.tgz -C /usr/local/bin supabase supabase-go; \
  rm -f /tmp/supabase.tgz; supabase --version; \
  apt-get purge -y curl gnupg; apt-get autoremove -y; \
  rm -rf /var/lib/apt/lists/* /tmp/pgdg.asc /root/.gnupg; \
  /usr/lib/postgresql/17/bin/pg_dump --version
ENV PATH=/usr/lib/postgresql/17/bin:${PATH}

ENV TZ=UTC LANG=C.UTF-8
ENV NODE_ENV=production PB_STAGE_DIR=/tmp/pb-stage PB_AWS_ACCOUNT_ID=899867382621

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund --loglevel=error && npm cache clean --force
# Copy ONLY the exact publicly audited runner + CLI modules (byte-for-byte
# identical to https://github.com/DataAutomation-ai/standbyaccount-cli).
COPY cloud/nitro ./cloud/nitro
COPY cloud/enclave-job ./cloud/enclave-job
COPY cloud/runner ./cloud/runner
COPY cloud/confidential ./cloud/confidential
COPY cloud/helper ./cloud/helper
COPY utility ./utility
COPY netlify/shared/copy-db.mjs \
     netlify/shared/copy-inventory.mjs \
     netlify/shared/copy-resolve.mjs \
     netlify/shared/destination-capacity.mjs \
     netlify/shared/project-features.mjs \
     netlify/shared/project-inventory.mjs \
     netlify/shared/project-size.mjs \
     netlify/shared/supabase-ca.mjs \
     netlify/shared/supabase-prod-ca-2021.crt \
     ./netlify/shared/
COPY src/lib/copy-selection.js \
     src/lib/full-copy-confirm.js \
     src/lib/key-handoff.js \
     src/lib/nitro-attestation.js \
     src/lib/nitro-cbor.js \
     src/lib/object-picker.js \
     src/lib/runner-key.js \
     ./src/lib/

# Supabase Root 2021 CA: psql and pg_dump use sslmode=verify-full against it;
# the job refuses to start without it (pg_ca_unavailable).
ENV PB_PG_CA=/app/netlify/shared/supabase-prod-ca-2021.crt
RUN chmod 0644 /app/netlify/shared/supabase-prod-ca-2021.crt \
    && install -d -m 0700 /tmp/pb-stage

COPY --from=nsm /src/target/release/pb-nsm-attest /usr/local/bin/pb-nsm-attest
COPY cloud/nitro/enclave/entrypoint.sh /usr/local/bin/pb-enclave-entrypoint
RUN chmod 0555 /usr/local/bin/pb-enclave-entrypoint /usr/local/bin/pb-nsm-attest
ENV PB_NSM_HELPER=/usr/local/bin/pb-nsm-attest

ENTRYPOINT ["/usr/local/bin/pb-enclave-entrypoint"]
