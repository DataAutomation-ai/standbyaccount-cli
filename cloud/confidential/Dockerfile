# Portabase Confidential Space runner (Intel TDX). Build from the repo root:
#   docker build -f cloud/confidential/Dockerfile -t portabase-confidential .
# Same engine as cloud/runner: utility/portabase.mjs, unchanged.
# The only addition: the capsule passphrase is sealed by the customer to this attested image only.

FROM node:24-bookworm-slim

RUN apt-get update \
  && apt-get install -y --no-install-recommends postgresql-client ca-certificates curl awscli rclone \
  && rm -rf /var/lib/apt/lists/* \
  && npm install -g supabase

WORKDIR /opt/portabase
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY utility ./utility
COPY cloud/runner ./cloud/runner
COPY cloud/confidential ./cloud/confidential

ENV NODE_ENV=production

# Confidential Space launch policy. Only the non-secret job/nonce/port may be set by
# the operator; logs reach Cloud Logging only on the debug image.
LABEL "tee.launch_policy.allow_env_override"="PORTABASE_JOB_JSON,PORTABASE_JOB_URL,PORTABASE_NONCE,PORTABASE_SESSION_PORT"
LABEL "tee.launch_policy.log_redirect"="debugonly"

# Sealed passphrase session (plain HTTP; integrity comes from attestation + sealing).
EXPOSE 8443

USER node
ENTRYPOINT ["node", "cloud/confidential/enclave-main.mjs"]
