# StandbyAccount CLI & Attestable AWS Nitro Enclave Runner

Published by **DataAutomation.ai, LLC** — powering [StandbyAccount.com](https://standbyaccount.com).

This repository contains **100% of the exact source code** compiled into StandbyAccount's managed **AWS Nitro Enclave** image (`cloud/nitro/enclave/Dockerfile`) **and** the standalone open-source CLI (`utility/portabase.mjs`) so any team can either:

1. **Run StandbyAccount locally via CLI** using your own Supabase tokens (no OAuth required), or
2. **Independently audit & reproduce the exact Nitro Enclave PCR0 measurement** published by StandbyAccount.com before trusting a managed run.

## 1. Standalone CLI (Token-Based, Self-Hosted)

```bash
npx standbyaccount --help
```

Run backups, encrypted recovery capsules (AES-256-GCM + dual-key runner master key support), local Postgres 17 restore-drill validation (`standbyaccount validate-capsule <file.zip.pbenc>`) with a Grand Hash Receipt & Validation Bill of Lading, and restores directly into a blank standby Supabase project using your own Supabase Personal Access Token / database URLs and your own S3, Cloudflare R2, Dropbox, or Google Drive vault.

## 2. Reproducing & Verifying the AWS Nitro Enclave Image (PCR0)

Every managed StandbyAccount.com runner executes inside a hardware-isolated **AWS Nitro Enclave** built directly from `cloud/nitro/enclave/Dockerfile` in this repository:

```bash
docker build -f cloud/nitro/enclave/Dockerfile -t pb-nitro-copier:audit .
nitro-cli build-enclave --docker-uri pb-nitro-copier:audit --output-file copier.eif
```

The `PCR0` printed by `nitro-cli build-enclave` is the exact SHA-384 cryptographic measurement verified by:
- Your browser against the pinned **AWS Nitro Root G1** certificate (`cloud/nitro/aws-nitro-root-g1.pem`, `src/lib/nitro-attestation.js`) before sealing any credentials.
- **AWS KMS** key policies (`cloud/nitro/terraform/`) via `kms:RecipientAttestation:PCR0` with an explicit `Deny` for any caller without a published PCR0.

## 3. Repository Layout

- `cloud/nitro/enclave/` — Nitro Enclave Dockerfile, Rust NSM attestation helper (`nsm-helper`), DNS-alias vsock tunnel network, and enclave supervisor.
- `cloud/nitro/parent/` — Single-use EC2 parent agent (egress-allowlisted CONNECT tunnel, CloudWatch lifecycle log emitter, immediate instance termination).
- `cloud/nitro/launcher/` — Regional launcher Lambda & request validators.
- `cloud/nitro/lib/` — CMS EnvelopedData recipient unwrapper, KMS job/schedule envelopes, egress allowlist, CloudWatch log sanitizer.
- `cloud/nitro/terraform/` — Regional VPC, PCR0-gated KMS keys, and artifact/schedule buckets.
- `cloud/enclave-job/` & `cloud/runner/` — Streaming PostgreSQL + Auth + Storage + Edge Functions copy & encrypted capsule engine.
- `utility/` — Standalone CLI entrypoints & capsule cryptography.
- `src/lib/` & `netlify/shared/` — Shared cryptographic primitives, attestation verifier, and Supabase CA bundle.

## 4. Security & Zero-Knowledge Guarantees

- Customer credentials and database contents never leave enclave RAM in plaintext.
- Enclave has no SSH, no persistent disk, and no direct internet access — every outbound connection passes through the parent's strict egress allowlist (`cloud/nitro/lib/allowlist.mjs`).
- Non-secret EC2 & enclave lifecycle events (boot, PCR0 launch, phase milestones, shutdown) are streamed to AWS CloudWatch Logs (`/pb-nitro/jobs`) and delivered to the customer for every run.
- Report security issues to `support@standbyaccount.com`.
