# AWS Nitro Enclaves runner (cloud/nitro)

The Nitro counterpart of `cloud/launcher` (Google) and
`cloud/enclave-job` / `cloud/confidential` (Google runner side). The
control plane (`netlify/shared/copy-flow.mjs`) selects it with
`PB_COPY_PROVIDER=nitro`; the job records, sealed hand-off, metering and
callbacks are unchanged. What changes is only where and how the copier
runs.

## Shape

```
Browser ── verifies Nitro attestation document (PCR0) ── seals keys ──► Enclave
Netlify control plane ── /launch (bearer) ──► Launcher Lambda
Launcher ── KMS-seals job secret, RunInstances ──► Parent EC2 (single-use)
Parent agent ── tunnel (CONNECT, allowlist) + control frames ──► Enclave supervisor
Enclave ── DNS-alias loopback ──► forwarders ──► tunnel ──► Supabase/vaults/KMS
AWS KMS ── releases job key only to an enclave whose PCR0 is published
```

- `launcher/` — Lambda + local server with the pb-launcher route contract
  (`/launch`, `/delete`, `/status`, `/janitor`, `/result`). It seals the
  job secret into a KMS envelope, stamps a parent config into EC2
  user-data, and starts one parent per job in the job's AWS region
  (the control plane's `zone` field carries the region on this provider).
- `parent/agent.mjs` — tunnel + control servers, EIF download, enclave
  start/stop, run deadline, self-termination. Sees only ciphertext.
- `enclave/supervisor.mjs` — enclave entrypoint. Starts the DNS-alias
  network, opens the KMS envelope attested, then runs the **existing**
  `runEnclaveJob` with Nitro platform dependencies.
- `enclave/network.mjs` — why the copier needs no changes: DNS answers
  every hostname with a loopback alias; forwarders recover the hostname
  from the alias and tunnel it. TLS/SNI/certificate checks never change.
- `lib/` — tunnel protocol, control framing, egress allowlist, job
  envelope. Attestation verification lives in `src/lib/nitro-*.js`
  because the browser must run the same code.
- `terraform/` — launcher stack (us-east-1) plus one `region/` stack per
  enabled region (VPC, PCR0-gated KMS key, artifact bucket).

vsock is bridged with socat on both sides (parent boot script, enclave
entrypoint) so all Node code speaks loopback TCP and is testable anywhere.

## Trust changes vs Google

- Browser pins the enclave **image measurement (PCR0)** from
  `src/data/nitro-images.js` and verifies the AWS-signed attestation
  document itself (root pinned in `src/lib/nitro-attestation.js`).
- AWS KMS releases the job key only to an enclave presenting a published
  PCR0, and returns it encrypted to the enclave's ephemeral RSA key.
  There is no shell into an enclave and no parent-readable memory; the
  remaining trust is "the published image is the reviewed source", which
  is why PCR0 changes ride in public commits.

## Phase boundary (honest limits)

- Jobs that need Google-held bundles — scheduled copies (schedule
  bundles), the selection store, manifests, daily pings — still refuse on
  Nitro with `nitro_bundles_not_yet` at BOTH the control plane and the
  launcher/supervisor. Their AWS KMS/S3 bundle store is the next phase;
  until it lands, keep `PB_COPY_PROVIDER` unset (Google) or accept that
  those job types refuse.
- In-enclave staging is RAM (the enclave has no disk). Size the parent /
  enclave memory for the dump+stage peak; an encrypted parent spool is
  future work if large single dumps demand it.
- On Nitro the control plane refuses a requested schedule up front
  (`nitro_bundles_not_yet`) and reserves no saved sign-in bundle or picker
  store for a one-time copy. Existing schedules hold bundles that only a
  Google-attested copier can open, so they cannot run on Nitro at all.
- `src/data/nitro-images.js` lists the published PCR0s. A PCR0 missing
  there or in the KMS key policy refuses every launch and browser handoff.

## State of the fleet (2026-12-19)

Provisioned in account 899867382621, us-east-1 only: IAM roles
`pb-nitro-launcher` / `pb-nitro-parent`, VPC + subnet + security group,
KMS key `alias/pb-nitro-job` (decrypt gated on the published PCR0), bucket
`pb-nitro-artifacts-899867382621-us-east-1`, Lambda `pb-nitro-launcher`
with its Function URL, hourly janitor rule.

Proven by a smoke job through the live launcher: a single-use parent
started, the enclave booted in production mode, KMS released the job
secret to the published PCR0, the launcher verified the attestation
document (`smoke_verified`), and the parent terminated itself (about one
minute end to end). NOT proven: any real copy, the browser hand-off
against a real enclave, a second region, memory headroom for a large dump.

Operator notes from the first bring-up:

- Terraform state is local (no backend block). Copies of the state files
  and the launcher var file are in the artifact bucket under `tfstate/`;
  fetch them before any plan, and put them back after every apply.
- Never give `pb-nitro-parent` (or any role) `kms:Decrypt` in IAM. The job
  key policy names the role and checks PCR0; in one account an IAM Allow
  would bypass that check. The key policy also denies every decrypt
  without a published PCR0 (added 2026-12-22, proven live), so a new PCR0
  must be in `allowed_pcr0` before its image can open a job.
- A Function URL with auth NONE needs a second resource-policy statement
  that Terraform's `aws_lambda_function_url` does not add:
  `aws lambda add-permission --function-name pb-nitro-launcher
  --statement-id FunctionURLInvokeAllowPublicAccess --action
  lambda:InvokeFunction --principal "*" --invoked-via-function-url`.
- The launcher zip path does not change between builds, so Terraform does
  not see new code: run `aws lambda update-function-code` after rebuilding.
- The repo `.dockerignore` drops `src/`; build the image from a
  `git archive` of `package.json package-lock.json cloud netlify/shared
  utility src/lib` with a `.dockerignore` of `node_modules` and `.git`.
- The image was built on a temporary enclave-capable EC2 builder (role
  `pb-nitro-builder`, kept; the instance is terminated). A debug-mode run
  (`nitro-cli run-enclave --debug-mode --attach-console`) shows the
  console but has an all-zero PCR0, which the job key refuses by design.
- The launcher bearer is `standbyaccount-nitro-launcher-token` in
  `secrets-bundle`; only its SHA-256 is in the Lambda environment.

## Bring-up checklist (operator)

1. Build the enclave image from a reviewed commit:
   `docker build -f cloud/nitro/enclave/Dockerfile -t pb-nitro-copier:<sha> .`
   (compile `nsm-helper` in a Rust builder stage and copy
   `pb-nsm-attest` to `/usr/local/bin`), then
   `nitro-cli build-enclave --docker-uri pb-nitro-copier:<sha> --output-file copier.eif`
   and record PCR0.
2. Publish PCR0: `src/data/nitro-images.js`, terraform `allowed_pcr0`,
   Netlify env `PB_NITRO_PCR0`, launcher env `PB_NITRO_ALLOWED_PCR0`.
3. Upload the EIF (key `eif/<pcr0>.eif`) and the parent bundle
   (`agent/pb-nitro-parent.tgz`: `cloud/nitro` + `node_modules`) to each
   regional artifacts bucket; set `PB_NITRO_AGENT_BUNDLE_SHA256`.
4. Apply `terraform/region` per region, then `terraform/` (launcher).
5. Create the NEW $29 Stripe price and set `STRIPE_PRICE_STANDBY`.
   Never reuse `STRIPE_PRICE_ID_29` (legacy cloud-29, 60h/60GB).
6. Netlify env: `PB_COPY_PROVIDER=nitro`, `PB_NITRO_LAUNCHER_URL`,
   `PB_NITRO_LAUNCHER_TOKEN`, `PB_NITRO_REGION`, `PB_NITRO_PCR0`; and
   `PB_NITRO_REGIONS` (comma list) once more than one region has a fleet.
7. Prove it: one blank-project replay drill in us-east-1 (empty source
   copy to an empty destination, verify MATCH), then a real project copy,
   checking the run's CloudTrail + attestation downloads. Repeat per
   region before enabling that region in the launcher maps.
