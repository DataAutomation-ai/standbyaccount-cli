# Portabase Confidential Space runner (Intel TDX)

**Scope: this runner only hides the capsule passphrase.** It runs the same engine
(`utility/portabase.mjs backup`, built with `cloud/runner/engine-job.mjs`), unchanged.
Dump, encryption, upload and the capsule format all stay the same, so the normal CLI
can decrypt and restore its capsules.

The passphrase is **never stored in GCP**. The customer seals it directly to the attested
enclave with `client.mjs`. Secret Manager over WIF stays available, but only as an
optional path for DB/vault credentials (`secretEnv`). It is never used for the passphrase.

> **Separate path:** [`sev-copy/`](./sev-copy/README.md) runs the streaming copier (PR #58) in an AMD SEV-SNP Confidential VM. It protects memory only and is not attestation-gated. This runner is unchanged.
>
> **Managed per-job copies:** [`../enclave-infra/`](../enclave-infra/README.md) runs the copier as a Confidential Space workload. `pb-launcher` launches it once per job, and an attested key release gives it the job's secret. `sev-copy/` stays as the operator-only fallback.

## Threat model

| Party | Can they get the passphrase? |
| --- | --- |
| Portabase / VM operator (project owner, SSH, metadata, serial console, disk snapshots, network) | **No.** The client seals the passphrase to an X25519 key whose SHA-256 is a nonce inside a Google-signed attestation token. The token also proves a production (non-debug) Confidential Space image, TDX, secure boot, `STABLE`, and an allowlisted image digest. The private key exists only in TDX-encrypted enclave memory. The production image has no SSH. |
| Network attacker / MITM on the plain-HTTP session | **No.** If the key is swapped, the hash nonce no longer matches. A replayed token fails the client's fresh nonce. The box is bound to both public keys and the nonce (HKDF info + GCM AAD). |
| Someone who modifies the image | **No.** A new digest is not in the client's `--digest` allowlist. |
| Someone who reads `session.jwt` / `attestation.jwt` | **No.** These tokens use non-STS audiences, and the enclave refuses an STS/IAM session audience, so no published token can be exchanged at WIF. |
| Google (TDX/Confidential Space attestation root, JWKS) | Trusted. |
| Customer | Owns the passphrase, the digest allowlist and the vault. |

Out of scope and honest limits:
- **Sender is not authenticated.** Anyone who reaches the port can submit *a* passphrase. The enclave accepts exactly one. If yours gets `409`, someone else got in first, so don't trust that run. The report token attests the accepted box's receipt (`sha256(enc)`), so `verify-report.mjs --receipt <yours>` proves your passphrase encrypted the capsule. The firewall rule limits the port to `SESSION_SOURCE_RANGES`. A pinned sender key in the job would make this preventive instead of detective; that is not implemented.
- **Job is not attested by this runner.** The job (source refs, destination, `secretEnv`) is operator-visible and trusted as usual. Confidential Space includes the container env overrides in the token claims, so you can inspect the job in `session.jwt`.
- **Source DB and vault credentials.** Use the optional `secretEnv` (Secret Manager refs released via WIF to the attested digest), or the existing runner model. This runner adds no further protection for them.
- **Backups only.** `restore`/`replay` would decrypt into an operator-chosen target, so the enclave refuses them. Use the CLI with your own passphrase.
- **Plaintext staging.** The engine stages the plaintext archive before encrypting it. The spool is `/tmp/portabase-spool` on the VM's ephemeral boot disk, and the run directory is deleted afterwards. `"spoolDirectory": "/dev/shm/portabase-spool"` keeps staging in TDX-encrypted memory when the capsule fits. Nothing goes to F: or an operator workstation.
- **Passphrase handoff.** The enclave decrypts into a Buffer and passes it to the engine only as `PORTABASE_ENCRYPTION_PASSPHRASE` in the **child process** env (the engine has no stdin option). That is not the container env, so it is not in any token claim. Buffers are zeroed afterwards. The spawn needs a JS string copy and the child's environ, and neither can be zeroed. It is never written to disk or logged.

## Flow

1. `deploy.sh` builds the image and pins its digest. It creates a firewall rule (`tcp:8443` → tag `portabase-cs-session`, source `SESSION_SOURCE_RANGES`) and launches a `c3-standard-4` TDX VM on the production `confidential-space` image with that tag. `USE_WIF=1` additionally creates the WIF pool/provider for `secretEnv`.
2. `enclave-main.mjs` releases the optional `secretEnv` (STS-audience token, memory only). It then generates one ephemeral X25519 keypair for the job and serves plain HTTP on `PORTABASE_SESSION_PORT` (default 8443):
   - `GET /session?nonce=<client nonce>` → `{token, pubkey, suite}`. The token comes from `teeserver.sock` with `audience = job.session.audience` and `nonces = [client nonce, hex sha256(raw pubkey)]`.
   - `POST /passphrase {nonce, enc, ciphertext}`. The enclave opens the box (X25519 ECDH → HKDF-SHA256 → AES-256-GCM, `sealed-box.mjs`), checks the passphrase is at least 16 chars with no control characters, replies `{accepted, receipt}`, and closes the server. Later posts get `409`. The session times out after `job.session.timeoutSeconds` (default 1800).
3. The enclave spawns `node utility/portabase.mjs backup --json` with a minimal env: the config, the released `secretEnv`, and the passphrase.
4. It writes `report.json` (claims summary, digest, bytes, destinations, session key hash, passphrase receipt; no passphrase) and `attestation.jwt` (report audience, `nonces = [job.nonce, session key hash, receipt]`). It uploads both to `report.gcsUri/<capsule>/` if that is set (which needs `release`).

## Customer client

```bash
# Inspect only: verify the enclave and print a claim summary
node cloud/confidential/client.mjs verify-enclave http://VM_IP:8443 \
  --digest sha256:<reviewed digest> [--digest sha256:<another>] \
  --audience https://portabase.dev/passphrase-session

# Verify, then seal and send (reads PORTABASE_ENCRYPTION_PASSPHRASE or prompts with hidden input on a TTY)
node cloud/confidential/client.mjs send-passphrase http://VM_IP:8443 --digest sha256:<…> --audience https://portabase.dev/passphrase-session
```

The client sends a fresh random nonce (or `--nonce`) and verifies the token against Google's JWKS (or `--jwks file`). The checks are `iss`, `aud`, `exp`, both nonces (including `sha256(pubkey)`), `swname=CONFIDENTIAL_SPACE`, `hwmodel=GCP_INTEL_TDX`, `secboot`, `dbgstat=disabled-since-boot`, `STABLE`, and an image digest in the allowlist. It refuses to prompt or send if any check fails. It saves `session.jwt` and `session-report.json` (claims summary, key hash, receipt; never the passphrase) to `--out` (default `./portabase-session-<ts>`; F: is refused).

## Job (non-secret)

```json
{
  "version": 1,
  "type": "backup",
  "nonce": "customer-chosen-random-32chars-xx",
  "expectedImageDigest": "sha256:…",
  "session": { "audience": "https://portabase.dev/passphrase-session", "timeoutSeconds": 1800 },
  "release": { "projectNumber": "123456789", "pool": "portabase-cs-pool", "provider": "portabase-cs-provider" },
  "secretEnv": {
    "SUPABASE_DB_URL": "projects/P/secrets/src-db-url/versions/1",
    "SUPABASE_SERVICE_ROLE_KEY": "projects/P/secrets/src-srk/versions/1",
    "AWS_ACCESS_KEY_ID": "…",
    "AWS_SECRET_ACCESS_KEY": "…"
  },
  "config": {
    "projectRef": "ekklokrukxmqlahtonnc",
    "provider": { "type": "aws", "bucket": "customer-vault" },
    "capture": { "database": true, "storage": true, "functions": true }
  },
  "payload": { "excludeTables": [], "excludeBuckets": [] },
  "report": { "gcsUri": "gs://customer-reports/portabase" }
}
```

`release` is required only with `secretEnv` or `report.gcsUri`. `release.secretVersion`/`kmsKey` (the old passphrase path) are rejected. `backupDirectory`, `statusDirectory`, `encryption.passphraseEnv` and `cloud.enabled` are always overridden by the enclave.

## Verify a run independently

```bash
node cloud/confidential/verify-report.mjs attestation.jwt \
  --digest sha256:<digest you built/reviewed> --nonce <job nonce> --report report.json \
  --receipt <passphraseReceipt from session-report.json>
```

This checks Google's signature and every platform claim. It also checks that the token's nonces include the job nonce, the session key hash and your receipt, and that `report.json` agrees. Tokens last about 1h, so verify soon after the run or save the JWKS from that time. To trust the digest, rebuild it from source or review the image.

## Tests

```bash
node --test 'cloud/confidential/*.test.mjs'
```
