# SEV-SNP streaming copy (GCP Confidential VM)

> **Key hand-off only.** The former Secret Manager credential path (piping `copy.env` into `launch.sh`) has
> been removed. The confidential key hand-off (`../../../docs/KEY_HANDOFF.md`) is the only path: `launch.sh`
> creates no secret and refuses credentials on stdin, and `guest-run.sh` requires `PB_RELAY_URL`
> (`https://<site>/api/cloud/key-handoff`) / `PB_RUN_ID` / `PB_AGENT_TOKEN`.

This path runs PR #58's streaming copier (`scripts/md5-fanout-bench.mjs --streaming`,
source project → **new blank** target) inside a single-use AMD SEV-SNP Confidential VM.
It is separate from the Intel TDX Confidential Space runner in `../` (which only protects a
backup passphrase). That runner is unchanged.

**What this path is:** a confidential-memory VM with ingress locked down and a
single-purpose service account.
**What it is not:** an attested enclave. **Attestation-gated key release is NOT implemented
on this path.** Nobody verifies an attestation report before the secret is released, so the
secret is released to whatever boots as this VM, SEV-SNP or not. Confidential Space + WIF
would fix that; it is **not used here and is still pending**.

## Files

| File | Runs on | Does |
| --- | --- | --- |
| `names.sh` | operator | Shared resource names derived from `RUN_ID` |
| `launch.sh` | operator | SA, secret (value from **stdin**), Cloud Router + NAT, firewall rules, VM. Prints only resource names |
| `build-image.sh` | image builder VM | Build step: installs node 22, psql 17, zstd, git, openssl (apt keys checked against pinned fingerprints) and `npm ci --ignore-scripts --omit=dev` from the committed lockfile into `/opt/pb-deps`, with the lockfile's sha256. Builds/publishes no image itself |
| `guest-run.sh` | VM | Installs nothing (fails closed if a tool or the prebuilt dependencies are missing or the lockfile differs from the image's), checks out the pinned commit (or verifies an archive's git tree), has `guest-env.mjs` fetch the secret into `/dev/shm`, runs the bench, encrypts the full log, writes an allowlisted summary, prints SEV evidence |
| `guest-env.mjs` | VM (from the pinned checkout) | Fetches the secret, destroys that secret version, parses `KEY=value` lines (never sourced by a shell), and starts the bench with only the allowlisted variables |
| `teardown.sh` | operator | Deletes everything for `RUN_ID`, then lists each resource type to prove none remain |

## Run

```bash
export PROJECT_ID=portabase-dev ZONE=us-central1-a RUN_ID=r20261031a
# copy.env: KEY=value lines. Values are literal; quote with '...' if they contain
# spaces, $, ;, &, etc. It is parsed by guest-env.mjs, NOT sourced (no expansion).
# Allowed keys only: SUPABASE_DB_URL, SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY,
# PORTABASE_TARGET_DB_URL, PORTABASE_TARGET_SUPABASE_URL,
# PORTABASE_TARGET_SERVICE_ROLE_KEY (or PORTABASE_TARGET_SECRET_KEY). Any other key,
# including PORTABASE_FANOUT_PRIVATE_LOG and PORTABASE_LOCKER*, is refused. Keep it off F:.
cloud/confidential/sev-copy/launch.sh < copy.env

VM=pb-sevcopy-$RUN_ID
gcloud compute scp --tunnel-through-iap --zone "$ZONE" --project "$PROJECT_ID" \
  cloud/confidential/sev-copy/guest-run.sh "$VM":
# Private repo? Also copy `git archive --format=tar.gz -o pb.tar.gz <sha>` and pass
#   GIT_ARCHIVE=~/pb.tar.gz EXPECTED_TREE=$(git rev-parse <sha>^{tree})
# Postgres CA committed in the repo? Pass PB_PG_CA=<repo-relative path> (see "Postgres TLS").
gcloud compute ssh "$VM" --tunnel-through-iap --zone "$ZONE" --project "$PROJECT_ID" -- \
  PB_PG_CA=certs/supabase-prod-ca-2021.crt \
  bash guest-run.sh <40-hex-sha> --confirm-target <targetRef> --streaming --copiers 8

cloud/confidential/sev-copy/teardown.sh
```

`launch.sh` refuses a TTY stdin, so the env file has to come through a pipe or redirect.
The value goes to `gcloud secrets versions add --data-file=-` and nowhere else. The default
image `ubuntu-2404-noble-amd64-v20261024` is pinned by name (`IMAGE=` overrides it). Check
that it still exists before a run, because pinned images are eventually deprecated.

If any step of `launch.sh` fails after the service account is created (or you press
Ctrl-C), its exit trap runs `teardown.sh`. The VM is created with
`--max-run-duration=4h --instance-termination-action=DELETE` (`MAX_RUN_DURATION=` overrides),
so GCE deletes the VM and its boot disk even if nobody runs teardown. That limit covers the
VM only: the SA, secret, router/NAT and firewall rules stay until `teardown.sh` runs.

### Postgres TLS (`PB_PG_CA`)

`PB_PG_CA` names a CA file **shipped in the pinned checkout or archive** (repo-relative, or
an absolute path inside it). `guest-run.sh` downloads nothing at run time. With it, every
psql/pg_dump connection uses `sslmode=verify-full` with `PGSSLROOTCERT=<that file>`, and a
weaker `sslmode` in a URL cannot downgrade it. The DB host name in the URL must match the
server certificate. The repo does **not** ship Supabase's CA today: download it from the
Supabase dashboard (Database settings → SSL), review it, commit it, and pin that commit.

**Without `PB_PG_CA` the connection uses `sslmode=require`: encrypted, but the server
certificate is not checked.** `guest-run.sh` prints a `WARNING:` line saying so. The host,
hypervisor or anything on the NAT path could then impersonate Supabase, relay the login, and
read both databases' credentials and every row of the dump (a MITM). SEV-SNP memory
encryption does not help with data read off the wire. Storage traffic uses Node `fetch`,
which always checks certificates.

## What gets created (`RUN_ID` = r)

| Resource | Name | Notes |
| --- | --- | --- |
| Service account | `pb-sevcopy-r` | **No project roles.** Its only grants are `secretAccessor` and `secretVersionManager` on the one secret (the guest destroys the version after reading it) |
| Secret | `pb-sevcopy-r-env` | Automatic replication, labelled |
| Cloud Router / NAT | `pb-sevcopy-r-router` / `-nat` | `us-central1`, `default` network, **all subnet ranges** (see Not protected) |
| Firewall | `pb-sevcopy-r-allow-iap-ssh` | ALLOW tcp:22 from `35.235.240.0/20` (IAP), priority 900 |
| Firewall | `pb-sevcopy-r-deny-ingress` | DENY all from `0.0.0.0/0`, priority 1000. This overrides `default-allow-ssh/rdp/icmp` (65534) for this tag |
| VM + boot disk | `pb-sevcopy-r` | `n2d-standard-4`, `SEV_SNP`, AMD Milan, TERMINATE on maintenance, Shielded VM (secure boot, vTPM, integrity), 200 GB pd-balanced, no external IP, OS Login, project SSH keys blocked, interactive serial console off, max run duration 4h then DELETE |

Labels `purpose=enclave-copy,temporary=true,run=r` are set on the VM, boot disk and secret.
Service accounts, routers, NATs and firewall rules don't support labels; their names carry the run.

## Threat model

### Protected

These hold **only if the host behaves honestly about SEV-SNP**. There is no attestation
gate: a malicious host could boot this VM without SEV-SNP and the guest would still fetch
the secret and run. Under that condition:

- **Guest memory from the host/hypervisor.** SEV-SNP encrypts guest RAM with a per-VM key
  held by the AMD secure processor, with integrity protection against remapping and replay.
  The hypervisor, the host OS and Google's host-side tooling see ciphertext. The env file
  sits in `/dev/shm` (tmpfs, so guest RAM) from the fetch until `guest-env.mjs exec` reads
  and removes it. It is never sourced by a shell.
  **This does not cover the disk:** the dump chunks and objects staged in `/var/tmp/pbstage`
  are plaintext on the boot disk (see Not protected).
- **Secret spread inside the guest.** Only the bench process and its children hold the
  copy variables: `guest-env.mjs` passes the bench the allowlisted keys plus
  `PATH`/`HOME`/locale/`PB_PG_CA`, and the runner gives psql/pg_dump/zstd a minimal
  environment (PATH, HOME, locale, and the PG\* values for that one connection). Bash,
  `tee`, `openssl` and `grep` never see them. Unknown keys and
  `PORTABASE_FANOUT_PRIVATE_LOG` / `PORTABASE_LOCKER*` (plaintext log or locker on disk)
  are refused. Core dumps are off (`ulimit -c 0`).
- **One read of the secret.** The guest destroys the secret version right after reading it.
  If that fails it prints a `WARNING:` and the version stays readable until `teardown.sh`
  deletes the secret.
- **Ingress.** There is no external IP. Ingress is IAP SSH only, and everything else is
  denied at priority 1000 (a project rule below 1000 that targets all instances would still
  win). Egress is **not** restricted (see Not protected).
- **Logs.** The full bench output is encrypted (`openssl enc -aes-256-cbc -pbkdf2`) with a
  random key that lives only in `/dev/shm`, and the script shreds the key at the end. So the
  full log is **not kept** in readable form. `run.log.enc` proves nothing (without the key it
  can't be told apart from random bytes). Only `/var/lib/pbcopy/summary.txt` stays readable.
  It is built by a strict whole-line allowlist (phase timings, total, the `routine_fixup`
  counts, the `rows` totals and mismatch count, and `result match|fail(<code>)`). Table
  names (`row_mismatch` lines), errors and URLs never reach it. The bench's own redactor
  also runs on every line.
- **Code.** The commit is pinned by full SHA. A `git fetch` checkout is checked against it.
  For `GIT_ARCHIVE`, the extracted files are hashed into a git tree (fresh repo outside the
  work tree, `add -A --force`, `write-tree`) and must equal `EXPECTED_TREE`, which the
  operator gets from `git rev-parse <sha>^{tree}`. Archives containing a `.git` entry are
  refused. (The archive's embedded commit id is also compared, but that is only a header
  comment and proves nothing alone.) Dependencies are installed at image build time
  (`build-image.sh`: `npm ci --ignore-scripts --omit=dev`, no install scripts) and linked in
  only if the checkout's `package-lock.json` has the sha256 recorded in the image.

### Not protected (be honest about these)

- **Secret release is not attestation-gated.** Attestation-gated key release is **not
  implemented** on this path. The secret can be read by anyone who can act as
  `pb-sevcopy-<RUN_ID>`: holders of `iam.serviceAccountUser`/`TokenCreator`, anyone who can
  create a VM with it, and **project Owners/Editors**, who can `actAs` the SA and
  `setMetadata` on the VM (for example, add a startup script or an SSH key) to run code as it.
  Project Owners and Secret Manager admins can also read the secret directly. No remote
  party verifies an SEV-SNP attestation report first. That needs Confidential Space + WIF
  (see `../`) and is **pending** for this path.
- **No attestation is verified remotely.** `guest-run.sh` prints `dmesg` SEV lines and whether
  `/dev/sev-guest` exists. That is evidence the guest *believes* it runs under SEV-SNP. It is
  not a signed report checked by anyone, and a malicious host could fake the console output.
- **Operator root inside the guest.** Anyone with OS Login / IAP SSH to the VM (and sudo) is
  root in the guest. They can read the bench's environment (`/proc/<pid>/environ`), its
  memory, the env file while it exists, and the staged data. SEV-SNP protects against the
  host, not against the guest's own users. The same applies to anyone who can get code
  running in the guest through metadata (above).
- **Disk is not guest-encrypted.** The stage dir `/var/tmp/pbstage` (streamed objects and the
  dump chunks) is **plaintext on the boot disk**, which only has Google-managed encryption
  at rest. The platform can read it under Google's normal controls, as can any snapshot or
  image taken while the disk exists. The script deletes it at the end and the disk is
  deleted by `teardown.sh` (or by the max run duration). It is removed, not wiped.
  `teardown.sh` reports (does not delete) snapshots/images whose source disk is the run
  disk, and machine images of the VM.
- **Egress is open.** There is no egress firewall: the VM can reach any internet host
  through Cloud NAT. NAT is routing, not a control. Anything that gets code running in the
  guest can send data anywhere.
- **The NAT covers the whole network in the region.** It is created with
  `--nat-all-subnet-ip-ranges` on the `default` network, so while it exists **every**
  private VM in that region's network gets internet egress, not just this one. It can also
  conflict with an existing NAT on that network (launch then fails and its trap tears down).
- **Postgres TLS without `PB_PG_CA`** is `sslmode=require`: the server certificate is not
  checked, so the host or network path can MITM it (see "Postgres TLS" above).
- **Serial console.** `serial-port-enable=FALSE` only turns off the *interactive* serial
  console. Serial port output is still recorded and, with org-level serial logging, goes to
  Cloud Logging. Kernel/OOM messages (with process names) can land there.
- **Source and target credentials are full credentials.** The copier needs real DB URLs and
  service-role keys. SEV does not limit what they can do if they leak from inside the guest.
- **IAM scope.** The SA has no project roles, but the VM uses `--scopes=cloud-platform`, and
  roles inherited from the folder/org or resources open to `allAuthenticatedUsers` would
  still apply. `secretVersionManager` on the secret also lets the guest add/enable versions
  of that one secret.
- **Leftovers.** Deleted service accounts can be undeleted for 30 days (with no grants).
  `gcloud compute ssh` adds the operator's SSH key to their OS Login profile with no
  expiry; remove it yourself.
- **Supply chain at image build time.** NodeSource, PGDG, Ubuntu apt and npm (`npm ci`
  against the lockfile, install scripts off) are trusted at `build-image.sh` time over TLS,
  with the apt keys pinned by fingerprint. `guest-run.sh` downloads and installs nothing, so
  no freshly fetched code runs next to the credentials. Package code in the image still runs
  inside the bench process.
- **Google** (the AMD SEV-SNP firmware chain, the Compute control plane, IAM, Secret Manager)
  is trusted.

## Tests

`tests/sev-copy-scripts.test.mjs` (part of `npm test`) checks the scripts statically. It
looks for `SEV_SNP`, `--no-address`, a pinned image name with no `--image-family`, a
stdin-only secret value, a teardown delete for every resource launch creates, the failure
trap and max run duration, no sourcing of the env file, no npm/apt/curl install in `guest-run.sh`, `npm ci --ignore-scripts` and pinned key fingerprints in `build-image.sh`, the
archive tree check, the `PB_PG_CA` warning, `set -euo pipefail` everywhere, no `set -x`, and
`bash -n` passing. `tests/sev-copy-guest-env.test.mjs` runs `guest-env.mjs` itself (parser,
refused keys, bench environment, secret-version destroy against a fake API) and checks the
runner's minimal psql/pg_dump environment and `verify-full` switch. Nothing in the tests
calls GCP.
