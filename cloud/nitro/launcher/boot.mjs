/**
 * Parent boot: the config the launcher stamps into EC2 user-data.
 * Contains NO job secret plaintext -- only the KMS envelope, placement,
 * and the egress allowlist hostnames derived from validated job URLs.
 * The boot script installs the Nitro tooling, fetches the parent-agent
 * bundle from S3 (SHA-256 checked against the launcher's pinned digest),
 * writes the config, and starts the agent, which does the rest.
 */

export function buildParentConfig({ config, plan, envelope, allowlistHosts, expiresAtEpochSeconds }) {
  return Object.freeze({
    v: 1,
    jobId: plan.jobId,
    region: plan.region,
    accountId: config.accountId,
    kmsKeyId: config.kmsKeyByRegion[plan.region],
    envelope,
    eif: { bucket: config.eifBucketByRegion[plan.region], key: `eif/${plan.pcr0}.eif`, pcr0: plan.pcr0 },
    agentBundle: { bucket: config.eifBucketByRegion[plan.region], key: config.agentBundle, sha256: config.agentBundleSha256 },
    enclave: { cpuCount: plan.cpuCount, memoryMiB: plan.memoryMiB, cid: 16 },
    maxRunSeconds: plan.maxRunSeconds,
    allowlistHosts: [...allowlistHosts],
    expiresAtEpochSeconds,
  });
}

export function buildUserData({ parentConfig }) {
  const configJson = JSON.stringify(parentConfig);
  return [
    '#!/bin/bash',
    'set -euo pipefail',
    'exec > >(tee -a /var/log/pb-nitro-boot.log) 2>&1',
    // Fail closed: whatever happens, this single-use parent must not linger.
    'trap "shutdown -h now" ERR',
    // nodejs22: the AWS SDK in the agent bundle needs a current Node; the plain AL2023 package is Node 18.
    'dnf install -y aws-nitro-enclaves-cli awscli-2 socat nodejs22 >/dev/null',
    'install -d -m 0700 /etc/pb-nitro /opt/pb-nitro /var/lib/pb-nitro',
    `cat > /etc/pb-nitro/parent-config.json <<'PB_CONFIG_EOF'`,
    configJson,
    'PB_CONFIG_EOF',
    'chmod 0600 /etc/pb-nitro/parent-config.json',
    // Reserve enclave CPU/memory before the agent starts the enclave.
    `sed -i "s/^cpu_count:.*/cpu_count: ${parentConfig.enclave.cpuCount}/; s/^memory_mib:.*/memory_mib: ${parentConfig.enclave.memoryMiB}/" /etc/nitro_enclaves/allocator.yaml`,
    'systemctl enable --now nitro-enclaves-allocator',
    // Parent agent bundle, hash-checked against the launcher-pinned digest.
    `aws s3api get-object --bucket ${parentConfig.agentBundle.bucket} --key ${parentConfig.agentBundle.key} /tmp/pb-nitro-parent.tgz >/dev/null`,
    `echo "${parentConfig.agentBundle.sha256}  /tmp/pb-nitro-parent.tgz" | sha256sum -c -`,
    'tar -xzf /tmp/pb-nitro-parent.tgz -C /opt/pb-nitro',
    // vsock bridges: enclave <-> parent loopback services (control 5000, tunnel 5001).
    'nohup socat VSOCK-LISTEN:5000,fork,reuseaddr TCP:127.0.0.1:5000 >/var/log/pb-nitro-vsock5000.log 2>&1 &',
    'nohup socat VSOCK-LISTEN:5001,fork,reuseaddr TCP:127.0.0.1:5001 >/var/log/pb-nitro-vsock5001.log 2>&1 &',
    'exec node /opt/pb-nitro/cloud/nitro/parent/agent.mjs --config /etc/pb-nitro/parent-config.json',
    '',
  ].join('\n');
}
