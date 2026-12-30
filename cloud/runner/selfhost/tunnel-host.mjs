/** Our own name for "through the tunnel to a self-hosted server": `.internal` can never leave the enclave (the parent refuses it). */
export const tunnelHost = ref => `${ref}.selfhost.internal`;
export const isTunnelHost = host => /^[a-z]{20}\.selfhost\.internal$/.test(host || '');
