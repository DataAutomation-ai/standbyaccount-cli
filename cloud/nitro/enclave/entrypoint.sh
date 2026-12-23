#!/bin/sh
# Enclave entrypoint: bring up loopback, point name resolution at our DNS
# alias responder, raise the vsock bridges to the parent, then run the
# supervisor. Parent CID is 3; this enclave's CID is set at run-enclave.
set -eu

# A Nitro Enclave boots with no interface up, not even loopback. Everything
# here (DNS alias responder, forwarders, vsock bridges) lives on 127.0.0.0/8.
ip link set dev lo up

# The enclave has no network: every name resolves through the DNS alias
# responder (cloud/nitro/enclave/network.mjs). Written at boot because a
# resolv.conf written during `docker build` is not part of the image.
# In the enclave root filesystem the path can be a dangling link, so replace it.
mkdir -p /etc
rm -f /etc/resolv.conf
printf 'nameserver 127.0.0.1\noptions ndots:0 timeout:2 attempts:5\n' > /etc/resolv.conf

# Control (5000) and tunnel (5001): enclave loopback <-> parent vsock.
socat TCP-LISTEN:5000,fork,reuseaddr,bind=127.0.0.1 VSOCK-CONNECT:3:5000 &
socat TCP-LISTEN:5001,fork,reuseaddr,bind=127.0.0.1 VSOCK-CONNECT:3:5001 &

# Give the bridges a moment to bind before the supervisor dials them.
sleep 1

exec node /app/cloud/nitro/enclave/supervisor.mjs
