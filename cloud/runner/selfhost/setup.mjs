/**
 * What the new server runs once, as root, at first boot (cloud-init user data; the same script on AWS, Hetzner and DigitalOcean).
 *
 * The runner's login can do five fixed things (say if ready, say how much disk is free, install Edge Functions, list their hashes, close itself) and reach two ports on
 * the server itself: Supabase's database and API. It has no shell, no root and no Docker access. Nothing but SSH is reachable from outside:
 * the cloud firewall allows port 22 only, because Docker publishes its ports past a firewall on the server.
 *
 * The limits sit on the login itself (ForceCommand, PermitOpen), so they hold for the first copy's own key and equally for the 60-second key
 * the customer's AWS sync role lets a later sync use. After the first copy its own key is deleted ("drop-login").
 *
 * The server's own SSH identity is made by the runner and delivered here, so the runner knows exactly which server it is talking to. Containers
 * are blocked from the cloud metadata address, where this script (and that identity) could otherwise be read.
 */
import { tunnelHost } from './tunnel-host.mjs';

export const SUPABASE_RELEASE = 'self-hosted/v0.8.7';
export const SETUP_SHA256 = '7db46e0fee748025f81d4c19250df9613d456076aca8cd0cea2ca840215ab2df';
export const TUNNEL_DB_PORT = 15432;
export const TUNNEL_API_PORT = 18000;

const fail = code => { throw Object.assign(new Error(code), { code }); };
const PUB_RE = /^ssh-ed25519 [A-Za-z0-9+/=]{60,100}$/;

export function serverSetupScript({ ref, loginPublicKey, hostPrivateKey, hostPublicKey }) {
  if (!/^[a-z]{20}$/.test(ref || '') || !PUB_RE.test(loginPublicKey || '') || !PUB_RE.test(hostPublicKey || '')) fail('selfhost_setup_invalid');
  if (!/^-----BEGIN OPENSSH PRIVATE KEY-----\n[A-Za-z0-9+/=\n]+-----END OPENSSH PRIVATE KEY-----\n$/.test(hostPrivateKey || '')) fail('selfhost_setup_invalid');
  return `#!/bin/bash
set -eu
export HOME=/root DEBIAN_FRONTEND=noninteractive
umask 077
cat > /etc/ssh/ssh_host_ed25519_key <<'KEY'
${hostPrivateKey}KEY
echo '${hostPublicKey}' > /etc/ssh/ssh_host_ed25519_key.pub
rm -f /etc/ssh/ssh_host_rsa_key* /etc/ssh/ssh_host_ecdsa_key*
umask 022
useradd --create-home --shell /bin/bash standby
cat > /usr/local/bin/standby-runner <<'CMD'
#!/bin/bash
# The only commands the StandbyAccount.com runner can give this server.
set -eu
F=/opt/supabase-project/volumes/functions
case "\${SSH_ORIGINAL_COMMAND:-status}" in
  status) if [ -f /home/standby/ready ]; then cat /home/standby/ready; elif [ -f /home/standby/failed ]; then echo FAILED; else echo WAIT; fi ;;
  space) df -B1 --output=avail /opt | tail -n 1 ;;
  functions-put) tar -x --no-same-owner --no-same-permissions -C "$F" && touch /home/standby/functions-changed && echo OK ;;
  functions-hash) cd "$F" && find . -type f ! -path './main/*' ! -path './hello/*' -print0 | sort -z | xargs -0 -r sha256sum ;;
  drop-login) touch /home/standby/drop-login && echo OK ;;
  close) touch /home/standby/close && echo OK ;;
  *) echo REFUSED; exit 1 ;;
esac
CMD
chmod 755 /usr/local/bin/standby-runner
install -d -m 755 /etc/ssh/standby
echo 'restrict,port-forwarding,permitopen="127.0.0.1:5432",permitopen="127.0.0.1:8000",command="/usr/local/bin/standby-runner" ${loginPublicKey}' > /etc/ssh/standby/standby
chmod 644 /etc/ssh/standby/standby
cat > /etc/ssh/sshd_config.d/00-standby.conf <<'CONF'
PasswordAuthentication no
KbdInteractiveAuthentication no
Match User standby
  AuthorizedKeysFile /etc/ssh/standby/standby
  ForceCommand /usr/local/bin/standby-runner
  AllowTcpForwarding local
  PermitOpen 127.0.0.1:5432 127.0.0.1:8000
  PermitTTY no
  PermitTunnel no
  X11Forwarding no
  AllowAgentForwarding no
  AllowStreamLocalForwarding no
CONF
systemctl restart ssh
trap 'touch /home/standby/failed' ERR
cd /opt
curl -fsSL --retry 5 https://raw.githubusercontent.com/supabase/supabase/${SUPABASE_RELEASE}/docker/setup.sh -o setup.sh
echo '${SETUP_SHA256}  setup.sh' | sha256sum -c -
sh setup.sh -y --ref ${SUPABASE_RELEASE}
cat > /etc/systemd/system/standby-metadata-block.service <<'UNIT'
[Unit]
After=docker.service
PartOf=docker.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/iptables -I DOCKER-USER -d 169.254.169.254 -j DROP
[Install]
WantedBy=docker.service
UNIT
cat > /etc/systemd/system/standby-functions.path <<'UNIT'
[Path]
PathChanged=/home/standby/functions-changed
[Install]
WantedBy=multi-user.target
UNIT
cat > /etc/systemd/system/standby-functions.service <<'UNIT'
[Service]
Type=oneshot
WorkingDirectory=/opt/supabase-project
ExecStart=/bin/sh run.sh restart functions
UNIT
cat > /etc/systemd/system/standby-drop-login.path <<'UNIT'
[Path]
PathExists=/home/standby/drop-login
[Install]
WantedBy=multi-user.target
UNIT
cat > /etc/systemd/system/standby-drop-login.service <<'UNIT'
[Service]
Type=oneshot
ExecStart=/bin/rm -f /etc/ssh/standby/standby /home/standby/drop-login
UNIT
cat > /etc/systemd/system/standby-close.path <<'UNIT'
[Path]
PathExists=/home/standby/close
[Install]
WantedBy=multi-user.target
UNIT
cat > /etc/systemd/system/standby-close.service <<'UNIT'
[Service]
Type=oneshot
ExecStart=/bin/sh -c 'rm -f /etc/ssh/standby/standby /home/standby/ready /home/standby/close; pkill -u standby || true'
UNIT
systemctl daemon-reload
systemctl enable --now standby-metadata-block.service standby-functions.path standby-drop-login.path standby-close.path
cd supabase-project
sed -i 's/^POOLER_TENANT_ID=.*/POOLER_TENANT_ID=${ref}/; s/^FUNCTIONS_VERIFY_JWT=.*/FUNCTIONS_VERIFY_JWT=true/' .env
sh run.sh start
chown -R standby volumes/functions
umask 077
{ echo READY; grep -E '^(POSTGRES_PASSWORD|SUPABASE_SECRET_KEY)=' .env; } > /home/standby/ready.new
chown standby /home/standby/ready.new
mv /home/standby/ready.new /home/standby/ready
`;
}

/** The answer to "status": null while waiting; the two secrets when ready. A failed install stops the run. */
export function parseStatus(text) {
  const lines = String(text || '').split('\n').map(l => l.trim());
  if (lines[0] === 'FAILED') fail('selfhost_install_failed');
  if (lines[0] !== 'READY') return null;
  const get = k => lines.find(l => l.startsWith(`${k}=`))?.slice(k.length + 1) || '';
  const password = get('POSTGRES_PASSWORD'), secretKey = get('SUPABASE_SECRET_KEY');
  if (!/^[A-Za-z0-9_-]{16,128}$/.test(password) || !/^sb_secret_[A-Za-z0-9_-]{16,128}$/.test(secretKey)) fail('selfhost_answer_invalid');
  return { password, secretKey };
}

export function selfHostEndpoint({ ref, password, secretKey }) {
  return {
    dbUrl: `postgresql://postgres.${ref}:${encodeURIComponent(password)}@${tunnelHost(ref)}:${TUNNEL_DB_PORT}/postgres`,
    supabaseUrl: `http://${tunnelHost(ref)}:${TUNNEL_API_PORT}/`, serviceRoleKey: secretKey, ref,
  };
}
