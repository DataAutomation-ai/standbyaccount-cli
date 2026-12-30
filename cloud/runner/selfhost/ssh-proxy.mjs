// ProxyCommand for ssh inside the enclave: stdin/stdout to <address>:22 through the parent's allowlisted tunnel, the enclave's only way out.
import { openTunnel } from '../../nitro/lib/tunnel.mjs';

const [address, bridgePort] = process.argv.slice(2);
try {
  const socket = await openTunnel({ bridgePort: Number(bridgePort), host: address, port: 22 });
  process.stdin.pipe(socket);
  socket.pipe(process.stdout);
  socket.once('close', () => process.exit(0));
  socket.once('error', () => process.exit(1));
} catch { process.exit(1); }
