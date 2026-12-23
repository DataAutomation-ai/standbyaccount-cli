/**
 * Control channel framing: u32 big-endian length + one JSON object.
 * Carries only small, typed messages between supervisor and parent agent:
 * job envelope ciphertext, short-lived role credentials, progress lines
 * (ids/codes/numbers), and lifecycle signals. Never bulk copy data --
 * that flows over the CONNECT tunnel. Hard-capped so a hostile or buggy
 * peer cannot inflate memory.
 */

export const MAX_CONTROL_FRAME_BYTES = 256 * 1024;

const fail = code => Object.assign(new Error(code), { code });

export const CONTROL_TYPES = Object.freeze(new Set([
  'hello', 'job-envelope', 'job-envelope-request',
  'role-credentials', 'role-credentials-request',
  'progress', 'finished', 'failed', 'terminate', 'error',
]));

export function encodeControlFrame(message) {
  if (!message || typeof message !== 'object' || !CONTROL_TYPES.has(message.type)) throw fail('bad_control_type');
  const body = Buffer.from(JSON.stringify(message), 'utf8');
  if (body.length > MAX_CONTROL_FRAME_BYTES) throw fail('control_frame_too_large');
  const frame = Buffer.alloc(4 + body.length);
  frame.writeUInt32BE(body.length, 0);
  body.copy(frame, 4);
  return frame;
}

/** Streaming decoder: feed chunks, get back complete message objects. */
export function createControlDecoder({ maxFrameBytes = MAX_CONTROL_FRAME_BYTES } = {}) {
  let buffered = Buffer.alloc(0);
  return chunk => {
    buffered = Buffer.concat([buffered, chunk]);
    const messages = [];
    for (;;) {
      if (buffered.length < 4) return messages;
      const length = buffered.readUInt32BE(0);
      if (length === 0 || length > maxFrameBytes) throw fail('bad_control_frame_length');
      if (buffered.length < 4 + length) return messages;
      const body = buffered.subarray(4, 4 + length).toString('utf8');
      buffered = Buffer.from(buffered.subarray(4 + length));
      let message;
      try { message = JSON.parse(body); } catch { throw fail('bad_control_json'); }
      if (!message || typeof message !== 'object' || !CONTROL_TYPES.has(message.type)) throw fail('bad_control_type');
      messages.push(message);
    }
  };
}

/** Attach a decoder to a socket; handler receives each message in order. */
export function onControlMessages(socket, handler, onProtocolError = () => {}) {
  const decode = createControlDecoder();
  socket.on('data', chunk => {
    let messages;
    try { messages = decode(chunk); } catch (error) { onProtocolError(error); socket.destroy(); return; }
    for (const message of messages) handler(message);
  });
}

export const sendControl = (socket, message) => socket.write(encodeControlFrame(message));
