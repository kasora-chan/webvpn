import validator from 'validator';
import { createClient, clampInt } from '../lib/rdp-client.js';

function isValidHost(host) {
  if (typeof host !== 'string') return false;
  const h = host.trim();
  if (!h || h.length > 255) return false;
  return validator.isIP(h) || validator.isFQDN(h) || /^[a-zA-Z0-9._-]+$/.test(h);
}

export default function socketHandler(socket) {
  const disableBasicAuth = process.env.WEBRDP_DISABLE_BASIC_AUTH === '1';
  if (!disableBasicAuth && !socket.request.session) {
    socket.emit('401 UNAUTHORIZED');
    console.log('SOCKET: No Express Session / REJECTED');
    socket.disconnect(true);
    return;
  }

  let rdpClient = null;

  socket.on('infos', (infos = {}) => {
    if (rdpClient) {
      rdpClient.close();
      rdpClient = null;
    }

    const session = socket.request.session || {};
    const sessionRdp = session.rdp || {};

    const rawHost = typeof infos.host === 'string' && infos.host.trim() ? infos.host.trim() : sessionRdp.host;
    if (!isValidHost(rawHost)) {
      socket.emit('rdp-error', { code: 'INVALID_HOST', message: '无效的目标主机地址' });
      return;
    }

    const port = clampInt(infos.port || sessionRdp.port || 3389, 1, 65535, 3389);
    let domain = typeof infos.domain === 'string' ? infos.domain.trim() : (session.rdpdomain || '');
    let userName = typeof infos.userName === 'string' ? infos.userName.trim() : (session.username || '');
    if (!domain && userName.includes('\\')) {
      const parts = userName.split('\\');
      domain = parts[0] || '';
      userName = parts.slice(1).join('\\');
    }
    const password = typeof infos.password === 'string' ? infos.password : (session.userpassword || '');
    const allowReplay = Boolean(sessionRdp.allowreplay);

    console.log(
      `WebRDP Login: user=${userName || '(empty)'} from=${socket.handshake.address} host=${rawHost} port=${port} sessionID=${socket.request.sessionID || 'proxy'}/${socket.id} allowreplay=${allowReplay}`
    );

    socket.emit('title', `rdp://${rawHost}:${port}`);
    if (sessionRdp.header?.background) socket.emit('headerBackground', sessionRdp.header.background);
    if (sessionRdp.header?.name) socket.emit('header', sessionRdp.header.name);

    try {
      rdpClient = createClient({
        domain,
        userName,
        password,
        screen: infos.screen,
        locale: infos.locale,
        logLevel: process.env.WEBRDP_LOG_LEVEL || 'INFO'
      });

      rdpClient
        .on('connect', () => {
          socket.emit('rdp-connect');
        })
        .on('bitmap', (bitmap) => {
          socket.emit('rdp-bitmap', bitmap);
        })
        .on('close', () => {
          socket.emit('rdp-close');
        })
        .on('error', (err) => {
          socket.emit('rdp-error', {
            code: err?.code || 'RDP_ERROR',
            message: err?.message || String(err || 'RDP connection error')
          });
        })
        .connect(rawHost, port);
    } catch (err) {
      socket.emit('rdp-error', {
        code: err?.code || 'RDP_CONNECT_FAILED',
        message: err?.message || String(err)
      });
    }
  });

  socket.on('mouse', (x, y, button, isPressed) => {
    if (!rdpClient) return;
    try {
      rdpClient.sendPointerEvent(x, y, button, isPressed);
    } catch (err) {
      console.error('[WebRDP] mouse error:', err.message);
    }
  });

  socket.on('wheel', (x, y, step, isNegative, isHorizontal) => {
    if (!rdpClient) return;
    try {
      rdpClient.sendWheelEvent(x, y, step, isNegative, isHorizontal);
    } catch (err) {
      console.error('[WebRDP] wheel error:', err.message);
    }
  });

  socket.on('scancode', (code, isPressed) => {
    if (!rdpClient) return;
    try {
      rdpClient.sendKeyEventScancode(code, isPressed);
    } catch (err) {
      console.error('[WebRDP] scancode error:', err.message);
    }
  });

  socket.on('unicode', (code, isPressed) => {
    if (!rdpClient) return;
    try {
      rdpClient.sendKeyEventUnicode(code, isPressed);
    } catch (err) {
      console.error('[WebRDP] unicode error:', err.message);
    }
  });

  socket.on('disconnect', () => {
    if (!rdpClient) return;
    rdpClient.close();
    rdpClient = null;
  });
}
