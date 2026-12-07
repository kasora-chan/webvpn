import rdp from '@electerm/rdpjs';

export function clampInt(val, min, max, fallback = min) {
  const n = Math.round(Number(val));
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, n));
}

export function createClient(opts = {}) {
  const screen = {
    width: clampInt(opts.screen?.width, 320, 4096, 1280),
    height: clampInt(opts.screen?.height, 240, 4096, 800)
  };

  const rdpClient = rdp.createClient({
    domain: typeof opts.domain === 'string' ? opts.domain : '',
    userName: typeof opts.userName === 'string' ? opts.userName : '',
    password: typeof opts.password === 'string' ? opts.password : '',
    enablePerf: false,
    autoLogin: true,
    decompress: false,
    screen,
    locale: opts.locale || 'en',
    logLevel: opts.logLevel || 'INFO'
  });

  // Ensure unexpected socket errors during connect or teardown never crash Node.
  if (rdpClient?.bufferLayer?.socket) {
    rdpClient.bufferLayer.socket.on('error', (err) => {
      rdpClient.emit('error', err);
    });
  }

  return {
    connect(host, port) {
      const safePort = clampInt(port, 1, 65535, 3389);
      rdpClient.connect(host, safePort);
      return this;
    },
    on(event, handler) {
      rdpClient.on(event, handler);
      return this;
    },
    sendPointerEvent(x, y, button, isPressed) {
      const safeX = clampInt(x, 0, 65535, 0);
      const safeY = clampInt(y, 0, 65535, 0);
      const safeButton = clampInt(button, 0, 3, 0);
      rdpClient.sendPointerEvent(safeX, safeY, safeButton, Boolean(isPressed));
    },
    sendWheelEvent(x, y, step, isNegative, isHorizontal) {
      const safeX = clampInt(x, 0, 65535, 0);
      const safeY = clampInt(y, 0, 65535, 0);
      const safeStep = clampInt(step, 0, 511, 0);
      rdpClient.sendWheelEvent(safeX, safeY, safeStep, Boolean(isNegative), Boolean(isHorizontal));
    },
    sendKeyEventScancode(code, isPressed) {
      const safeCode = clampInt(code, 0, 65535, 0);
      if (safeCode === 0) return;
      rdpClient.sendKeyEventScancode(safeCode, Boolean(isPressed));
    },
    sendKeyEventUnicode(code, isPressed) {
      const safeCode = clampInt(code, 0, 65535, 0);
      if (safeCode === 0) return;
      rdpClient.sendKeyEventUnicode(safeCode, Boolean(isPressed));
    },
    close() {
      try {
        rdpClient.close();
      } catch {
        // ignore close errors
      }
      try {
        if (rdpClient?.bufferLayer?.socket && !rdpClient.bufferLayer.socket.destroyed) {
          rdpClient.bufferLayer.socket.destroy();
        }
      } catch {
        // ignore destroy errors
      }
    }
  };
}
