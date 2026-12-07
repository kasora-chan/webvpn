/*
 * Copyright (c) 2015 Sylvain Peyrefitte
 *
 * This file is part of mstsc.js.
 *
 * mstsc.js is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 */

import { $, locale } from './mstsc.js';
import { scancode } from './keyboard.js';
import { createCanvas } from './canvas.js';

function mouseButtonMap(button) {
  switch (button) {
    case 0:
      return 1;
    case 2:
      return 2;
    case 1:
      return 3;
    default:
      return 0;
  }
}

function getCanvasCoords(canvas, e) {
  const rect = canvas.getBoundingClientRect();
  const scaleX = rect.width > 0 ? canvas.width / rect.width : 1;
  const scaleY = rect.height > 0 ? canvas.height / rect.height : 1;
  const rawX = Math.round((e.clientX - rect.left) * scaleX);
  const rawY = Math.round((e.clientY - rect.top) * scaleY);
  const maxX = Math.max(0, (canvas.width || 1) - 1);
  const maxY = Math.max(0, (canvas.height || 1) - 1);
  return {
    x: Math.max(0, Math.min(maxX, Number.isFinite(rawX) ? rawX : 0)),
    y: Math.max(0, Math.min(maxY, Number.isFinite(rawY) ? rawY : 0))
  };
}

function isEditableElement(el) {
  if (!el) return false;
  const tag = (el.tagName || '').toUpperCase();
  return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || el.isContentEditable;
}

class Client {
  constructor(canvas) {
    this.canvas = canvas;
    this.render = createCanvas(this.canvas);
    this.socket = null;
    this.activeSession = false;
    this.install();
  }

  install() {
    const self = this;

    this.canvas.addEventListener('mousemove', (e) => {
      if (!self.socket || !self.activeSession) return;
      const pt = getCanvasCoords(self.canvas, e);
      self.socket.emit('mouse', pt.x, pt.y, 0, false);
      e.preventDefault();
      return false;
    });

    this.canvas.addEventListener('mousedown', (e) => {
      if (!self.socket || !self.activeSession) return;
      const pt = getCanvasCoords(self.canvas, e);
      self.socket.emit('mouse', pt.x, pt.y, mouseButtonMap(e.button), true);
      e.preventDefault();
      return false;
    });

    this.canvas.addEventListener('mouseup', (e) => {
      if (!self.socket || !self.activeSession) return;
      const pt = getCanvasCoords(self.canvas, e);
      self.socket.emit('mouse', pt.x, pt.y, mouseButtonMap(e.button), false);
      e.preventDefault();
      return false;
    });

    this.canvas.addEventListener('contextmenu', (e) => {
      e.preventDefault();
      return false;
    });

    this.canvas.addEventListener('wheel', (e) => {
      if (!self.socket || !self.activeSession) return;
      const isHorizontal = Math.abs(e.deltaX) > Math.abs(e.deltaY);
      const delta = isHorizontal ? e.deltaX : e.deltaY;
      const step = Math.max(0, Math.min(511, Math.round(Math.abs(delta) * 15 / 8)));
      const pt = getCanvasCoords(self.canvas, e);
      self.socket.emit('wheel', pt.x, pt.y, step, delta > 0, isHorizontal);
      e.preventDefault();
      return false;
    }, { passive: false });

    window.addEventListener('keydown', (e) => {
      if (!self.socket || !self.activeSession || isEditableElement(e.target)) return;
      const code = scancode(e);
      if (typeof code === 'number' && code > 0) {
        self.socket.emit('scancode', code, true);
      }
      e.preventDefault();
      return false;
    });

    window.addEventListener('keyup', (e) => {
      if (!self.socket || !self.activeSession || isEditableElement(e.target)) return;
      const code = scancode(e);
      if (typeof code === 'number' && code > 0) {
        self.socket.emit('scancode', code, false);
      }
      e.preventDefault();
      return false;
    });

    return this;
  }

  disconnect() {
    this.activeSession = false;
    if (this.socket) {
      try {
        this.socket.disconnect();
      } catch {
        // ignore
      }
      this.socket = null;
    }
  }

  connect(optsOrNext, maybeNext) {
    let opts = {};
    let next = () => {};
    if (typeof optsOrNext === 'function') {
      next = optsOrNext;
    } else {
      opts = optsOrNext || {};
      if (typeof maybeNext === 'function') next = maybeNext;
    }

    this.disconnect();
    const self = this;

    this.socket = io(window.location.origin, {
      path: opts.socketPath || '/rdp/socket.io',
      transports: ['websocket', 'polling']
    })
      .on('rdp-connect', () => {
        self.activeSession = true;
        if (typeof opts.onConnect === 'function') opts.onConnect();
      })
      .on('rdp-bitmap', (bitmap) => {
        self.render.update(bitmap);
      })
      .on('title', (title) => {
        document.title = title || 'WebRDP';
        const badge = document.getElementById('rdpTitle');
        if (badge) badge.textContent = title;
      })
      .on('headerBackground', (data) => {
        const hdr = document.getElementById('header');
        if (hdr) hdr.style.backgroundColor = data;
      })
      .on('header', (data) => {
        const hdr = document.getElementById('header');
        if (hdr) hdr.textContent = data;
      })
      .on('rdp-close', () => {
        self.activeSession = false;
        next(null);
      })
      .on('rdp-error', (err) => {
        self.activeSession = false;
        next(err || { code: 'RDP_ERROR', message: 'RDP error' });
      })
      .on('connect_error', (err) => {
        self.activeSession = false;
        next(err || { code: 'SOCKET_ERROR', message: 'Socket connection failed' });
      });

    this.socket.emit('infos', {
      host: opts.host || '',
      port: opts.port || 3389,
      domain: opts.domain || '',
      userName: opts.userName || '',
      password: opts.password || '',
      screen: {
        width: Math.max(320, Math.min(4096, this.canvas.width || 1280)),
        height: Math.max(240, Math.min(4096, this.canvas.height || 800))
      },
      locale: locale()
    });
  }
}

export function createClient(canvas) {
  return new Client(canvas);
}

window.WebRDP = { $, createClient };
