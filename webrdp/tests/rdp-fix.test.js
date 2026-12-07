import { describe, it, expect } from 'vitest';
import { createRequire } from 'node:module';
import { createClient, clampInt } from '../lib/rdp-client.js';

const require = createRequire(import.meta.url);
const rdp = require('@electerm/rdpjs');

describe('WebRDP out-of-range uint16 fix', () => {
  it('clamps out-of-range integers safely', () => {
    expect(clampInt(-1, 0, 65535, 0)).toBe(0);
    expect(clampInt(70000, 0, 65535, 0)).toBe(65535);
    expect(clampInt(Number.NaN, 0, 65535, 42)).toBe(42);
    expect(clampInt(123.6, 0, 65535, 0)).toBe(124);
  });

  it('does not throw RangeError when pointer/wheel/key receive -1', () => {
    const raw = rdp.createClient({});
    raw.connected = true;
    raw.global.shareId = 1;
    raw.mcs.userId = 1004;
    let packets = 0;
    raw.sec.transport.transport = {
      send: (comp) => {
        const s = new (require('@electerm/rdpjs/rdp/core').type.Stream)(comp.size());
        comp.write(s);
        packets++;
      }
    };

    expect(() => raw.sendPointerEvent(-1, -1, 0, false)).not.toThrow();
    expect(() => raw.sendWheelEvent(-10, 70000, -1, false, false)).not.toThrow();
    expect(() => raw.sendKeyEventScancode(-1, true)).not.toThrow();
    expect(packets).toBe(3);

    const wrapped = createClient({ screen: { width: -1, height: -1 } });
    expect(() => wrapped.sendPointerEvent(-1, -1, -1, false)).not.toThrow();
    expect(() => wrapped.sendWheelEvent(-5, -5, -1, true, false)).not.toThrow();
    expect(() => wrapped.sendKeyEventScancode(-1, true)).not.toThrow();
    wrapped.close();
  });
});
