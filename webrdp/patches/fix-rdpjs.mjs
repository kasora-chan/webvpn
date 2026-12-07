import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rdpRoot = path.resolve(__dirname, '..', 'node_modules', '@electerm', 'rdpjs', 'rdp');

if (!fs.existsSync(rdpRoot)) {
  console.log('[fix-rdpjs] @electerm/rdpjs not found, skipping');
  process.exit(0);
}

function patchFile(relPath, transform) {
  const fullPath = path.join(rdpRoot, relPath);
  const orig = fs.readFileSync(fullPath, 'utf8');
  const next = transform(orig);
  if (next !== orig) {
    fs.writeFileSync(fullPath, next, 'utf8');
    console.log('[fix-rdpjs] Patched', relPath);
  }
}

// 1. Clamp integer writes in core/type.js so out-of-range coordinates or lengths never crash Node with ERR_OUT_OF_RANGE.
patchFile('core/type.js', (src) => {
  if (src.includes('__webvpnClampedWrite')) return src;
  return src.replace(
    `SingleType.prototype.writeValue = function(s) {\n\tthis.writeBufferCallback.call(s.buffer, this.value, s.offset);\n\ts.offset += this._size_();\n};`,
    `SingleType.prototype.writeValue = function(s) {\n\t// __webvpnClampedWrite\n\tvar val = Number(this.value);\n\tif (!Number.isFinite(val)) val = 0;\n\tval = Math.trunc(val);\n\tif (this.nbBytes === 1) val = Math.max(0, Math.min(255, val));\n\telse if (this.nbBytes === 2) val = Math.max(0, Math.min(65535, val));\n\telse if (this.nbBytes === 4) val = Math.max(0, Math.min(4294967295, val >>> 0));\n\tthis.writeBufferCallback.call(s.buffer, val, s.offset);\n\ts.offset += this._size_();\n};`
  ).replace(
    `SingleType.prototype.writeValue = function(s) {\r\n\tthis.writeBufferCallback.call(s.buffer, this.value, s.offset);\r\n\ts.offset += this._size_();\r\n};`,
    `SingleType.prototype.writeValue = function(s) {\r\n\t// __webvpnClampedWrite\r\n\tvar val = Number(this.value);\r\n\tif (!Number.isFinite(val)) val = 0;\r\n\tval = Math.trunc(val);\r\n\tif (this.nbBytes === 1) val = Math.max(0, Math.min(255, val));\r\n\telse if (this.nbBytes === 2) val = Math.max(0, Math.min(65535, val));\r\n\telse if (this.nbBytes === 4) val = Math.max(0, Math.min(4294967295, val >>> 0));\r\n\tthis.writeBufferCallback.call(s.buffer, val, s.offset);\r\n\ts.offset += this._size_();\r\n};`
  );
});

// 2. Clamp pointer/wheel/key/screen fields in protocol/rdp.js
patchFile('protocol/rdp.js', (src) => {
  if (src.includes('__webvpnClampU16')) return src;
  const helper = `function __webvpnClampU16(v) {\n    var n = Math.round(Number(v));\n    if (!Number.isFinite(n)) return 0;\n    return Math.max(0, Math.min(65535, n));\n}\n\n`;
  let out = helper + src;
  out = out.replace(
    'event.obj.xPos.value = x;\n    event.obj.yPos.value = y;',
    'event.obj.xPos.value = __webvpnClampU16(x);\n    event.obj.yPos.value = __webvpnClampU16(y);'
  );
  out = out.replace(
    'event.obj.xPos.value = x;\r\n    event.obj.yPos.value = y;',
    'event.obj.xPos.value = __webvpnClampU16(x);\r\n    event.obj.yPos.value = __webvpnClampU16(y);'
  );
  out = out.replace(
    'event.obj.keyCode.value = code;',
    'event.obj.keyCode.value = __webvpnClampU16(code);'
  );
  out = out.replace(
    'event.obj.unicode.value = code;',
    'event.obj.unicode.value = __webvpnClampU16(code);'
  );
  out = out.replace(
    'this.mcs.clientCoreData.obj.desktopWidth.value = config.screen.width;\n        this.mcs.clientCoreData.obj.desktopHeight.value = config.screen.height;',
    'this.mcs.clientCoreData.obj.desktopWidth.value = Math.max(320, Math.min(4096, __webvpnClampU16(config.screen.width)));\n        this.mcs.clientCoreData.obj.desktopHeight.value = Math.max(240, Math.min(4096, __webvpnClampU16(config.screen.height)));'
  );
  return out;
});

// 3. Fix sec.js length guards, Node 17+ RC4 fallback, and premature connect emit during licensing.
patchFile('protocol/pdu/sec.js', (src) => {
  let out = src;
  out = out.replace(/return self\.domain\.size\(\) - 2;/g, 'return Math.max(0, self.domain.size() - 2);');
  out = out.replace(/return self\.userName\.size\(\) - 2;/g, 'return Math.max(0, self.userName.size() - 2);');
  out = out.replace(/return self\.password\.size\(\) - 2;/g, 'return Math.max(0, self.password.size() - 2);');
  out = out.replace(/return self\.alternateShell\.size\(\) - 2;/g, 'return Math.max(0, self.alternateShell.size() - 2);');
  out = out.replace(/return self\.workingDir\.size\(\) - 2;/g, 'return Math.max(0, self.workingDir.size() - 2);');
  if (!out.includes('__webvpnCreateRC4')) {
    const rc4Helper = `function __webvpnCreateRC4(key) {\n\ttry {\n\t\tvar c = crypto.createCipheriv('rc4', key, '');\n\t\treturn { update: function(x) { return c.update(x); } };\n\t} catch (e) {\n\t\tvar RC4 = require('../../security/rc4');\n\t\tvar r = new RC4(key.toString('binary'));\n\t\treturn { update: function(x) { return Buffer.from(r.encrypt(x.toString('binary')), 'hex'); } };\n\t}\n}\n\n`;
    out = out.replace('function reverse(buffer) {', rc4Helper + 'function reverse(buffer) {');
    out = out.replace(
      "crypto.createDecipheriv('rc4', this.licenseKey, '').update(serverEncryptedChallenge)",
      '__webvpnCreateRC4(this.licenseKey).update(serverEncryptedChallenge)'
    );
    out = out.replace(
      "crypto.createCipheriv('rc4', this.licenseKey, '').update(hwid)",
      '__webvpnCreateRC4(this.licenseKey).update(hwid)'
    );
  }
  out = out.replace(
    "    var self = this;\n    this.emit('connect', this.gccClient.core);\n    this.transport.once('global', function (s) {",
    "    var self = this;\n    this.transport.once('global', function (s) {"
  );
  return out;
});

// 4. Fix nla.js undefined strings, close() typo, and general SPKI pubkey extraction.
patchFile('protocol/nla.js', (src) => {
  let out = src;
  out = out.replace(
    'ntlm.domain = domain;\n    ntlm.completedFunc = nlaCompletedFunc;\n    ntlm.user = user;\n    ntlm.password = password;',
    "ntlm.domain = domain || '';\n    ntlm.completedFunc = nlaCompletedFunc;\n    ntlm.user = user || '';\n    ntlm.password = password || '';"
  );
  out = out.replace(
    "console.log('RDP man-in-the-middle detected.'); close(); return;",
    "console.log('RDP man-in-the-middle detected.'); this.close(); return;"
  );
  if (!out.includes('__webvpnExtractSpkiKey')) {
    const spkiFn = `function __webvpnExtractSpkiKey(spki) {\n    try {\n        const der = asn1.fromDer(spki.toString('binary'));\n        if (der && der.value && der.value[1] && typeof der.value[1].value === 'string') {\n            const raw = Buffer.from(der.value[1].value, 'binary');\n            return raw.length > 1 && raw[0] === 0 ? raw.slice(1) : raw;\n        }\n    } catch (e) {}\n    return spki.slice(24);\n}\n`;
    out = out.replace('function NLA(', spkiFn + '\nfunction NLA(');
    out = out.replace(
      'const challenge = create_ts_authenticate(client_challenge, self.security_interface.gss_wrapex(peer_cert.pubkey.slice(24)));\n            this.ntlm.publicKeyDer = peer_cert.pubkey.slice(24);',
      'const rawPubKey = __webvpnExtractSpkiKey(peer_cert.pubkey);\n            const challenge = create_ts_authenticate(client_challenge, self.security_interface.gss_wrapex(rawPubKey));\n            this.ntlm.publicKeyDer = rawPubKey;'
    );
  }
  return out;
});

// 5. Guard BufferLayer socket writes when socket already destroyed/closed.
patchFile('core/layer.js', (src) => {
  if (src.includes('__webvpnSafeWrite')) return src;
  return src.replace(
    'BufferLayer.prototype.send = function(data) {\n\tvar s = new type.Stream(data.size());\n\tdata.write(s);\n\tif(this.secureSocket) {\n\t\tthis.secureSocket.write(s.buffer);\n\t}\n\telse {\n\t\tthis.socket.write(s.buffer);\n\t}\n};',
    'BufferLayer.prototype.send = function(data) {\n\t// __webvpnSafeWrite\n\tvar s = new type.Stream(data.size());\n\tdata.write(s);\n\tif(this.secureSocket && !this.secureSocket.destroyed) {\n\t\tthis.secureSocket.write(s.buffer);\n\t}\n\telse if (!this.socket.destroyed) {\n\t\tthis.socket.write(s.buffer);\n\t}\n};'
  );
});
