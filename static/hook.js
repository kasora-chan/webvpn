(function() {
  if (window.__wpHooked) return;
  window.__wpHooked = true;

  const curScript = document.currentScript || document.querySelector('script[data-target]');
  const initTarget = (curScript && curScript.getAttribute('data-target')) || '';
  let targetURLObj;
  try {
    targetURLObj = new URL(initTarget || location.pathname.slice(1));
  } catch (e) {
    return;
  }

  const proxyOrigin = location.origin;

  function normalizeScheme(raw) {
    if (/^https:\/[^/]/i.test(raw)) return 'https://' + raw.slice(7);
    if (/^http:\/[^/]/i.test(raw)) return 'http://' + raw.slice(6);
    return raw;
  }

  function unwrapURL(u) {
    try {
      const parsed = new URL(u, proxyOrigin);
      if (parsed.origin === proxyOrigin) {
        const raw = normalizeScheme(parsed.pathname.slice(1) + parsed.search + parsed.hash);
        if (/^https?:\/\//i.test(raw)) return raw;
      }
    } catch (e) {}
    return targetURLObj.href;
  }

  function wrapURL(raw) {
    if (!raw || typeof raw !== 'string') return raw;
    const t = raw.trim();
    if (!t || /^(javascript:|data:|blob:|mailto:|tel:|#)/i.test(t)) return raw;
    if (t.startsWith(proxyOrigin + '/http://') || t.startsWith(proxyOrigin + '/https://') ||
        t.startsWith('/http://') || t.startsWith('/https://') || t.startsWith('/__wp/')) {
      return raw;
    }
    try {
      const currentReal = new URL(unwrapURL(location.href));
      const resolved = new URL(t, currentReal);
      if (resolved.protocol === 'http:' || resolved.protocol === 'https:') {
        // Some loaders prepend the upstream origin to a path already rewritten by the proxy.
        if (resolved.origin === currentReal.origin &&
            resolved.pathname.startsWith('/' + currentReal.origin + '/')) {
          return proxyOrigin + resolved.pathname + resolved.search + resolved.hash;
        }
        return proxyOrigin + '/' + resolved.href;
      }
      if (resolved.protocol === 'ws:' || resolved.protocol === 'wss:') {
        const wsProto = location.protocol === 'https:' ? 'wss://' : 'ws://';
        const httpEquivalent = (resolved.protocol === 'wss:' ? 'https://' : 'http://') + resolved.host + resolved.pathname + resolved.search;
        return wsProto + location.host + '/' + httpEquivalent;
      }
    } catch (e) {}
    return raw;
  }

  // 1. v2.6 __wpLocation 替身 (读返回真实目标 URL，写经代理导航)
  const locStub = {
    get href() { return unwrapURL(location.href); },
    set href(v) { location.href = wrapURL(String(v)); },
    get origin() { return new URL(this.href).origin; },
    get protocol() { return new URL(this.href).protocol; },
    set protocol(v) { const u = new URL(this.href); u.protocol = v; location.href = wrapURL(u.href); },
    get host() { return new URL(this.href).host; },
    set host(v) { const u = new URL(this.href); u.host = v; location.href = wrapURL(u.href); },
    get hostname() { return new URL(this.href).hostname; },
    set hostname(v) { const u = new URL(this.href); u.hostname = v; location.href = wrapURL(u.href); },
    get port() { return new URL(this.href).port; },
    set port(v) { const u = new URL(this.href); u.port = v; location.href = wrapURL(u.href); },
    get pathname() { return new URL(this.href).pathname; },
    set pathname(v) { const u = new URL(this.href); u.pathname = v; location.href = wrapURL(u.href); },
    get search() { return new URL(this.href).search; },
    set search(v) { const u = new URL(this.href); u.search = v; location.href = wrapURL(u.href); },
    get hash() { return location.hash; },
    set hash(v) { location.hash = v; },
    assign(v) { location.assign(wrapURL(String(v))); },
    replace(v) { location.replace(wrapURL(String(v))); },
    reload(f) { location.reload(f); },
    toString() { return this.href; }
  };

  const wpLocProxy = new Proxy(locStub, {
    get(t, p) { return p in t ? t[p] : location[p]; },
    set(t, p, v) { if (p in t) { t[p] = v; return true; } location[p] = v; return true; }
  });

  Object.defineProperty(window, '__wpLocation', {
    configurable: true,
    get() { return wpLocProxy; },
    set(v) { location.href = wrapURL(String(v)); }
  });
  Object.defineProperty(document, '__wpLocation', {
    configurable: true,
    get() { return wpLocProxy; },
    set(v) { location.href = wrapURL(String(v)); }
  });

  // 2. document.URL / documentURI / baseURI 伪装
  ['URL', 'documentURI', 'baseURI'].forEach(prop => {
    try {
      Object.defineProperty(Document.prototype, prop, {
        configurable: true,
        get() { return unwrapURL(location.href); }
      });
    } catch (e) {}
  });

  // 3. fetch / XHR / open / sendBeacon / EventSource / WebSocket 劫持
  function proxiedFetch(fetch) {
    return function(input, init) {
      if (input && typeof input.url === 'string') {
        input = new Request(wrapURL(input.url), input);
      } else {
        input = wrapURL(String(input));
      }
      return fetch.call(this, input, init);
    };
  }
  if (window.fetch) window.fetch = proxiedFetch(window.fetch);

  // Empty same-origin frames inherit the document URL, but have a fresh fetch function.
  const frameWindow = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'contentWindow');
  const wrappedFrameFetch = new WeakSet();
  if (frameWindow?.configurable && frameWindow.get) {
    Object.defineProperty(HTMLIFrameElement.prototype, 'contentWindow', {
      ...frameWindow,
      get() {
        const child = frameWindow.get.call(this);
        try {
          if (child?.location.href === 'about:blank' && child.fetch && !wrappedFrameFetch.has(child.fetch)) {
            const fetch = proxiedFetch(child.fetch);
            wrappedFrameFetch.add(fetch);
            child.fetch = fetch;
          }
        } catch (e) {
          // Cross-origin frames control their own network APIs.
        }
        return child;
      }
    });
  }

  if (window.FontFace) {
    window.FontFace = new Proxy(window.FontFace, {
      construct(target, args, newTarget) {
        if (typeof args[1] === 'string') {
          args[1] = args[1].replace(/url\(\s*(?:"([^"]*)"|'([^']*)'|([^)'"]+))\s*\)/gi,
            (match, doubleQuoted, singleQuoted, unquoted) => {
              const url = doubleQuoted ?? singleQuoted ?? unquoted.trim();
              const wrapped = wrapURL(url);
              return wrapped === url ? match : 'url("' + wrapped.replace(/"/g, '%22') + '")';
            });
        }
        return Reflect.construct(target, args, newTarget);
      }
    });
  }

  const origXHROpen = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function(method, url, ...rest) {
    return origXHROpen.call(this, method, wrapURL(String(url)), ...rest);
  };

  const origOpen = window.open;
  window.open = function(url, ...rest) {
    return origOpen.call(this, url ? wrapURL(String(url)) : url, ...rest);
  };

  if (navigator.sendBeacon) {
    const origBeacon = navigator.sendBeacon.bind(navigator);
    navigator.sendBeacon = function(url, data) {
      return origBeacon(wrapURL(String(url)), data);
    };
  }

  if (window.EventSource) {
    const OrigES = window.EventSource;
    window.EventSource = function(url, cfg) {
      return new OrigES(wrapURL(String(url)), cfg);
    };
  }

  if (window.WebSocket) {
    const OrigWS = window.WebSocket;
    window.WebSocket = function(url, protocols) {
      const wrapped = wrapURL(String(url));
      return protocols ? new OrigWS(wrapped, protocols) : new OrigWS(wrapped);
    };
    window.WebSocket.prototype = OrigWS.prototype;
  }

  // 4. History pushState / replaceState 劫持
  ['pushState', 'replaceState'].forEach(fn => {
    const orig = History.prototype[fn];
    History.prototype[fn] = function(state, title, url) {
      return orig.call(this, state, title, url ? wrapURL(String(url)) : url);
    };
  });

  // 5. setAttribute & MutationObserver 动态重写 + script 失败去 integrity 重试 (v2.6)
  const urlAttrs = new Set(['href', 'src', 'action', 'formaction', 'poster', 'data']);
  const candidateAttrs = new Set(['srcset', 'imagesrcset']);
  function rewriteCandidates(value) {
    const candidates = [];
    const tokens = /[^,\t\n\f\r ]+[^\t\n\f\r ]*/g;
    let match;
    while ((match = tokens.exec(value))) {
      const token = match[0];
      const url = token.replace(/,+$/, '');
      let descriptor = '';
      if (url === token) {
        const comma = value.indexOf(',', tokens.lastIndex);
        const end = comma < 0 ? value.length : comma;
        descriptor = value.slice(tokens.lastIndex, end);
        tokens.lastIndex = end;
      }
      candidates.push(wrapURL(url) + descriptor);
    }
    return candidates.join(', ');
  }
  function rewriteAttribute(name, value) {
    return candidateAttrs.has(name) ? rewriteCandidates(value) : wrapURL(value);
  }
  for (const [proto, names] of [
    [HTMLImageElement.prototype, ['src', 'srcset']],
    [HTMLSourceElement.prototype, ['src', 'srcset']],
    [HTMLScriptElement.prototype, ['src']],
    [HTMLIFrameElement.prototype, ['src']],
    [HTMLLinkElement.prototype, ['href', 'imageSrcset']],
    [HTMLMediaElement.prototype, ['src']],
    [HTMLVideoElement.prototype, ['poster']],
  ]) {
    for (const name of names) {
      const descriptor = Object.getOwnPropertyDescriptor(proto, name);
      if (!descriptor?.set || !descriptor.configurable) continue;
      Object.defineProperty(proto, name, {
        ...descriptor,
        set(value) { descriptor.set.call(this, rewriteAttribute(name.toLowerCase(), String(value))); }
      });
    }
  }
  const origSetAttr = Element.prototype.setAttribute;
  Element.prototype.setAttribute = function(name, val) {
    const ln = String(name).toLowerCase();
    if (ln === 'integrity' || ln === 'crossorigin' || ln === 'nonce') return;
    if (urlAttrs.has(ln) || candidateAttrs.has(ln)) val = rewriteAttribute(ln, String(val));
    return origSetAttr.call(this, name, val);
  };

  function rewriteNodeTree(root) {
    if (!root || root.nodeType !== 1) return;
    const nodes = [root, ...(root.querySelectorAll ? root.querySelectorAll('*') : [])];
    for (const el of nodes) {
      if (el.hasAttribute('integrity')) el.removeAttribute('integrity');
      if (el.hasAttribute('crossorigin')) el.removeAttribute('crossorigin');
      for (const attr of [...urlAttrs, ...candidateAttrs]) {
        if (el.hasAttribute(attr)) {
          const v = el.getAttribute(attr);
          const w = rewriteAttribute(attr, v);
          if (w !== v) origSetAttr.call(el, attr, w);
        }
      }
    }
  }

  const obs = new MutationObserver(mutations => {
    for (const m of mutations) {
      for (const n of m.addedNodes) rewriteNodeTree(n);
    }
  });
  obs.observe(document.documentElement || document, { childList: true, subtree: true });

  window.addEventListener('error', e => {
    const t = e.target;
    if (t && t.tagName === 'SCRIPT' && t.src && !t.dataset.wpRetried) {
      t.dataset.wpRetried = '1';
      const s = document.createElement('script');
      s.src = wrapURL(t.src);
      s.async = t.async;
      t.replaceWith(s);
    }
  }, true);

  window.addEventListener('click', e => {
    const a = e.target && e.target.closest ? e.target.closest('a[href]') : null;
    if (!a) return;
    const raw = a.getAttribute('href');
    const wrapped = wrapURL(raw);
    if (wrapped !== raw) origSetAttr.call(a, 'href', wrapped);
  }, true);
})();
