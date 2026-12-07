(function() {
  if (window.__wpHooked) return;
  window.__wpHooked = true;

  const curScript = document.currentScript || document.querySelector('script[data-target]');
  const initTarget = (curScript && curScript.getAttribute('data-target')) || '';
  const activeProfile = (curScript && curScript.getAttribute('data-profile')) || 'default';
  const activeInsecure = (curScript && curScript.getAttribute('data-insecure')) || '0';
  const initCookiesB64 = (curScript && curScript.getAttribute('data-cookies')) || '';

  let targetURLObj;
  try {
    targetURLObj = new URL(initTarget || unwrapRawPath(location.pathname + location.search + location.hash));
  } catch (e) {
    return;
  }

  const proxyOrigin = location.origin;
  const origFetch = window.fetch ? window.fetch.bind(window) : null;

  function normalizeScheme(raw) {
    if (/^https:\/[^/]/i.test(raw)) return 'https://' + raw.slice(7);
    if (/^http:\/[^/]/i.test(raw)) return 'http://' + raw.slice(6);
    return raw;
  }

  function unwrapRawPath(pathAndRest) {
    const clean = pathAndRest.startsWith('/') ? pathAndRest.slice(1) : pathAndRest;
    if (/^https\//i.test(clean)) return 'https://' + clean.slice(6);
    if (/^http\//i.test(clean)) return 'http://' + clean.slice(5);
    return normalizeScheme(clean);
  }

  function unwrapURL(u) {
    try {
      const parsed = new URL(u, proxyOrigin);
      if (parsed.origin === proxyOrigin) {
        const raw = unwrapRawPath(parsed.pathname + parsed.search + parsed.hash);
        if (/^https?:\/\//i.test(raw)) return raw;
      }
    } catch (e) {}
    return targetURLObj.href;
  }

  function toProxyPath(resolved) {
    const scheme = resolved.protocol.replace(/:$/, '').toLowerCase();
    return proxyOrigin + '/' + scheme + '/' + resolved.host + resolved.pathname + resolved.search + resolved.hash;
  }

  function wrapURL(raw) {
    if (!raw || typeof raw !== 'string') return raw;
    const t = raw.trim();
    if (!t || /^(javascript:|data:|blob:|mailto:|tel:|#)/i.test(t)) return raw;
    if (
      t.startsWith(proxyOrigin + '/http/') || t.startsWith(proxyOrigin + '/https/') ||
      t.startsWith(proxyOrigin + '/http://') || t.startsWith(proxyOrigin + '/https://') ||
      t.startsWith('/http/') || t.startsWith('/https/') ||
      t.startsWith('/http://') || t.startsWith('/https://') ||
      t.startsWith('/__wp/') || t.startsWith('/ssh/') || t.startsWith('/vnc/') ||
      t.startsWith('/rdp/') || t.startsWith('/setting/') || t.startsWith('/profile/')
    ) {
      return raw;
    }
    try {
      const currentReal = new URL(unwrapURL(location.href));
      const resolved = new URL(t, currentReal);
      if (resolved.protocol === 'http:' || resolved.protocol === 'https:') {
        // Some loaders prepend upstream origin onto an already proxied path.
        if (resolved.origin === currentReal.origin &&
            (resolved.pathname.startsWith('/http/') || resolved.pathname.startsWith('/https/'))) {
          return proxyOrigin + resolved.pathname + resolved.search + resolved.hash;
        }
        return toProxyPath(resolved);
      }
      if (resolved.protocol === 'ws:' || resolved.protocol === 'wss:') {
        const wsProto = location.protocol === 'https:' ? 'wss://' : 'ws://';
        const subProto = resolved.protocol === 'wss:' ? 'https/' : 'http/';
        return wsProto + location.host + '/' + subProto + resolved.host + resolved.pathname + resolved.search;
      }
    } catch (e) {}
    return raw;
  }

  // 0. Profile-isolated virtualized document.cookie
  const jarMap = new Map();
  if (initCookiesB64) {
    try {
      const decoded = JSON.parse(atob(initCookiesB64));
      if (Array.isArray(decoded)) {
        for (const pair of decoded) {
          if (Array.isArray(pair) && pair.length >= 2) {
            jarMap.set(String(pair[0]), String(pair[1]));
          }
        }
      }
    } catch (e) {}
  }

  try {
    Object.defineProperty(Document.prototype, 'cookie', {
      configurable: true,
      get() {
        const parts = [];
        for (const [k, v] of jarMap.entries()) {
          parts.push(k + '=' + v);
        }
        return parts.join('; ');
      },
      set(rawVal) {
        const s = String(rawVal || '');
        const semi = s.indexOf(';');
        const first = semi >= 0 ? s.slice(0, semi) : s;
        const eq = first.indexOf('=');
        if (eq > 0) {
          const name = first.slice(0, eq).trim();
          const val = first.slice(eq + 1).trim();
          const lower = s.toLowerCase();
          if (/;\s*max-age\s*=\s*0\b/.test(lower) || /;\s*max-age\s*=\s*-/.test(lower)) {
            jarMap.delete(name);
          } else {
            jarMap.set(name, val);
          }
          if (origFetch) {
            origFetch(proxyOrigin + '/__wp/api/jar-cookie', {
              method: 'POST',
              credentials: 'same-origin',
              keepalive: true,
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({
                profile: activeProfile,
                url: unwrapURL(location.href),
                cookie: s
              })
            }).catch(() => {});
          }
        }
      }
    });
  } catch (e) {}

  // 1. __wpLocation stub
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

  // 2. document.URL / documentURI / baseURI spoof
  ['URL', 'documentURI', 'baseURI'].forEach(prop => {
    try {
      Object.defineProperty(Document.prototype, prop, {
        configurable: true,
        get() { return unwrapURL(location.href); }
      });
    } catch (e) {}
  });

  // 3. fetch / XHR / open / sendBeacon / EventSource / WebSocket interception
  function proxiedFetch(fetchFn) {
    return function(input, init) {
      let urlStr;
      if (input && typeof input.url === 'string') {
        urlStr = wrapURL(input.url);
        input = new Request(urlStr, input);
      } else {
        urlStr = wrapURL(String(input));
        input = urlStr;
      }
      if (typeof urlStr === 'string' && urlStr.startsWith(proxyOrigin) && !urlStr.startsWith(proxyOrigin + '/__wp/')) {
        init = init ? { ...init } : {};
        const headers = new Headers(init.headers || (input instanceof Request ? input.headers : undefined));
        if (!headers.has('X-WP-Profile')) headers.set('X-WP-Profile', activeProfile);
        if (!headers.has('X-WP-Insecure')) headers.set('X-WP-Insecure', activeInsecure);
        init.headers = headers;
      }
      return fetchFn.call(this, input, init);
    };
  }
  if (window.fetch) window.fetch = proxiedFetch(window.fetch);

  const frameWindow = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'contentWindow');
  const wrappedFrameFetch = new WeakSet();
  if (frameWindow?.configurable && frameWindow.get) {
    Object.defineProperty(HTMLIFrameElement.prototype, 'contentWindow', {
      ...frameWindow,
      get() {
        const child = frameWindow.get.call(this);
        try {
          if (child?.location.href === 'about:blank' && child.fetch && !wrappedFrameFetch.has(child.fetch)) {
            const fetchFn = proxiedFetch(child.fetch);
            wrappedFrameFetch.add(fetchFn);
            child.fetch = fetchFn;
          }
        } catch (e) {}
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
  const origXHRSend = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.open = function(method, url, ...rest) {
    const wrapped = wrapURL(String(url));
    this.__wpWrappedURL = wrapped;
    return origXHROpen.call(this, method, wrapped, ...rest);
  };
  XMLHttpRequest.prototype.send = function(...args) {
    try {
      if (this.__wpWrappedURL && String(this.__wpWrappedURL).startsWith(proxyOrigin)) {
        this.setRequestHeader('X-WP-Profile', activeProfile);
        this.setRequestHeader('X-WP-Insecure', activeInsecure);
      }
    } catch (e) {}
    return origXHRSend.apply(this, args);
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

  // 4. History pushState / replaceState interception
  ['pushState', 'replaceState'].forEach(fn => {
    const orig = History.prototype[fn];
    History.prototype[fn] = function(state, title, url) {
      return orig.call(this, state, title, url ? wrapURL(String(url)) : url);
    };
  });

  // 5. setAttribute & MutationObserver dynamic rewrite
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
