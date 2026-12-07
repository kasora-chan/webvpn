package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	HookVersion       = "3.0"
	MaxHTMLRewriteLen = 2 * 1024 * 1024 // 2MB: HTML 缓冲重写上限，超出则流式透传
	MaxAssetRewrite   = 4 * 1024 * 1024 // 4MB: CSS/JS 缓冲重写上限
	BrowserCacheCC    = "public, max-age=600, stale-while-revalidate=604800"
	StaticCacheTTL    = 4 * time.Hour
)

// rawRedirect 直接写入 Location 响应头，防止 http.Redirect 调用 path.Clean 把 "https://" 压缩成 "https:/"
func rawRedirect(w http.ResponseWriter, location string, code int) {
	w.Header().Set("Location", location)
	w.WriteHeader(code)
}

// ======================= 内存边缘缓存层 =======================

type cacheEntry struct {
	status    int
	headers   http.Header
	body      []byte
	expiresAt time.Time
}

type edgeCache struct {
	mu    sync.RWMutex
	items map[string]*cacheEntry
}

var defaultCache = &edgeCache{
	items: make(map[string]*cacheEntry),
}

func (c *edgeCache) Get(key string) (*cacheEntry, bool) {
	c.mu.RLock()
	entry, ok := c.items[key]
	c.mu.RUnlock()
	if !ok || time.Now().After(entry.expiresAt) {
		return nil, false
	}
	return entry, true
}

func (c *edgeCache) Set(key string, status int, h http.Header, body []byte, ttl time.Duration) {
	if status != http.StatusOK || len(body) > MaxAssetRewrite || ttl <= 0 {
		return
	}
	clonedHeader := make(http.Header, len(h))
	for k, v := range h {
		clonedHeader[k] = append([]string(nil), v...)
	}
	c.mu.Lock()
	if len(c.items) > 2000 {
		now := time.Now()
		for k, v := range c.items {
			if now.After(v.expiresAt) {
				delete(c.items, k)
			}
		}
	}
	c.items[key] = &cacheEntry{
		status:    status,
		headers:   clonedHeader,
		body:      body,
		expiresAt: time.Now().Add(ttl),
	}
	c.mu.Unlock()
}

// ======================= 正则表达式预编译 =======================

var (
	reBadCrawlers = regexp.MustCompile(`(?i)(Bytespider|PetalBot|SemrushBot|AhrefsBot|MJ12bot|DotBot|BLEXBot)`)
	reStaticExt   = regexp.MustCompile(`(?i)\.(js|mjs|css|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|otf|eot|mp4|webm|mp3|ogg|wasm)$`)

	reStripIntegrity = regexp.MustCompile(`(?i)\s+(integrity|crossorigin|nonce)\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)`)
	reStripCSPMeta   = regexp.MustCompile(`(?i)<meta[^>]+http-equiv\s*=\s*["']?Content-Security-Policy["']?[^>]*>`)
	reHTMLAttr       = regexp.MustCompile(`(?i)\b(href|src|action|formaction|poster|data)\s*=\s*("([^"]*)"|'([^']*)')`)
	reSrcsetAttr     = regexp.MustCompile(`(?i)\bsrcset\s*=\s*("([^"]*)"|'([^']*)')`)
	reMetaRefresh    = regexp.MustCompile(`(?i)(<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]+content\s*=\s*["']\s*\d+\s*;\s*url=)([^"'>]+)(["'])`)
	reHeadTag        = regexp.MustCompile(`(?i)<head(\s[^>]*)?>`)
	reHTMLScript     = regexp.MustCompile(`(?is)(<script(?:[\t\n\f\r ](?:[^>"']|"[^"]*"|'[^']*')*)?>)(.*?)(</script\s*>)`)
	reImportMapType  = regexp.MustCompile(`(?i)^<script(?:\s+[^\s=/>]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+))?)*?\s+type\s*=\s*(?:"importmap"|'importmap'|importmap)(?:\s|>)`)

	reCSSUrl    = regexp.MustCompile(`(?i)url\(\s*(['"]?)([^'")]+)(['"]?)\s*\)`)
	reCSSImport = regexp.MustCompile(`(?i)@import\s+(['"])([^'"]+)(['"])`)

	reWinDocLoc = regexp.MustCompile(`\b(window|document|self|globalThis)\.location\b`)
	reBareLoc   = regexp.MustCompile(`(^|[^\w$.])location\.(href|replace|assign|reload|origin|protocol|host|hostname|port|pathname|search|hash)\b`)
	reAssignLoc = regexp.MustCompile(`(^|[^\w$.])location(\s*=\s*[^=])`)
	// Google Search saves the navigation object in a local before calling replace().
	reSearchLocationAlias = regexp.MustCompile(`([a-zA-Z_$][\w$]*)(\s*=\s*)location(\s*;)`)

	reTanStackPath    = regexp.MustCompile(`\.parseLocation\?\?\(\(\)=>[\w$]+\(\x60\$\{([\w$]+)\.location\.pathname\}\$\{([\w$]+)\.location\.search\}\$\{([\w$]+)\.location\.hash`)
	reReactRouterPath = regexp.MustCompile(`(\.state\?\.masked,\{pathname:[\w$]+,search:[\w$]+,hash:[\w$]+\}=[\w$]+\|\|)([\w$]+)\.location\b`)
)

// ======================= 主服务与配置 =======================

type ProxyServer struct {
	mu           sync.RWMutex
	passwordHash string

	store       *Store
	assets      *AssetLoader
	clientPool  *ClientPool
	httpClient  *http.Client // optional fallback / test client
	sshSessions *SSHSessionManager
	rdpMgr      *WebRDPManager
}

type authTemplateData struct {
	IsError bool
}

func NewProxyServer(passwordHash string, store *Store, assets *AssetLoader, rdpMgr *WebRDPManager) *ProxyServer {
	return &ProxyServer{
		passwordHash: passwordHash,
		store:        store,
		assets:       assets,
		clientPool:   NewClientPool(),
		sshSessions:  NewSSHSessionManager(),
		rdpMgr:       rdpMgr,
	}
}

func (s *ProxyServer) getPasswordHash() string {
	s.mu.RLock()
	h := s.passwordHash
	s.mu.RUnlock()
	return h
}

func (s *ProxyServer) setPasswordHash(h string) {
	s.mu.Lock()
	s.passwordHash = h
	s.mu.Unlock()
}

type proxyRequestContext struct {
	profileName      string
	proxyURL         string
	disableSSLVerify bool
	explicitProfile  bool
	explicitInsecure bool
}

func (s *ProxyServer) extractRequestContext(r *http.Request) proxyRequestContext {
	ctx := proxyRequestContext{profileName: "default"}

	q := r.URL.Query()
	if p := strings.TrimSpace(q.Get("__wp_profile")); p != "" {
		ctx.profileName = p
		ctx.explicitProfile = true
	} else if p := strings.TrimSpace(r.Header.Get("X-WP-Profile")); p != "" {
		ctx.profileName = p
	} else if ref := r.Header.Get("Referer"); ref != "" {
		if ru, err := url.Parse(ref); err == nil {
			if rp := strings.TrimSpace(ru.Query().Get("__wp_profile")); rp != "" {
				ctx.profileName = rp
			}
		}
	}
	if !ctx.explicitProfile && ctx.profileName == "default" {
		if c, err := r.Cookie("wp_profile"); err == nil && strings.TrimSpace(c.Value) != "" {
			ctx.profileName = strings.TrimSpace(c.Value)
		}
	}

	if v := q.Get("__wp_insecure"); v != "" {
		ctx.disableSSLVerify = v == "1" || strings.EqualFold(v, "true")
		ctx.explicitInsecure = true
	} else if v := r.Header.Get("X-WP-Insecure"); v != "" {
		ctx.disableSSLVerify = v == "1" || strings.EqualFold(v, "true")
	} else if ref := r.Header.Get("Referer"); ref != "" {
		if ru, err := url.Parse(ref); err == nil {
			if rv := ru.Query().Get("__wp_insecure"); rv != "" {
				ctx.disableSSLVerify = rv == "1" || strings.EqualFold(rv, "true")
			}
		}
	} else if c, err := r.Cookie("wp_insecure"); err == nil {
		ctx.disableSSLVerify = c.Value == "1" || strings.EqualFold(c.Value, "true")
	}

	if s.store != nil {
		if p, err := s.store.GetProfile(ctx.profileName); err == nil {
			ctx.profileName = p.Name
			ctx.proxyURL = p.ProxyURL
		} else if def, err := s.store.GetProfile("default"); err == nil {
			ctx.profileName = def.Name
			ctx.proxyURL = def.ProxyURL
		}
	}
	return ctx
}

func (s *ProxyServer) getClientForContext(ctx proxyRequestContext) (*http.Client, error) {
	if s.httpClient != nil && ctx.proxyURL == "" && !ctx.disableSSLVerify {
		return s.httpClient, nil
	}
	if s.clientPool == nil {
		s.clientPool = NewClientPool()
	}
	return s.clientPool.Get(ctx.proxyURL, ctx.disableSSLVerify)
}

func (s *ProxyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 1. robots.txt 恒定禁止收录
	if r.URL.Path == "/robots.txt" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("User-agent: *\nDisallow: /\n"))
		return
	}

	// 2. 恶意爬虫 UA 拦截
	if reBadCrawlers.MatchString(r.Header.Get("User-Agent")) && !s.isAuthorized(r) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	// 3. 客户端 Hook 脚本与静态资源
	if r.URL.Path == "/__wp/hook.js" {
		hookJS, err := s.assets.GetHookJS()
		if err != nil {
			http.Error(w, "Failed to load hook.js", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(hookJS)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/__wp/static/") {
		s.assets.ServeStatic(w, r, strings.TrimPrefix(r.URL.Path, "/__wp/static/"))
		return
	}

	// 4. SSH 证书公钥公开链接 (/ssh/cert/<profile_name>)
	if strings.HasPrefix(r.URL.Path, "/ssh/cert/") {
		s.handleSSHCertExport(w, r)
		return
	}

	// 5. 访问密码校验与登录提交
	if r.URL.Path == "/__wp/auth" && r.Method == http.MethodPost {
		s.handleAuthSubmit(w, r)
		return
	}
	if !s.isAuthorized(r) {
		if isNavigationRequest(r) {
			s.assets.RenderTemplate(w, http.StatusUnauthorized, "auth.html", authTemplateData{IsError: false})
		} else {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"unauthorized","message":"Password required"}`))
		}
		return
	}

	// 6. 内部 API
	if strings.HasPrefix(r.URL.Path, "/__wp/api/") {
		s.handleAPI(w, r)
		return
	}

	// 7. 首页与页面视图 (/ , /__wp/home , /setting/* , /profile/*)
	if (r.URL.Path == "/" && r.URL.RawQuery == "") || r.URL.Path == "/__wp/home" {
		s.renderHomePage(w, r)
		return
	}
	if r.URL.Path == "/setting" || strings.HasPrefix(r.URL.Path, "/setting/") {
		s.renderSettingPage(w, r)
		return
	}
	if r.URL.Path == "/profile" || strings.HasPrefix(r.URL.Path, "/profile/") {
		s.renderProfilePage(w, r)
		return
	}

	// 8. 其他协议网关 (/ssh/* , /vnc/* , /rdp/*)
	if r.URL.Path == "/ssh" || strings.HasPrefix(r.URL.Path, "/ssh/") {
		s.handleSSHRoute(w, r)
		return
	}
	if r.URL.Path == "/vnc" || strings.HasPrefix(r.URL.Path, "/vnc/") {
		s.handleVNCRoute(w, r)
		return
	}
	if r.URL.Path == "/rdp" || strings.HasPrefix(r.URL.Path, "/rdp/") {
		if s.rdpMgr == nil {
			http.Error(w, "WebRDP service not configured", http.StatusServiceUnavailable)
			return
		}
		s.rdpMgr.ServeHTTP(w, r)
		return
	}

	// 9. 解析 HTTP/HTTPS 目标 URL 与规范化 302 重定向
	reqCtx := s.extractRequestContext(r)
	targetURL, needCanonicalRedirect := s.resolveTargetURL(r)
	if targetURL == nil {
		rawRedirect(w, "/__wp/home", http.StatusFound)
		return
	}

	if needCanonicalRedirect && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		if reqCtx.explicitProfile {
			http.SetCookie(w, &http.Cookie{Name: "wp_profile", Value: reqCtx.profileName, Path: "/", SameSite: http.SameSiteLaxMode})
		}
		if reqCtx.explicitInsecure {
			val := "0"
			if reqCtx.disableSSLVerify {
				val = "1"
			}
			http.SetCookie(w, &http.Cookie{Name: "wp_insecure", Value: val, Path: "/", SameSite: http.SameSiteLaxMode})
		}
		rawRedirect(w, canonicalProxyPath(targetURL), http.StatusFound)
		return
	}

	// 10. WebSocket 握手与双向隧道转发
	if isWebSocketUpgrade(r) {
		s.handleWebSocket(w, r, targetURL, reqCtx)
		return
	}

	// 11. 常规 HTTP/HTTPS 代理处理
	s.handleHTTPProxy(w, r, targetURL, reqCtx)
}

func (s *ProxyServer) renderHomePage(w http.ResponseWriter, r *http.Request) {
	profiles, _ := s.store.ListProfiles()
	bookmarks, _ := s.store.ListBookmarks(false)
	historyList, _ := s.store.ListHistory(30)

	activeProfile := "default"
	if c, err := r.Cookie("wp_profile"); err == nil && strings.TrimSpace(c.Value) != "" {
		activeProfile = strings.TrimSpace(c.Value)
	}
	lastTarget := ""
	if c, err := r.Cookie("wp_last"); err == nil {
		if decoded, err := url.QueryUnescape(c.Value); err == nil {
			lastTarget = decoded
		}
	}

	w.Header().Set("Cache-Control", "no-store")
	s.assets.RenderTemplate(w, http.StatusOK, "home.html", map[string]any{
		"ActiveNav":      "home",
		"Profiles":       profiles,
		"ActiveProfile":  activeProfile,
		"Bookmarks":      bookmarks,
		"History":        historyList,
		"LastTarget":     lastTarget,
		"LastLaunchPath": canonicalProxyPathFromString(lastTarget),
	})
}

func (s *ProxyServer) renderSettingPage(w http.ResponseWriter, r *http.Request) {
	profiles, _ := s.store.ListProfiles()
	port, _ := s.store.GetSetting("port", "8787")
	w.Header().Set("Cache-Control", "no-store")
	s.assets.RenderTemplate(w, http.StatusOK, "setting.html", map[string]any{
		"ActiveNav":       "setting",
		"Profiles":        profiles,
		"Port":            port,
		"PasswordEnabled": s.getPasswordHash() != "",
		"DataDir":         s.store.dataDir,
		"ResourceDir":     s.assets.BaseDir(),
	})
}

func (s *ProxyServer) renderProfilePage(w http.ResponseWriter, r *http.Request) {
	profiles, _ := s.store.ListProfiles()
	selectedName := strings.TrimPrefix(r.URL.Path, "/profile")
	selectedName = strings.Trim(selectedName, "/")
	if selectedName == "" {
		if qName := strings.TrimSpace(r.URL.Query().Get("name")); qName != "" {
			selectedName = qName
		} else {
			selectedName = "default"
		}
	}
	selected, err := s.store.GetProfile(selectedName)
	if err != nil {
		selected, _ = s.store.GetProfile("default")
		if selected != nil {
			selectedName = selected.Name
		}
	}

	var sites []CookieSiteSummary
	var cookies []ProfileCookie
	if selected != nil {
		sites, _ = s.store.ListProfileCookieSites(selected.Name)
		cookies, _ = s.store.ListProfileCookies(selected.Name, "")
	}

	w.Header().Set("Cache-Control", "no-store")
	s.assets.RenderTemplate(w, http.StatusOK, "profile.html", map[string]any{
		"ActiveNav":       "profile",
		"Profiles":        profiles,
		"SelectedProfile": selected,
		"SelectedName":    selectedName,
		"Sites":           sites,
		"Cookies":         cookies,
		"Origin":          getProxyOrigin(r),
	})
}

// ======================= 路由解析与规范化 =======================

func stripInternalQuery(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return rawQuery
	}
	if !q.Has("__wp_profile") && !q.Has("__wp_insecure") {
		return rawQuery
	}
	q.Del("__wp_profile")
	q.Del("__wp_insecure")
	return q.Encode()
}

func canonicalProxyPath(u *url.URL) string {
	if u == nil {
		return "/__wp/home"
	}
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	hostPart := u.Host
	if u.User != nil {
		hostPart = u.User.String() + "@" + hostPart
	}
	out := "/" + strings.ToLower(u.Scheme) + "/" + strings.ToLower(hostPart) + p
	if u.RawQuery != "" {
		out += "?" + u.RawQuery
	}
	return out
}

func canonicalProxyPathFromString(raw string) string {
	u := normalizeInputURL(raw)
	if u == nil {
		return "/__wp/home"
	}
	return canonicalProxyPath(u)
}

func (s *ProxyServer) resolveTargetURL(r *http.Request) (*url.URL, bool) {
	rawPath := r.URL.EscapedPath()
	if rawPath == "" {
		rawPath = r.URL.Path
	}
	rawQuery := stripInternalQuery(r.URL.RawQuery)

	if r.URL.Path == "/" && r.URL.Query().Get("url") != "" {
		u := normalizeInputURL(r.URL.Query().Get("url"))
		if u != nil {
			return u, true
		}
	}

	// Canonical prefixes: /http/<host>/... and /https/<host>/...
	for _, scheme := range []string{"https", "http"} {
		prefix := "/" + scheme + "/"
		if strings.HasPrefix(strings.ToLower(rawPath), prefix) {
			rest := rawPath[len(prefix):]
			lowerRest := strings.ToLower(rest)
			needsRedirect := false
			if strings.HasPrefix(lowerRest, "https://") || strings.HasPrefix(lowerRest, "http://") ||
				strings.HasPrefix(lowerRest, "https:/") || strings.HasPrefix(lowerRest, "http:/") {
				if u := normalizeInputURL(rest); u != nil {
					if rawQuery != "" {
						if u.RawQuery != "" {
							u.RawQuery += "&" + rawQuery
						} else {
							u.RawQuery = rawQuery
						}
					}
					return u, true
				}
			}
			fullSpec := scheme + "://" + rest
			if rawQuery != "" {
				fullSpec += "?" + rawQuery
			}
			u, err := url.Parse(fullSpec)
			if err == nil && u.Host != "" {
				if u.Scheme != strings.ToLower(u.Scheme) || u.Host != strings.ToLower(u.Host) {
					u.Scheme = strings.ToLower(u.Scheme)
					u.Host = strings.ToLower(u.Host)
					needsRedirect = true
				}
				if u.Path == "" {
					u.Path = "/"
				}
				return u, needsRedirect
			}
		}
	}

	if strings.HasPrefix(rawPath, "/p/") {
		rest := strings.TrimPrefix(rawPath, "/p/")
		if decoded, err := url.PathUnescape(rest); err == nil {
			rest = decoded
		}
		if rawQuery != "" {
			if strings.Contains(rest, "?") {
				rest += "&" + rawQuery
			} else {
				rest += "?" + rawQuery
			}
		}
		if u := normalizeInputURL(rest); u != nil {
			return u, true
		}
	}

	trimmed := strings.TrimPrefix(rawPath, "/")
	lowerTrimmed := strings.ToLower(trimmed)
	if strings.HasPrefix(lowerTrimmed, "http://") || strings.HasPrefix(lowerTrimmed, "https://") ||
		strings.HasPrefix(lowerTrimmed, "http:/") || strings.HasPrefix(lowerTrimmed, "https:/") {

		if strings.HasPrefix(lowerTrimmed, "https:/") && !strings.HasPrefix(lowerTrimmed, "https://") {
			trimmed = "https://" + strings.TrimLeft(trimmed[len("https:/"):], "/")
		} else if strings.HasPrefix(lowerTrimmed, "http:/") && !strings.HasPrefix(lowerTrimmed, "http://") {
			trimmed = "http://" + strings.TrimLeft(trimmed[len("http:/"):], "/")
		}

		fullSpec := trimmed
		if rawQuery != "" {
			fullSpec += "?" + rawQuery
		}
		u, err := url.Parse(fullSpec)
		if err == nil && u.Host != "" {
			if u.Path == "" {
				u.Path = "/"
			}
			u.Scheme = strings.ToLower(u.Scheme)
			u.Host = strings.ToLower(u.Host)
			return u, true
		}
	}

	firstSeg := strings.SplitN(trimmed, "/", 2)[0]
	if isLikelyDomain(firstSeg) {
		fullSpec := "https://" + trimmed
		if rawQuery != "" {
			fullSpec += "?" + rawQuery
		}
		if u, err := url.Parse(fullSpec); err == nil && u.Host != "" {
			if u.Path == "" {
				u.Path = "/"
			}
			return u, true
		}
	}

	if c, err := r.Cookie("wp_last"); err == nil && c.Value != "" {
		if lastOrigin, err := url.QueryUnescape(c.Value); err == nil {
			if base, err := url.Parse(lastOrigin); err == nil && base.Host != "" {
				relURI := r.URL.EscapedPath()
				if rawQuery != "" {
					relURI += "?" + rawQuery
				}
				rel, err := url.Parse(relURI)
				if err == nil {
					return base.ResolveReference(rel), false
				}
			}
		}
	}

	return nil, false
}

func normalizeInputURL(input string) *url.URL {
	input = strings.TrimSpace(input)
	if input == "" {
		return nil
	}
	lower := strings.ToLower(input)
	if strings.HasPrefix(lower, "https:/") && !strings.HasPrefix(lower, "https://") {
		input = "https://" + strings.TrimLeft(input[len("https:/"):], "/")
	} else if strings.HasPrefix(lower, "http:/") && !strings.HasPrefix(lower, "http://") {
		input = "http://" + strings.TrimLeft(input[len("http:/"):], "/")
	} else if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		input = "https://" + input
	}
	u, err := url.Parse(input)
	if err != nil || u.Host == "" {
		return nil
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	if u.Path == "" {
		u.Path = "/"
	}
	return u
}

func isLikelyDomain(seg string) bool {
	if !strings.Contains(seg, ".") || strings.HasPrefix(seg, ".") || strings.HasSuffix(seg, ".") {
		return false
	}
	if reStaticExt.MatchString(seg) {
		return false
	}
	parts := strings.Split(seg, ".")
	tld := parts[len(parts)-1]
	if idx := strings.IndexByte(tld, ':'); idx != -1 {
		tld = tld[:idx]
	}
	return len(tld) >= 2 && len(tld) <= 18
}

// ======================= 核心 HTTP 代理与隔离 Cookie Jar =======================

func (s *ProxyServer) handleHTTPProxy(w http.ResponseWriter, r *http.Request, targetURL *url.URL, reqCtx proxyRequestContext) {
	proxyOrigin := getProxyOrigin(r)
	isStaticSub := isStaticSubresource(r, targetURL)
	useStaticCache := isStaticSub && r.Method == http.MethodGet && r.Header.Get("Range") == ""
	cacheKey := r.Method + ":" + reqCtx.profileName + ":" + targetURL.String()

	if useStaticCache {
		if entry, ok := defaultCache.Get(cacheKey); ok {
			for k, vals := range entry.headers {
				for _, v := range vals {
					w.Header().Add(k, v)
				}
			}
			w.Header().Set("X-Cache", "HIT")
			w.WriteHeader(entry.status)
			if r.Method != http.MethodHead {
				_, _ = w.Write(entry.body)
			}
			return
		}
	}

	httpClient, err := s.getClientForContext(reqCtx)
	if err != nil {
		http.Error(w, "Proxy client configuration error: "+err.Error(), http.StatusBadGateway)
		return
	}

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), r.Body)
	if err != nil {
		http.Error(w, "Invalid upstream request: "+err.Error(), http.StatusBadGateway)
		return
	}

	outReq.ContentLength = r.ContentLength
	copyRequestHeaders(r, outReq, targetURL, proxyOrigin)
	dest := r.Header.Get("Sec-Fetch-Dest")
	ext := strings.ToLower(path.Ext(targetURL.Path))
	if useStaticCache && (dest == "script" || dest == "style" || ext == ".js" || ext == ".mjs" || ext == ".css") {
		outReq.Header.Del("If-None-Match")
		outReq.Header.Del("If-Modified-Since")
	}
	s.restoreProfileCookies(r, outReq, targetURL, reqCtx.profileName)
	outReq.Header.Set("Accept-Encoding", "gzip")

	resp, err := httpClient.Do(outReq)
	if err != nil {
		http.Error(w, "Upstream fetch error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	outHeader := make(http.Header)
	copyAndSanitizeResponseHeaders(resp.Header, outHeader, targetURL, proxyOrigin)
	cacheResponse := useStaticCache && resp.StatusCode == http.StatusOK && resp.Header.Get("Content-Range") == ""

	// Save Set-Cookie headers into the isolated SQLite cookie jar for this profile.
	if setCookies := resp.Header.Values("Set-Cookie"); len(setCookies) > 0 && s.store != nil {
		_ = s.store.SaveSetCookies(reqCtx.profileName, setCookies, targetURL)
	}

	if isNavigationRequest(r) && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		originVal := url.QueryEscape(targetURL.Scheme + "://" + targetURL.Host)
		outHeader.Add("Set-Cookie", fmt.Sprintf("wp_last=%s; Path=/; Max-Age=604800; SameSite=Lax", originVal))
		if reqCtx.explicitProfile {
			outHeader.Add("Set-Cookie", fmt.Sprintf("wp_profile=%s; Path=/; Max-Age=604800; SameSite=Lax", url.QueryEscape(reqCtx.profileName)))
		}
		if reqCtx.explicitInsecure {
			val := "0"
			if reqCtx.disableSSLVerify {
				val = "1"
			}
			outHeader.Add("Set-Cookie", fmt.Sprintf("wp_insecure=%s; Path=/; Max-Age=604800; SameSite=Lax", val))
		}
	}

	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	needsHTMLRewrite := strings.Contains(contentType, "text/html") || strings.Contains(contentType, "application/xhtml+xml")
	needsCSSRewrite := strings.Contains(contentType, "text/css")
	needsJSRewrite := strings.Contains(contentType, "javascript") || strings.Contains(contentType, "ecmascript")

	if resp.StatusCode == http.StatusNotModified || resp.StatusCode == http.StatusPartialContent ||
		(!needsHTMLRewrite && !needsCSSRewrite && !needsJSRewrite) {
		if cacheResponse {
			outHeader.Set("Cache-Control", BrowserCacheCC)
			outHeader.Set("X-Cache", "MISS")
		}
		for k, vals := range outHeader {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}

		if cacheResponse && resp.ContentLength < MaxAssetRewrite {
			bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, MaxAssetRewrite+1))
			if err == nil && len(bodyBytes) <= MaxAssetRewrite {
				defaultCache.Set(cacheKey, resp.StatusCode, outHeader, bodyBytes, StaticCacheTTL)
				w.WriteHeader(resp.StatusCode)
				_, _ = w.Write(bodyBytes)
				return
			}
			w.WriteHeader(resp.StatusCode)
			_, _ = w.Write(bodyBytes)
			_, _ = io.Copy(w, resp.Body)
			return
		}

		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
		return
	}

	maxLimit := int64(MaxAssetRewrite)
	if needsHTMLRewrite {
		maxLimit = int64(MaxHTMLRewriteLen)
	}

	rawBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxLimit+1))
	if err != nil {
		http.Error(w, "Read upstream body error", http.StatusBadGateway)
		return
	}

	if int64(len(rawBytes)) > maxLimit {
		for k, vals := range outHeader {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(rawBytes)
		_, _ = io.Copy(w, resp.Body)
		return
	}

	plainBytes := rawBytes
	isGzipped := len(rawBytes) >= 2 && rawBytes[0] == 0x1f && rawBytes[1] == 0x8b
	if isGzipped {
		gr, err := gzip.NewReader(bytes.NewReader(rawBytes))
		if err == nil {
			if decoded, err := io.ReadAll(gr); err == nil {
				plainBytes = decoded
			}
			_ = gr.Close()
		}
	}
	outHeader.Del("Content-Encoding")
	outHeader.Del("Content-Length")
	outHeader.Del("ETag")
	outHeader.Del("Last-Modified")

	var rewritten []byte
	switch {
	case needsHTMLRewrite:
		outHeader.Set("Cache-Control", "no-store")
		docCookiesB64 := s.encodedDocumentCookies(reqCtx.profileName, targetURL)
		rewritten = []byte(rewriteHTMLWithContext(string(plainBytes), targetURL, proxyOrigin, reqCtx.profileName, reqCtx.disableSSLVerify, docCookiesB64))
	case needsCSSRewrite:
		rewritten = []byte(rewriteCSS(string(plainBytes), targetURL, proxyOrigin))
	case needsJSRewrite:
		source := rewriteLocationSource(string(plainBytes))
		if targetURL.Hostname() == "github.githubassets.com" {
			source = rewriteGitHubRouterLocation(source)
		}
		rewritten = []byte(source)
	}

	if cacheResponse && !needsHTMLRewrite {
		outHeader.Set("Cache-Control", BrowserCacheCC)
		outHeader.Set("X-Cache", "MISS")
		defaultCache.Set(cacheKey, resp.StatusCode, outHeader, rewritten, StaticCacheTTL)
	}

	for k, vals := range outHeader {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	if r.Method != http.MethodHead {
		_, _ = w.Write(rewritten)
	}
}

func (s *ProxyServer) encodedDocumentCookies(profileName string, targetURL *url.URL) string {
	if s.store == nil || targetURL == nil {
		return ""
	}
	cookies, err := s.store.GetMatchingCookies(profileName, targetURL, false)
	if err != nil || len(cookies) == 0 {
		return ""
	}
	var pairs [][2]string
	for _, c := range cookies {
		pairs = append(pairs, [2]string{c.Name, c.Value})
	}
	b, err := json.Marshal(pairs)
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(b)
}

func (s *ProxyServer) restoreProfileCookies(in *http.Request, out *http.Request, targetURL *url.URL, profileName string) {
	cookieMap := make(map[string]string)

	if s.store != nil {
		if matched, err := s.store.GetMatchingCookies(profileName, targetURL, true); err == nil {
			for _, c := range matched {
				cookieMap[c.Name] = c.Value
			}
		}
	}

	host := strings.ToLower(targetURL.Hostname())
	if isGoogleOrYouTube(host) {
		if _, ok := cookieMap["CONSENT"]; !ok {
			cookieMap["CONSENT"] = "YES+cb.20210720-07-p0.en+FX+410"
		}
		if _, ok := cookieMap["SOCS"]; !ok {
			cookieMap["SOCS"] = "CAISHAgBEhJnd3NfMjAyMzA4MTAtMF9SQzIaAmVuIAEaBgiAo_CmBg"
		}
	}

	if len(cookieMap) > 0 {
		var pairs []string
		for k, v := range cookieMap {
			pairs = append(pairs, k+"="+v)
		}
		out.Header.Set("Cookie", strings.Join(pairs, "; "))
	}
}

// ======================= HTML / CSS / JS 重写引擎 =======================

func toProxiedURL(rawRef string, base *url.URL, proxyOrigin string) string {
	trimmed := strings.TrimSpace(rawRef)
	if trimmed == "" {
		return rawRef
	}
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "javascript:") || strings.HasPrefix(lower, "data:") ||
		strings.HasPrefix(lower, "blob:") || strings.HasPrefix(lower, "mailto:") ||
		strings.HasPrefix(lower, "tel:") || strings.HasPrefix(trimmed, "#") {
		return rawRef
	}
	if strings.HasPrefix(trimmed, proxyOrigin+"/http/") ||
		strings.HasPrefix(trimmed, proxyOrigin+"/https/") ||
		strings.HasPrefix(trimmed, proxyOrigin+"/http://") ||
		strings.HasPrefix(trimmed, proxyOrigin+"/https://") ||
		strings.HasPrefix(trimmed, "/http/") ||
		strings.HasPrefix(trimmed, "/https/") ||
		strings.HasPrefix(trimmed, "/http://") ||
		strings.HasPrefix(trimmed, "/https://") ||
		strings.HasPrefix(trimmed, "/__wp/") {
		return rawRef
	}

	if strings.HasPrefix(trimmed, "//") {
		trimmed = base.Scheme + ":" + trimmed
	}
	resolved, err := base.Parse(trimmed)
	if err != nil || (resolved.Scheme != "http" && resolved.Scheme != "https") {
		return rawRef
	}
	return canonicalProxyPath(resolved)
}

func rewriteSrcset(value string, base *url.URL, proxyOrigin string) string {
	const whitespace = " \t\n\r\f"
	var candidates []string
	for {
		value = strings.TrimLeft(value, whitespace+",")
		if value == "" {
			break
		}
		end := strings.IndexAny(value, whitespace)
		if end < 0 {
			end = len(value)
		}
		token := value[:end]
		value = value[end:]
		ref := strings.TrimRight(token, ",")
		var descriptor string
		if ref == token {
			descriptor, value, _ = strings.Cut(value, ",")
		}
		candidates = append(candidates, toProxiedURL(ref, base, proxyOrigin)+descriptor)
	}
	return strings.Join(candidates, ", ")
}

func rewriteHTML(htmlStr string, targetURL *url.URL, proxyOrigin string) string {
	return rewriteHTMLWithContext(htmlStr, targetURL, proxyOrigin, "default", false, "")
}

func rewriteHTMLWithContext(htmlStr string, targetURL *url.URL, proxyOrigin, profileName string, disableSSL bool, docCookiesB64 string) string {
	htmlStr = reStripCSPMeta.ReplaceAllString(htmlStr, "")
	htmlStr = reStripIntegrity.ReplaceAllString(htmlStr, "")

	htmlStr = reHTMLAttr.ReplaceAllStringFunc(htmlStr, func(m string) string {
		sub := reHTMLAttr.FindStringSubmatch(m)
		if len(sub) < 5 {
			return m
		}
		attrName := sub[1]
		quote := string(sub[2][0])
		val := sub[3]
		if val == "" {
			val = sub[4]
		}
		return fmt.Sprintf(`%s=%s%s%s`, attrName, quote, toProxiedURL(val, targetURL, proxyOrigin), quote)
	})

	htmlStr = reSrcsetAttr.ReplaceAllStringFunc(htmlStr, func(m string) string {
		sub := reSrcsetAttr.FindStringSubmatch(m)
		if len(sub) < 4 {
			return m
		}
		quote := string(sub[1][0])
		val := sub[2]
		if val == "" {
			val = sub[3]
		}
		return fmt.Sprintf(`srcset=%s%s%s`, quote, rewriteSrcset(val, targetURL, proxyOrigin), quote)
	})

	htmlStr = reMetaRefresh.ReplaceAllStringFunc(htmlStr, func(m string) string {
		sub := reMetaRefresh.FindStringSubmatch(m)
		if len(sub) < 4 {
			return m
		}
		return sub[1] + toProxiedURL(sub[2], targetURL, proxyOrigin) + sub[3]
	})

	htmlStr = rewriteCSS(htmlStr, targetURL, proxyOrigin)
	htmlStr = rewriteLocationSource(htmlStr)
	googleSearch := (targetURL.Hostname() == "google.com" || strings.HasSuffix(targetURL.Hostname(), ".google.com")) && targetURL.Path == "/search"
	htmlStr = reHTMLScript.ReplaceAllStringFunc(htmlStr, func(script string) string {
		parts := reHTMLScript.FindStringSubmatch(script)
		if googleSearch && strings.EqualFold(parts[1], "<script>") {
			body := parts[2]
			body = reSearchLocationAlias.ReplaceAllStringFunc(body, func(assignment string) string {
				match := reSearchLocationAlias.FindStringSubmatch(assignment)
				if strings.Contains(body, match[1]+".replace(") {
					return match[1] + match[2] + "window.__wpLocation" + match[3]
				}
				return assignment
			})
			return parts[1] + body + parts[3]
		}
		if !reImportMapType.MatchString(parts[1]) {
			return script
		}
		return parts[1] + rewriteImportMap(parts[2], targetURL, proxyOrigin) + parts[3]
	})

	insecureAttr := "0"
	if disableSSL {
		insecureAttr = "1"
	}
	hookTag := fmt.Sprintf(`<script src="/__wp/hook.js?v=%s" data-target="%s" data-profile="%s" data-insecure="%s" data-cookies="%s"></script>`,
		HookVersion,
		template.HTMLEscapeString(targetURL.String()),
		template.HTMLEscapeString(profileName),
		insecureAttr,
		template.HTMLEscapeString(docCookiesB64),
	)
	if loc := reHeadTag.FindStringIndex(htmlStr); loc != nil {
		htmlStr = htmlStr[:loc[1]] + hookTag + htmlStr[loc[1]:]
	} else {
		htmlStr = hookTag + htmlStr
	}
	return htmlStr
}

func rewriteImportMap(source string, targetURL *url.URL, proxyOrigin string) string {
	var importMap map[string]json.RawMessage
	if err := json.Unmarshal([]byte(source), &importMap); err != nil || importMap == nil {
		return source
	}

	rewriteSpecifier := func(specifier string) string {
		lower := strings.ToLower(specifier)
		if strings.HasPrefix(specifier, "/") || strings.HasPrefix(specifier, "./") ||
			strings.HasPrefix(specifier, "../") || strings.HasPrefix(lower, "https:") ||
			strings.HasPrefix(lower, "http:") {
			return toProxiedURL(specifier, targetURL, proxyOrigin)
		}
		return specifier
	}
	rewriteSpecifiers := func(entries json.RawMessage) json.RawMessage {
		var mappings map[string]json.RawMessage
		if err := json.Unmarshal(entries, &mappings); err != nil || mappings == nil {
			return entries
		}
		rewritten := make(map[string]json.RawMessage, len(mappings))
		for specifier, value := range mappings {
			var address string
			if json.Unmarshal(value, &address) == nil {
				if proxied := rewriteSpecifier(address); proxied != address {
					value, _ = json.Marshal(proxied)
				}
			}
			rewritten[rewriteSpecifier(specifier)] = value
		}
		result, _ := json.Marshal(rewritten)
		return result
	}

	if imports, ok := importMap["imports"]; ok {
		importMap["imports"] = rewriteSpecifiers(imports)
	}
	var scopes map[string]json.RawMessage
	if json.Unmarshal(importMap["scopes"], &scopes) == nil && scopes != nil {
		rewritten := make(map[string]json.RawMessage, len(scopes))
		for scope, entries := range scopes {
			rewritten[toProxiedURL(scope, targetURL, proxyOrigin)] = rewriteSpecifiers(entries)
		}
		importMap["scopes"], _ = json.Marshal(rewritten)
	}
	result, _ := json.Marshal(importMap)
	return string(result)
}

func rewriteCSS(cssStr string, targetURL *url.URL, proxyOrigin string) string {
	cssStr = reCSSUrl.ReplaceAllStringFunc(cssStr, func(m string) string {
		sub := reCSSUrl.FindStringSubmatch(m)
		if len(sub) < 4 {
			return m
		}
		return fmt.Sprintf("url(%s%s%s)", sub[1], toProxiedURL(sub[2], targetURL, proxyOrigin), sub[3])
	})
	cssStr = reCSSImport.ReplaceAllStringFunc(cssStr, func(m string) string {
		sub := reCSSImport.FindStringSubmatch(m)
		if len(sub) < 4 {
			return m
		}
		return fmt.Sprintf("@import %s%s%s", sub[1], toProxiedURL(sub[2], targetURL, proxyOrigin), sub[3])
	})
	return cssStr
}

func rewriteLocationSource(src string) string {
	src = reWinDocLoc.ReplaceAllString(src, "$1.__wpLocation")
	src = reBareLoc.ReplaceAllString(src, "${1}__wpLocation.$2")
	src = reAssignLoc.ReplaceAllString(src, "${1}__wpLocation$2")
	return src
}

// GitHub's bundled routers can read location through a local window reference.
func rewriteGitHubRouterLocation(source string) string {
	source = reTanStackPath.ReplaceAllStringFunc(source, func(match string) string {
		refs := reTanStackPath.FindStringSubmatch(match)
		window := refs[1]
		if window != refs[2] || window != refs[3] {
			return match
		}
		location := "(" + window + ".__wpLocation??" + window + ".location)"
		return strings.ReplaceAll(match, window+".location", location)
	})
	return reReactRouterPath.ReplaceAllString(source, "${1}(${2}.__wpLocation??${2}.location)")
}

// ======================= 请求头保真 =======================

func copyRequestHeaders(in *http.Request, out *http.Request, targetURL *url.URL, proxyOrigin string) {
	for k, vals := range in.Header {
		lk := strings.ToLower(k)
		if lk == "host" || lk == "cookie" || lk == "accept-encoding" ||
			lk == "connection" || lk == "upgrade" ||
			lk == "x-wp-profile" || lk == "x-wp-insecure" ||
			strings.HasPrefix(lk, "cf-") || strings.HasPrefix(lk, "x-forwarded-") ||
			strings.HasPrefix(lk, "sec-fetch-") {
			continue
		}
		for _, v := range vals {
			out.Header.Add(k, v)
		}
	}
	out.Host = targetURL.Host

	if ref := in.Header.Get("Referer"); ref != "" {
		if realRef := extractRealURLFromProxyRef(ref, proxyOrigin); realRef != "" {
			out.Header.Set("Referer", realRef)
		} else {
			out.Header.Set("Referer", targetURL.Scheme+"://"+targetURL.Host+"/")
		}
	}

	if in.Header.Get("Origin") != "" || (in.Method != http.MethodGet && in.Method != http.MethodHead) {
		out.Header.Set("Origin", targetURL.Scheme+"://"+targetURL.Host)
	}
}

func extractRealURLFromProxyRef(ref string, proxyOrigin string) string {
	trimmed := strings.TrimPrefix(ref, proxyOrigin)
	trimmed = strings.TrimPrefix(trimmed, "/")
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "https/") {
		return "https://" + trimmed[len("https/"):]
	}
	if strings.HasPrefix(lower, "http/") {
		return "http://" + trimmed[len("http/"):]
	}
	if strings.HasPrefix(lower, "https:/") && !strings.HasPrefix(lower, "https://") {
		trimmed = "https://" + strings.TrimLeft(trimmed[len("https:/"):], "/")
	} else if strings.HasPrefix(lower, "http:/") && !strings.HasPrefix(lower, "http://") {
		trimmed = "http://" + strings.TrimLeft(trimmed[len("http:/"):], "/")
	}
	if strings.HasPrefix(trimmed, "http://") || strings.HasPrefix(trimmed, "https://") {
		return trimmed
	}
	return ""
}

func copyAndSanitizeResponseHeaders(in http.Header, out http.Header, targetURL *url.URL, proxyOrigin string) {
	for k, vals := range in {
		lk := strings.ToLower(k)
		if lk == "content-security-policy" || lk == "content-security-policy-report-only" ||
			lk == "x-frame-options" || lk == "strict-transport-security" ||
			lk == "alt-svc" || lk == "clear-site-data" || lk == "set-cookie" ||
			lk == "transfer-encoding" || lk == "connection" {
			continue
		}
		for _, v := range vals {
			out.Add(k, v)
		}
	}

	if loc := out.Get("Location"); loc != "" {
		out.Set("Location", toProxiedURL(loc, targetURL, proxyOrigin))
	}
	if ref := out.Get("Refresh"); ref != "" {
		if idx := strings.Index(strings.ToLower(ref), "url="); idx != -1 {
			prefix := ref[:idx+4]
			rest := ref[idx+4:]
			out.Set("Refresh", prefix+toProxiedURL(rest, targetURL, proxyOrigin))
		}
	}
	out.Set("Access-Control-Allow-Origin", "*")
}

func isGoogleOrYouTube(host string) bool {
	return host == "google.com" || strings.HasSuffix(host, ".google.com") ||
		host == "youtube.com" || strings.HasSuffix(host, ".youtube.com")
}

// ======================= WebSocket 双向隧道 =======================

func isWebSocketUpgrade(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
}

func (s *ProxyServer) handleWebSocket(w http.ResponseWriter, r *http.Request, targetURL *url.URL, reqCtx proxyRequestContext) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "WebSocket hijacking not supported", http.StatusInternalServerError)
		return
	}

	addr := targetURL.Host
	isTLS := targetURL.Scheme == "https" || targetURL.Scheme == "wss"
	if !strings.Contains(addr, ":") {
		if isTLS {
			addr += ":443"
		} else {
			addr += ":80"
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	rawConn, err := dialThroughProxy(ctx, reqCtx.proxyURL, "tcp", addr)
	cancel()
	if err != nil {
		http.Error(w, "WebSocket upstream dial error: "+err.Error(), http.StatusBadGateway)
		return
	}

	var upstreamConn net.Conn = rawConn
	if isTLS {
		tlsConn := tls.Client(rawConn, &tls.Config{
			ServerName:         targetURL.Hostname(),
			InsecureSkipVerify: reqCtx.disableSSLVerify,
		})
		if err := tlsConn.Handshake(); err != nil {
			_ = rawConn.Close()
			http.Error(w, "WebSocket TLS handshake error: "+err.Error(), http.StatusBadGateway)
			return
		}
		upstreamConn = tlsConn
	}
	defer upstreamConn.Close()

	clientConn, clientBuf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	reqURI := targetURL.RequestURI()
	fmt.Fprintf(upstreamConn, "GET %s HTTP/1.1\r\n", reqURI)
	fmt.Fprintf(upstreamConn, "Host: %s\r\n", targetURL.Host)
	fmt.Fprintf(upstreamConn, "Origin: %s://%s\r\n",
		map[bool]string{true: "https", false: "http"}[isTLS], targetURL.Host)

	for k, vals := range r.Header {
		lk := strings.ToLower(k)
		if lk == "host" || lk == "origin" || lk == "cookie" || lk == "x-wp-profile" || lk == "x-wp-insecure" || strings.HasPrefix(lk, "cf-") {
			continue
		}
		for _, v := range vals {
			fmt.Fprintf(upstreamConn, "%s: %s\r\n", k, v)
		}
	}

	// Also attach matching profile cookies on WebSocket handshake!
	if s.store != nil {
		if matched, err := s.store.GetMatchingCookies(reqCtx.profileName, targetURL, true); err == nil && len(matched) > 0 {
			var pairs []string
			for _, c := range matched {
				pairs = append(pairs, c.Name+"="+c.Value)
			}
			fmt.Fprintf(upstreamConn, "Cookie: %s\r\n", strings.Join(pairs, "; "))
		}
	}
	fmt.Fprintf(upstreamConn, "\r\n")

	if buffered := clientBuf.Reader.Buffered(); buffered > 0 {
		_, _ = io.CopyN(upstreamConn, clientBuf, int64(buffered))
	}

	errCh := make(chan error, 2)
	go func() {
		_, err := io.Copy(upstreamConn, clientConn)
		errCh <- err
	}()
	go func() {
		_, err := io.Copy(clientConn, upstreamConn)
		errCh <- err
	}()
	<-errCh
}

// ======================= 鉴权与辅助函数 =======================

func (s *ProxyServer) isAuthorized(r *http.Request) bool {
	ph := s.getPasswordHash()
	if ph == "" {
		return true
	}
	c, err := r.Cookie("wp_auth")
	return err == nil && strings.EqualFold(c.Value, ph)
}

func (s *ProxyServer) handleAuthSubmit(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	pwd := r.FormValue("password")
	digest := r.FormValue("digest")
	if digest == "" && pwd != "" {
		digest = hashPassword(pwd)
	}
	ph := s.getPasswordHash()
	if ph == "" || strings.EqualFold(digest, ph) {
		http.SetCookie(w, &http.Cookie{
			Name:     "wp_auth",
			Value:    ph,
			Path:     "/",
			MaxAge:   7 * 86400,
			HttpOnly: false,
			SameSite: http.SameSiteLaxMode,
		})
		rawRedirect(w, "/", http.StatusFound)
		return
	}
	s.assets.RenderTemplate(w, http.StatusUnauthorized, "auth.html", authTemplateData{IsError: true})
}

func isNavigationRequest(r *http.Request) bool {
	if strings.EqualFold(r.Header.Get("Sec-Fetch-Mode"), "navigate") ||
		strings.EqualFold(r.Header.Get("Sec-Fetch-Dest"), "document") {
		return true
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	return strings.Contains(accept, "text/html")
}

func isStaticSubresource(r *http.Request, u *url.URL) bool {
	dest := strings.ToLower(r.Header.Get("Sec-Fetch-Dest"))
	switch dest {
	case "script", "style", "image", "font", "audio", "video", "track":
		return true
	case "document", "iframe":
		return false
	}
	return reStaticExt.MatchString(path.Base(u.Path))
}

func getProxyOrigin(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

// ======================= 启动入口 =======================

func resolveResourceDir() string {
	if v := strings.TrimSpace(os.Getenv("RESOURCE")); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv("ASSET_DIR")); v != "" {
		return v
	}
	return "."
}

func resolveDataDir() string {
	if v := strings.TrimSpace(os.Getenv("DATA")); v != "" {
		return v
	}
	return "./data"
}

func main() {
	dataDir := resolveDataDir()
	resourceDir := resolveResourceDir()

	store, err := OpenStore(dataDir)
	if err != nil {
		log.Fatalf("初始化数据库失败: %v", err)
	}
	defer store.Close()

	// PORT and PASSWORD env vars are read ONLY on first initialization and persisted in SQLite.
	port, passwordHash, err := store.InitBootstrap(os.Getenv("PORT"), os.Getenv("PASSWORD"))
	if err != nil {
		log.Fatalf("初始化系统配置失败: %v", err)
	}

	assets, err := NewAssetLoader(resourceDir)
	if err != nil {
		log.Fatalf("初始化资源文件失败: %v", err)
	}

	rdpMgr := NewWebRDPManager(resourceDir)
	defer rdpMgr.Stop()

	srv := NewProxyServer(passwordHash, store, assets, rdpMgr)
	addr := ":" + port
	httpSrv := &http.Server{
		Addr:    addr,
		Handler: srv,
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		rdpMgr.Stop()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(ctx)
	}()

	log.Printf("WebVPN (v3.0) listening on http://localhost%s (data: %s, resource: %s, password enabled: %v)",
		addr, dataDir, resourceDir, passwordHash != "")
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("server error: %v", err)
	}
}
