package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	HookVersion       = "2.9"
	MaxHTMLRewriteLen = 2 * 1024 * 1024 // 2MB: HTML 缓冲重写上限，超出则流式透传
	MaxAssetRewrite   = 4 * 1024 * 1024 // 4MB: CSS/JS 缓冲重写上限
	BrowserCacheCC    = "public, max-age=600, stale-while-revalidate=604800"
	StaticCacheTTL    = 4 * time.Hour
	CookiePrefix      = "__wp_c_"
)

// rawRedirect 直接写入 Location 响应头，防止 http.Redirect 调用 path.Clean 把 "https://" 压缩成 "https:/"
func rawRedirect(w http.ResponseWriter, location string, code int) {
	w.Header().Set("Location", location)
	w.WriteHeader(code)
}

// ======================= 磁盘资源与模板热加载管理器 =======================

type AssetLoader struct {
	baseDir string
	mu      sync.RWMutex

	hookBody  []byte
	hookMtime time.Time

	tpls      map[string]*template.Template
	tplMtimes map[string]time.Time
}

func NewAssetLoader(baseDir string) (*AssetLoader, error) {
	loader := &AssetLoader{
		baseDir:   baseDir,
		tpls:      make(map[string]*template.Template),
		tplMtimes: make(map[string]time.Time),
	}
	// 启动时校验文件是否存在并预热加载
	if _, err := loader.GetHookJS(); err != nil {
		return nil, fmt.Errorf("加载 static/hook.js 失败: %w", err)
	}
	for _, name := range []string{"home.html", "auth.html"} {
		if _, err := loader.getTemplate(name); err != nil {
			return nil, fmt.Errorf("加载 templates/%s 失败: %w", name, err)
		}
	}
	return loader, nil
}

func (a *AssetLoader) GetHookJS() ([]byte, error) {
	fp := filepath.Join(a.baseDir, "static", "hook.js")
	info, err := os.Stat(fp)
	if err != nil {
		return nil, err
	}

	a.mu.RLock()
	if a.hookBody != nil && info.ModTime().Equal(a.hookMtime) {
		body := a.hookBody
		a.mu.RUnlock()
		return body, nil
	}
	a.mu.RUnlock()

	data, err := os.ReadFile(fp)
	if err != nil {
		return nil, err
	}

	a.mu.Lock()
	a.hookBody = data
	a.hookMtime = info.ModTime()
	a.mu.Unlock()
	return data, nil
}

func (a *AssetLoader) getTemplate(name string) (*template.Template, error) {
	fp := filepath.Join(a.baseDir, "templates", name)
	info, err := os.Stat(fp)
	if err != nil {
		return nil, err
	}

	a.mu.RLock()
	if tpl, ok := a.tpls[name]; ok && info.ModTime().Equal(a.tplMtimes[name]) {
		a.mu.RUnlock()
		return tpl, nil
	}
	a.mu.RUnlock()

	tpl, err := template.ParseFiles(fp)
	if err != nil {
		return nil, err
	}

	a.mu.Lock()
	a.tpls[name] = tpl
	a.tplMtimes[name] = info.ModTime()
	a.mu.Unlock()
	return tpl, nil
}

func (a *AssetLoader) RenderTemplate(w http.ResponseWriter, status int, name string, data any) {
	tpl, err := a.getTemplate(name)
	if err != nil {
		http.Error(w, "Template load error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	if err := tpl.Execute(&buf, data); err != nil {
		http.Error(w, "Template render error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// ======================= 内存边缘缓存层 (v2.4 Cache API 等价实现) =======================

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
	password     string
	passwordHash string
	assets       *AssetLoader
	httpClient   *http.Client
}

type homeTemplateData struct {
	LastTarget      string
	LastTargetClean string
}

type authTemplateData struct {
	IsError bool
}

func NewProxyServer(password string, assets *AssetLoader) *ProxyServer {
	var hash string
	if password != "" {
		sum := sha256.Sum256([]byte(password))
		hash = hex.EncodeToString(sum[:])
	}
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          200,
		MaxIdleConnsPerHost:   20,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DisableCompression:    true,
	}
	return &ProxyServer{
		password:     password,
		passwordHash: hash,
		assets:       assets,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   60 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (s *ProxyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 1. robots.txt 恒定禁止收录 (v2.5)
	if r.URL.Path == "/robots.txt" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("User-agent: *\nDisallow: /\n"))
		return
	}

	// 2. 恶意爬虫 UA 拦截 (v2.5)
	if reBadCrawlers.MatchString(r.Header.Get("User-Agent")) && !s.isAuthorized(r) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	// 3. 客户端 Hook 脚本 (从 static/hook.js 读取)
	if r.URL.Path == "/__wp/hook.js" {
		hookJS, err := s.assets.GetHookJS()
		if err != nil {
			http.Error(w, "Failed to load hook.js", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=604800, immutable")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(hookJS)
		return
	}

	// 4. 访问密码校验与登录提交 (渲染 templates/auth.html)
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

	// 5. 首页与固定入口 (渲染 templates/home.html)
	if (r.URL.Path == "/" && r.URL.RawQuery == "") || r.URL.Path == "/__wp/home" {
		lastTarget := ""
		if c, err := r.Cookie("wp_last"); err == nil {
			if decoded, err := url.QueryUnescape(c.Value); err == nil {
				lastTarget = decoded
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		s.assets.RenderTemplate(w, http.StatusOK, "home.html", homeTemplateData{
			LastTarget:      lastTarget,
			LastTargetClean: strings.TrimRight(lastTarget, "/"),
		})
		return
	}

	// 6. 解析目标 URL 与规范化 302 重定向
	targetURL, needCanonicalRedirect := s.resolveTargetURL(r)
	if targetURL == nil {
		rawRedirect(w, "/__wp/home", http.StatusFound)
		return
	}

	if needCanonicalRedirect && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		canonicalPath := "/" + targetURL.String()
		rawRedirect(w, canonicalPath, http.StatusFound)
		return
	}

	// 7. WebSocket 握手与双向隧道转发
	if isWebSocketUpgrade(r) {
		s.handleWebSocket(w, r, targetURL)
		return
	}

	// 8. 常规 HTTP/HTTPS 代理处理
	s.handleHTTPProxy(w, r, targetURL)
}

// ======================= 路由解析与规范化 =======================

func (s *ProxyServer) resolveTargetURL(r *http.Request) (*url.URL, bool) {
	rawPath := r.URL.EscapedPath()
	if rawPath == "" {
		rawPath = r.URL.Path
	}
	rawQuery := r.URL.RawQuery

	if r.URL.Path == "/" && r.URL.Query().Get("url") != "" {
		u := normalizeInputURL(r.URL.Query().Get("url"))
		if u != nil {
			return u, true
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
			needsRedirect := false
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
				rel, err := url.Parse(r.URL.RequestURI())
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

// ======================= 核心 HTTP 代理与三层缓存 =======================

func (s *ProxyServer) handleHTTPProxy(w http.ResponseWriter, r *http.Request, targetURL *url.URL) {
	proxyOrigin := getProxyOrigin(r)
	isStaticSub := isStaticSubresource(r, targetURL)
	useStaticCache := isStaticSub && r.Method == http.MethodGet && r.Header.Get("Range") == ""
	cacheKey := r.Method + ":" + targetURL.String()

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

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), r.Body)
	if err != nil {
		http.Error(w, "Invalid upstream request: "+err.Error(), http.StatusBadGateway)
		return
	}

	// NewRequest cannot infer the size of an incoming streaming body.
	outReq.ContentLength = r.ContentLength
	copyRequestHeaders(r, outReq, targetURL, proxyOrigin)
	dest := r.Header.Get("Sec-Fetch-Dest")
	ext := strings.ToLower(path.Ext(targetURL.Path))
	if useStaticCache && (dest == "script" || dest == "style" || ext == ".js" || ext == ".mjs" || ext == ".css") {
		// Upstream validators describe the original resource, while the proxy changes its bytes.
		outReq.Header.Del("If-None-Match")
		outReq.Header.Del("If-Modified-Since")
	}
	restoreUpstreamCookies(r, outReq, targetURL)
	outReq.Header.Set("Accept-Encoding", "gzip")

	resp, err := s.httpClient.Do(outReq)
	if err != nil {
		http.Error(w, "Upstream fetch error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	outHeader := make(http.Header)
	copyAndSanitizeResponseHeaders(resp.Header, outHeader, targetURL, proxyOrigin)
	cacheResponse := useStaticCache && resp.StatusCode == http.StatusOK && resp.Header.Get("Content-Range") == ""

	if !isStaticSub {
		rewriteSetCookies(resp.Header.Values("Set-Cookie"), outHeader, targetURL, r.TLS != nil)
	}

	if isNavigationRequest(r) && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		originVal := url.QueryEscape(targetURL.Scheme + "://" + targetURL.Host)
		outHeader.Add("Set-Cookie", fmt.Sprintf("wp_last=%s; Path=/; Max-Age=604800; SameSite=Lax", originVal))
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
		rewritten = []byte(rewriteHTML(string(plainBytes), targetURL, proxyOrigin))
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

// ======================= HTML / CSS / JS 重写引擎 (v2.6) =======================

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
	if strings.HasPrefix(trimmed, proxyOrigin+"/http://") ||
		strings.HasPrefix(trimmed, proxyOrigin+"/https://") ||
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
	return "/" + resolved.String()
}

// URL tokens may contain commas (for example data URLs). Only trailing commas
// or a comma after a descriptor end a candidate.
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

	hookTag := fmt.Sprintf(`<script src="/__wp/hook.js?v=%s" data-target="%s"></script>`,
		HookVersion, template.HTMLEscapeString(targetURL.String()))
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

// ======================= 请求头保真与 Cookie 父域链 (v2.1) =======================

func copyRequestHeaders(in *http.Request, out *http.Request, targetURL *url.URL, proxyOrigin string) {
	for k, vals := range in.Header {
		lk := strings.ToLower(k)
		if lk == "host" || lk == "cookie" || lk == "accept-encoding" ||
			lk == "connection" || lk == "upgrade" ||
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
	if strings.HasPrefix(trimmed, "https:/") && !strings.HasPrefix(trimmed, "https://") {
		trimmed = "https://" + strings.TrimLeft(trimmed[len("https:/"):], "/")
	} else if strings.HasPrefix(trimmed, "http:/") && !strings.HasPrefix(trimmed, "http://") {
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

func rewriteSetCookies(rawCookies []string, outHeader http.Header, targetURL *url.URL, isHTTPS bool) {
	host := strings.ToLower(targetURL.Hostname())
	for _, raw := range rawCookies {
		parts := strings.Split(raw, ";")
		if len(parts) == 0 {
			continue
		}
		kv := strings.SplitN(strings.TrimSpace(parts[0]), "=", 2)
		if len(kv) != 2 {
			continue
		}
		cName, cVal := kv[0], kv[1]
		domainKey := host
		var keptAttrs []string

		for _, attr := range parts[1:] {
			attr = strings.TrimSpace(attr)
			if attr == "" {
				continue
			}
			akv := strings.SplitN(attr, "=", 2)
			aName := strings.ToLower(strings.TrimSpace(akv[0]))
			switch aName {
			case "domain":
				if len(akv) == 2 {
					d := strings.ToLower(strings.TrimSpace(akv[1]))
					d = strings.TrimPrefix(d, ".")
					if d != "" && (host == d || strings.HasSuffix(host, "."+d)) {
						domainKey = "." + d
					}
				}
			case "path":
				keptAttrs = append(keptAttrs, "Path=/")
			case "samesite", "secure", "partitioned":
			default:
				keptAttrs = append(keptAttrs, attr)
			}
		}

		encodedDomain := strings.ReplaceAll(domainKey, ".", "_")
		if strings.HasPrefix(domainKey, ".") {
			encodedDomain = "dot" + encodedDomain
		}
		proxiedName := fmt.Sprintf("%s%s__%s", CookiePrefix, encodedDomain, cName)
		finalCookie := fmt.Sprintf("%s=%s; Path=/", proxiedName, cVal)
		for _, a := range keptAttrs {
			if !strings.HasPrefix(strings.ToLower(a), "path=") {
				finalCookie += "; " + a
			}
		}
		if isHTTPS {
			finalCookie += "; SameSite=None; Secure"
		} else {
			finalCookie += "; SameSite=Lax"
		}
		outHeader.Add("Set-Cookie", finalCookie)
	}
}

func restoreUpstreamCookies(in *http.Request, out *http.Request, targetURL *url.URL) {
	host := strings.ToLower(targetURL.Hostname())
	allowedKeys := buildParentDomainKeys(host)

	cookieMap := make(map[string]string)
	for _, c := range in.Cookies() {
		if !strings.HasPrefix(c.Name, CookiePrefix) {
			continue
		}
		rest := strings.TrimPrefix(c.Name, CookiePrefix)
		idx := strings.Index(rest, "__")
		if idx == -1 {
			continue
		}
		domKey, realName := rest[:idx], rest[idx+2:]
		if allowedKeys[domKey] && realName != "" {
			cookieMap[realName] = c.Value
		}
	}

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

func buildParentDomainKeys(host string) map[string]bool {
	keys := make(map[string]bool)
	exact := strings.ReplaceAll(host, ".", "_")
	keys[exact] = true
	keys["dot_"+exact] = true

	parts := strings.Split(host, ".")
	for i := 0; i < len(parts)-1; i++ {
		parent := strings.Join(parts[i:], "_")
		keys["dot_"+parent] = true
	}
	return keys
}

func isGoogleOrYouTube(host string) bool {
	return host == "google.com" || strings.HasSuffix(host, ".google.com") ||
		host == "youtube.com" || strings.HasSuffix(host, ".youtube.com")
}

// ======================= WebSocket 双向隧道 =======================

func isWebSocketUpgrade(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
}

func (s *ProxyServer) handleWebSocket(w http.ResponseWriter, r *http.Request, targetURL *url.URL) {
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

	var upstreamConn net.Conn
	var err error
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	if isTLS {
		upstreamConn, err = tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
			ServerName: targetURL.Hostname(),
		})
	} else {
		upstreamConn, err = dialer.Dial("tcp", addr)
	}
	if err != nil {
		http.Error(w, "WebSocket upstream dial error: "+err.Error(), http.StatusBadGateway)
		return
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
		if lk == "host" || lk == "origin" || strings.HasPrefix(lk, "cf-") {
			continue
		}
		for _, v := range vals {
			fmt.Fprintf(upstreamConn, "%s: %s\r\n", k, v)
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
	if s.passwordHash == "" {
		return true
	}
	c, err := r.Cookie("wp_auth")
	return err == nil && strings.EqualFold(c.Value, s.passwordHash)
}

func (s *ProxyServer) handleAuthSubmit(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	pwd := r.FormValue("password")
	digest := r.FormValue("digest")
	if digest == "" && pwd != "" {
		sum := sha256.Sum256([]byte(pwd))
		digest = hex.EncodeToString(sum[:])
	}
	if strings.EqualFold(digest, s.passwordHash) {
		http.SetCookie(w, &http.Cookie{
			Name:     "wp_auth",
			Value:    s.passwordHash,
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

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8787"
	}
	password := os.Getenv("PASSWORD")
	assetDir := os.Getenv("ASSET_DIR")
	if assetDir == "" {
		assetDir = "."
	}

	assets, err := NewAssetLoader(assetDir)
	if err != nil {
		log.Fatalf("初始化资源文件失败: %v", err)
	}

	srv := NewProxyServer(password, assets)
	addr := ":" + port
	log.Printf("Webvpn (Go v2.6) listening on http://localhost%s (assets: %s, password enabled: %v)",
		addr, assetDir, password != "")
	if err := http.ListenAndServe(addr, srv); err != nil {
		log.Fatalf("server error: %v", err)
	}
}
