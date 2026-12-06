package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	HookVersion       = "2.6"
	MaxHTMLRewriteLen = 2 * 1024 * 1024 // 2MB: HTML 缓冲重写上限，超出则流式透传
	MaxAssetRewrite   = 4 * 1024 * 1024 // 4MB: CSS/JS 缓冲重写上限
	BrowserCacheCC    = "public, max-age=600, stale-while-revalidate=604800"
	CookiePrefix      = "__wp_c_"
)

// rawRedirect 直接写入 Location 响应头，避免 Go 标准库 http.Redirect 内部调用 path.Clean 把 "https://" 压缩成 "https:/"
func rawRedirect(w http.ResponseWriter, location string, code int) {
	w.Header().Set("Location", location)
	w.WriteHeader(code)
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
	if len(body) > MaxAssetRewrite || ttl <= 0 {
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

	// HTML 属性剥离与重写
	reStripIntegrity = regexp.MustCompile(`(?i)\s+(integrity|crossorigin|nonce)\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)`)
	reStripCSPMeta   = regexp.MustCompile(`(?i)<meta[^>]+http-equiv\s*=\s*["']?Content-Security-Policy["']?[^>]*>`)
	reHTMLAttr       = regexp.MustCompile(`(?i)\b(href|src|action|formaction|poster|data)\s*=\s*("([^"]*)"|'([^']*)')`)
	reSrcsetAttr     = regexp.MustCompile(`(?i)\bsrcset\s*=\s*("([^"]*)"|'([^']*)')`)
	reMetaRefresh    = regexp.MustCompile(`(?i)(<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]+content\s*=\s*["']\s*\d+\s*;\s*url=)([^"'>]+)(["'])`)
	reHeadTag        = regexp.MustCompile(`(?i)<head(\s[^>]*)?>`)

	// CSS url() 与 @import 重写
	reCSSUrl    = regexp.MustCompile(`(?i)url\(\s*(['"]?)([^'")]+)(['"]?)\s*\)`)
	reCSSImport = regexp.MustCompile(`(?i)@import\s+(['"])([^'"]+)(['"])`)

	// v2.6 源码级 location 替换
	reWinDocLoc = regexp.MustCompile(`\b(window|document|self|globalThis)\.location\b`)
	reBareLoc   = regexp.MustCompile(`(^|[^\w$.])location\.(href|replace|assign|reload|origin|protocol|host|hostname|port|pathname|search|hash)\b`)
	reAssignLoc = regexp.MustCompile(`(^|[^\w$.])location(\s*=\s*[^=])`)
)

// ======================= 主服务与配置 =======================

type ProxyServer struct {
	password     string
	passwordHash string
	httpClient   *http.Client
}

func NewProxyServer(password string) *ProxyServer {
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

	// 3. 客户端 Hook 脚本 (v2.3 长缓存 + 版本化)
	if r.URL.Path == "/__wp/hook.js" {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=604800, immutable")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(clientHookJS))
		return
	}

	// 4. 访问密码校验与登录提交 (v2.5 分级拒绝)
	if r.URL.Path == "/__wp/auth" && r.Method == http.MethodPost {
		s.handleAuthSubmit(w, r)
		return
	}
	if !s.isAuthorized(r) {
		if isNavigationRequest(r) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(renderAuthPage(false)))
		} else {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"unauthorized","message":"Password required"}`))
		}
		return
	}

	// 5. 首页与固定入口 (v2.2 根路径恒定首页)
	if (r.URL.Path == "/" && r.URL.RawQuery == "") || r.URL.Path == "/__wp/home" {
		lastTarget := ""
		if c, err := r.Cookie("wp_last"); err == nil {
			if decoded, err := url.QueryUnescape(c.Value); err == nil {
				lastTarget = decoded
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(renderHomePage(lastTarget)))
		return
	}

	// 6. 解析目标 URL 与规范化 302 重定向 (v2.5 / v2.6)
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

	// 兼容入口 1: /?url=xxx -> 302 到根路径规范形式
	if r.URL.Path == "/" && r.URL.Query().Get("url") != "" {
		u := normalizeInputURL(r.URL.Query().Get("url"))
		if u != nil {
			return u, true
		}
	}

	// 兼容入口 2: /p/<encoded_or_raw> -> 302 到根路径规范形式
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

	// 主入口 (v2.6): /https://target.com/path 或单斜杠 /https:/target.com/path
	trimmed := strings.TrimPrefix(rawPath, "/")
	lowerTrimmed := strings.ToLower(trimmed)
	if strings.HasPrefix(lowerTrimmed, "http://") || strings.HasPrefix(lowerTrimmed, "https://") ||
		strings.HasPrefix(lowerTrimmed, "http:/") || strings.HasPrefix(lowerTrimmed, "https:/") {

		// 单斜杠塌缩在内存中静默还原为双斜杠，直接代理，不触发 302 循环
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
			// 仅当协议或 Host 含大写字母时才执行 302 规范化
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

	// 无协议域名入口: /wikipedia.org/wiki/Go -> 302 到 /https://wikipedia.org/wiki/Go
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

	// 非根裸路径兜底: 读取 wp_last cookie 拼接 (如 /favicon.ico, /api/data)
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
	cacheKey := r.Method + ":" + targetURL.String()

	// 1. 显式边缘缓存查询 (v2.4)
	if isStaticSub && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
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

	// 2. 构造上游请求与请求头保真 (v2.1)
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), r.Body)
	if err != nil {
		http.Error(w, "Invalid upstream request: "+err.Error(), http.StatusBadGateway)
		return
	}

	copyRequestHeaders(r, outReq, targetURL, proxyOrigin)
	restoreUpstreamCookies(r, outReq, targetURL)
	outReq.Header.Set("Accept-Encoding", "gzip")

	resp, err := s.httpClient.Do(outReq)
	if err != nil {
		http.Error(w, "Upstream fetch error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	// 3. 响应头清理与重写
	outHeader := make(http.Header)
	copyAndSanitizeResponseHeaders(resp.Header, outHeader, targetURL, proxyOrigin)

	// 4. Set-Cookie 父域转换
	if !isStaticSub {
		rewriteSetCookies(resp.Header.Values("Set-Cookie"), outHeader, targetURL, r.TLS != nil)
	}

	// 更新 wp_last 导航 Cookie (仅顶层导航更新)
	if isNavigationRequest(r) && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		originVal := url.QueryEscape(targetURL.Scheme + "://" + targetURL.Host)
		outHeader.Add("Set-Cookie", fmt.Sprintf("wp_last=%s; Path=/; Max-Age=604800; SameSite=Lax", originVal))
	}

	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	needsHTMLRewrite := strings.Contains(contentType, "text/html") || strings.Contains(contentType, "application/xhtml+xml")
	needsCSSRewrite := strings.Contains(contentType, "text/css")
	needsJSRewrite := strings.Contains(contentType, "javascript") || strings.Contains(contentType, "ecmascript")

	// 5. 非重写类资源：Gzip 压缩体连头带体直通 (v2.4)
	if !needsHTMLRewrite && !needsCSSRewrite && !needsJSRewrite {
		if isStaticSub {
			outHeader.Set("Cache-Control", BrowserCacheCC)
			outHeader.Set("X-Cache", "MISS")
		}
		for k, vals := range outHeader {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}

		if isStaticSub && r.Method == http.MethodGet && resp.ContentLength < MaxAssetRewrite {
			bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, MaxAssetRewrite+1))
			if err == nil && len(bodyBytes) <= MaxAssetRewrite {
				defaultCache.Set(cacheKey, resp.StatusCode, outHeader, bodyBytes, selectEdgeTTL(resp.StatusCode))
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

	// 6. 需要重写的资源 (HTML / CSS / JS)：读取并自适应魔数解压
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

	// 魔数探测解压 (0x1f 0x8b)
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

	var rewritten []byte
	switch {
	case needsHTMLRewrite:
		outHeader.Set("Cache-Control", "no-store")
		rewritten = []byte(rewriteHTML(string(plainBytes), targetURL, proxyOrigin))
	case needsCSSRewrite:
		rewritten = []byte(rewriteCSS(string(plainBytes), targetURL, proxyOrigin))
	case needsJSRewrite:
		rewritten = []byte(rewriteLocationSource(string(plainBytes)))
	}

	if isStaticSub {
		outHeader.Set("Cache-Control", BrowserCacheCC)
		outHeader.Set("X-Cache", "MISS")
		if r.Method == http.MethodGet {
			defaultCache.Set(cacheKey, resp.StatusCode, outHeader, rewritten, selectEdgeTTL(resp.StatusCode))
		}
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
		if len(sub) < 5 {
			return m
		}
		quote := string(sub[1][0])
		val := sub[2]
		if val == "" {
			val = sub[3]
		}
		parts := strings.Split(val, ",")
		var outParts []string
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			fields := strings.Fields(p)
			fields[0] = toProxiedURL(fields[0], targetURL, proxyOrigin)
			outParts = append(outParts, strings.Join(fields, " "))
		}
		return fmt.Sprintf(`srcset=%s%s%s`, quote, strings.Join(outParts, ", "), quote)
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

	hookTag := fmt.Sprintf(`<script src="/__wp/hook.js?v=%s" data-target="%s"></script>`,
		HookVersion, htmlEscape(targetURL.String()))
	if loc := reHeadTag.FindStringIndex(htmlStr); loc != nil {
		htmlStr = htmlStr[:loc[1]] + hookTag + htmlStr[loc[1]:]
	} else {
		htmlStr = hookTag + htmlStr
	}
	return htmlStr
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
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(renderAuthPage(true)))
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

func selectEdgeTTL(status int) time.Duration {
	switch {
	case status >= 200 && status < 300:
		return 4 * time.Hour
	case status >= 300 && status < 400:
		return 1 * time.Hour
	default:
		return 60 * time.Second
	}
}

func getProxyOrigin(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func htmlEscape(s string) string {
	r := strings.NewReplacer(`&`, `&amp;`, `"`, `&quot;`, `<`, `&lt;`, `>`, `&gt;`)
	return r.Replace(s)
}

// ======================= 客户端 Hook 脚本 (v2.6) =======================

const clientHookJS = `(function() {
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

  ['URL', 'documentURI', 'baseURI'].forEach(prop => {
    try {
      Object.defineProperty(Document.prototype, prop, {
        configurable: true,
        get() { return unwrapURL(location.href); }
      });
    } catch (e) {}
  });

  const origFetch = window.fetch;
  if (origFetch) {
    window.fetch = function(input, init) {
      if (typeof input === 'string') {
        input = wrapURL(input);
      } else if (input instanceof URL) {
        input = wrapURL(input.href);
      } else if (input && typeof input.url === 'string') {
        input = new Request(wrapURL(input.url), input);
      }
      return origFetch.call(this, input, init);
    };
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

  ['pushState', 'replaceState'].forEach(fn => {
    const orig = History.prototype[fn];
    History.prototype[fn] = function(state, title, url) {
      return orig.call(this, state, title, url ? wrapURL(String(url)) : url);
    };
  });

  const urlAttrs = new Set(['href', 'src', 'action', 'formaction', 'poster', 'data']);
  const origSetAttr = Element.prototype.setAttribute;
  Element.prototype.setAttribute = function(name, val) {
    const ln = String(name).toLowerCase();
    if (ln === 'integrity' || ln === 'crossorigin' || ln === 'nonce') return;
    if (urlAttrs.has(ln)) val = wrapURL(String(val));
    return origSetAttr.call(this, name, val);
  };

  function rewriteNodeTree(root) {
    if (!root || root.nodeType !== 1) return;
    const nodes = [root, ...(root.querySelectorAll ? root.querySelectorAll('*') : [])];
    for (const el of nodes) {
      if (el.hasAttribute('integrity')) el.removeAttribute('integrity');
      if (el.hasAttribute('crossorigin')) el.removeAttribute('crossorigin');
      for (const attr of urlAttrs) {
        if (el.hasAttribute(attr)) {
          const v = el.getAttribute(attr);
          const w = wrapURL(v);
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
`

// ======================= 内置 UI 页面 (首页 & 密码页) =======================

func renderHomePage(lastTarget string) string {
	resumeBlock := ""
	if lastTarget != "" {
		escaped := htmlEscape(lastTarget)
		resumeBlock = fmt.Sprintf(`<div class="resume">上次访问：<a href="/%s/">继续访问 %s →</a></div>`, strings.TrimRight(escaped, "/"), escaped)
	}
	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Web Proxy Pro (Go Edition)</title>
<style>
  *{box-sizing:border-box}
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0f172a;color:#f8fafc;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;padding:20px}
  .card{width:100%%;max-width:560px;background:#1e293b;border:1px solid #334155;border-radius:16px;padding:32px;box-shadow:0 20px 40px rgba(0,0,0,.4)}
  h1{margin:0 0 8px;font-size:24px;font-weight:700}
  p.sub{margin:0 0 24px;color:#94a3b8;font-size:14px}
  form{display:flex;gap:10px}
  input[type=text]{flex:1;padding:12px 16px;border-radius:10px;border:1px solid #475569;background:#0f172a;color:#f8fafc;font-size:15px;outline:none}
  input[type=text]:focus{border-color:#38bdf8}
  button{padding:12px 22px;border-radius:10px;border:none;background:#0284c7;color:#fff;font-weight:600;font-size:15px;cursor:pointer}
  button:hover{background:#0369a1}
  .links{margin-top:20px;display:flex;gap:10px;flex-wrap:wrap}
  .links a{padding:6px 12px;border-radius:8px;background:#334155;color:#e2e8f0;text-decoration:none;font-size:13px}
  .links a:hover{background:#475569}
  .resume{margin-top:16px;padding:10px 14px;border-radius:8px;background:rgba(56,189,248,.12);font-size:13px;color:#bae6fd}
  .resume a{color:#38bdf8;font-weight:600;text-decoration:none}
</style>
</head>
<body>
<div class="card">
  <h1>Web Proxy Pro <span style="font-size:13px;color:#38bdf8;font-weight:500">v2.6 Go</span></h1>
  <p class="sub">输入任意网址或直接使用 <code>/https://目标域名/</code> 访问</p>
  <form id="f">
    <input id="u" type="text" placeholder="例如 https://www.wikipedia.org 或 github.com" autofocus required>
    <button type="submit">立即访问</button>
  </form>
  %s
  <div class="links">
    <a href="/https://www.wikipedia.org/">Wikipedia</a>
    <a href="/https://github.com/">GitHub</a>
    <a href="/https://www.google.com/">Google</a>
    <a href="/https://duckduckgo.com/">DuckDuckGo</a>
    <a href="/https://news.ycombinator.com/">Hacker News</a>
  </div>
</div>
<script>
document.getElementById('f').addEventListener('submit', function(e) {
  e.preventDefault();
  var v = document.getElementById('u').value.trim();
  if (!v) return;
  if (!/^https?:\/\//i.test(v)) v = 'https://' + v;
  location.href = '/' + v;
});
</script>
</body>
</html>`, resumeBlock)
}

func renderAuthPage(isError bool) string {
	errBanner := ""
	if isError {
		errBanner = `<div style="margin-bottom:14px;padding:10px;border-radius:8px;background:#7f1d1d;color:#fecaca;font-size:13px">密码错误，请重新输入</div>`
	}
	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>需要访问密码 - Web Proxy Pro</title>
<style>
  *{box-sizing:border-box}
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0f172a;color:#f8fafc;font-family:-apple-system,BlinkMacSystemFont,sans-serif;padding:20px}
  .card{width:100%%;max-width:400px;background:#1e293b;border:1px solid #334155;border-radius:16px;padding:28px}
  h2{margin:0 0 8px;font-size:20px}
  p{margin:0 0 18px;color:#94a3b8;font-size:13px}
  input{width:100%%;padding:12px;border-radius:8px;border:1px solid #475569;background:#0f172a;color:#fff;margin-bottom:12px}
  button{width:100%%;padding:12px;border-radius:8px;border:none;background:#0284c7;color:#fff;font-weight:600;cursor:pointer}
</style>
</head>
<body>
<div class="card">
  <h2>受保护的代理节点</h2>
  <p>请输入访问密码（验证通过后 7 天内免验证）</p>
  %s
  <form id="af" method="POST" action="/__wp/auth">
    <input id="p" type="password" name="password" placeholder="输入访问密码" autofocus required>
    <input id="d" type="hidden" name="digest">
    <button type="submit">验证并继续</button>
  </form>
</div>
<script>
document.getElementById('af').addEventListener('submit', async function(e) {
  if (window.crypto && crypto.subtle) {
    e.preventDefault();
    const pwd = document.getElementById('p').value;
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(pwd));
    const hex = Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
    document.getElementById('d').value = hex;
    document.getElementById('p').value = '';
    this.submit();
  }
});
</script>
</body>
</html>`, errBanner)
}

// ======================= 启动入口 =======================

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8787"
	}
	password := os.Getenv("PASSWORD")

	srv := NewProxyServer(password)
	addr := ":" + port
	log.Printf("Cloudflare-Web-Proxy-Pro (Go v2.6) listening on http://localhost%s (password enabled: %v)", addr, password != "")
	if err := http.ListenAndServe(addr, srv); err != nil {
		log.Fatalf("server error: %v", err)
	}
}
