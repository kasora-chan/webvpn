package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestRewriteHTMLImportMap(t *testing.T) {
	target := &url.URL{Scheme: "https", Host: "github.com", Path: "/owner/repo"}
	const otherScript = `<script data-type="importmap" type="application/json">{"imports":{"react":"https://cdn.example/react.js"}}</script>`
	const invalidMap = `<script type="importmap">{invalid}</script>`
	const source = `<head><script id="modules" type=importmap>
		{"imports":{"react":"https://cdn.example/react.js","./alias":"./module.js","blocked":null,"invalid":"bare"},
		"scopes":{"https://cdn.example/":{"react":"/vendor/react.js"}}}
	</script>` + otherScript + invalidMap + `</head>`

	html := rewriteHTML(source, target, "https://proxy.example")
	if !strings.Contains(html, otherScript) || !strings.Contains(html, invalidMap) {
		t.Fatalf("other script or invalid map was changed: %s", html)
	}
	_, rest, found := strings.Cut(html, `<script id="modules" type=importmap>`)
	if !found {
		t.Fatal("import map script is missing")
	}
	data, _, _ := strings.Cut(rest, "</script>")
	var got struct {
		Imports map[string]json.RawMessage
		Scopes  map[string]map[string]string
	}
	if err := json.Unmarshal([]byte(data), &got); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		"react":                         `"/https/cdn.example/react.js"`,
		"/https/github.com/owner/alias": `"/https/github.com/owner/module.js"`,
		"blocked":                       "null",
		"invalid":                       `"bare"`,
	} {
		if value := string(got.Imports[key]); value != want {
			t.Errorf("imports[%q] = %s, want %s", key, value, want)
		}
	}
	if value := got.Scopes["/https/cdn.example/"]["react"]; value != "/https/github.com/vendor/react.js" {
		t.Errorf("scoped react address = %q", value)
	}
}

type testTransport func(*http.Request) (*http.Response, error)

func (transport testTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func TestProxyRewritesGitHubRouterLocation(t *testing.T) {
	const tanStack = "`${w.location.pathname}${w.location.search}${w.location.hash}`"
	const routerSource = "let initial = options.parseLocation??(()=>parse(" + tanStack + ",w.history.state));" +
		"let mask=h.state?.masked,{pathname:p,search:s,hash:a}=mask||win.location;" +
		"let other=state.location.pathname;"
	proxy := &ProxyServer{httpClient: &http.Client{Transport: testTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"text/javascript"}},
			Body:       io.NopCloser(strings.NewReader(routerSource)),
		}, nil
	})}}

	for _, host := range []string{"github.githubassets.com", "other.example"} {
		t.Run(host, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			proxy.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet,
				"http://proxy.example/https/"+host+"/assets/router", nil))
			if recorder.Code != http.StatusOK {
				t.Fatalf("proxy status = %d", recorder.Code)
			}
			body := recorder.Body.String()
			if host != "github.githubassets.com" {
				if body != routerSource {
					t.Errorf("unrelated asset changed: %s", body)
				}
				return
			}
			for _, want := range []string{
				"(w.__wpLocation??w.location).pathname",
				"(w.__wpLocation??w.location).search",
				"(w.__wpLocation??w.location).hash",
				"mask||(win.__wpLocation??win.location)",
				"state.location.pathname",
			} {
				if !strings.Contains(body, want) {
					t.Errorf("rewritten source lacks %q: %s", want, body)
				}
			}
		})
	}
}

func TestStaticCacheDoesNotReuseNotModified(t *testing.T) {
	const address = "http://proxy.example/https/assets.example/cache-regression.js"
	t.Cleanup(func() {
		defaultCache.mu.Lock()
		defer defaultCache.mu.Unlock()
		delete(defaultCache.items, "GET:default:https://assets.example/cache-regression.js")
	})
	calls := 0
	proxy := &ProxyServer{httpClient: &http.Client{Transport: testTransport(func(request *http.Request) (*http.Response, error) {
		calls++
		headers := http.Header{
			"Content-Type":  {"text/javascript"},
			"Etag":          {`"original-asset"`},
			"Last-Modified": {"Mon, 07 Dec 2026 00:00:00 GMT"},
		}
		status, body := http.StatusOK, "window.location.pathname"
		if calls == 1 {
			status, body = http.StatusNotModified, ""
		}
		if request.Header.Get("Range") != "" {
			status, body = http.StatusPartialContent, "window.location"
			headers.Set("Content-Range", "bytes 0-14/24")
		}
		if request.Header.Get("If-None-Match") != "" || request.Header.Get("If-Modified-Since") != "" {
			t.Error("upstream received a validator for a rewritten script")
		}
		return &http.Response{StatusCode: status, Header: headers, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}}
	request := func(headers http.Header) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, address, nil)
		if headers != nil {
			req.Header = headers
		}
		recorder := httptest.NewRecorder()
		proxy.ServeHTTP(recorder, req)
		return recorder
	}

	if first := request(nil); first.Code != http.StatusNotModified || first.Body.Len() != 0 {
		t.Fatalf("initial response = %d %q", first.Code, first.Body.String())
	}
	second := request(http.Header{
		"If-None-Match":     {`"original-asset"`},
		"If-Modified-Since": {"Mon, 07 Dec 2026 00:00:00 GMT"},
	})
	const rewritten = "window.__wpLocation.pathname"
	if second.Code != http.StatusOK || second.Body.String() != rewritten || second.Header().Get("X-Cache") != "MISS" {
		t.Fatalf("response after 304 = %d %q, %v", second.Code, second.Body.String(), second.Header())
	}
	if second.Header().Get("ETag") != "" || second.Header().Get("Last-Modified") != "" {
		t.Fatalf("rewritten response exposed upstream validators: %v", second.Header())
	}
	if partial := request(http.Header{"Range": {"bytes=0-14"}}); partial.Code != http.StatusPartialContent ||
		partial.Body.String() != "window.location" {
		t.Fatalf("range response = %d %q", partial.Code, partial.Body.String())
	}
	if hit := request(nil); hit.Code != http.StatusOK || hit.Body.String() != rewritten || hit.Header().Get("X-Cache") != "HIT" {
		t.Fatalf("cache hit = %d %q, %v", hit.Code, hit.Body.String(), hit.Header())
	}
	if calls != 3 {
		t.Errorf("upstream calls = %d, want 3", calls)
	}
}

func TestResponsiveCoverURLs(t *testing.T) {
	page, _ := url.Parse("https://www.bilibili.com/")
	input := `<picture><source srcset="//i2.hdslb.com/a.avif 1x,//i1.hdslb.com/b.avif 2x"><img srcset="data:image/png;base64,AAAA 1x, /cover.png 2x"></picture>`
	want := `<picture><source srcset="/https/i2.hdslb.com/a.avif 1x, /https/i1.hdslb.com/b.avif 2x"><img srcset="data:image/png;base64,AAAA 1x, /https/www.bilibili.com/cover.png 2x"></picture>`
	if got := rewriteHTML(input, page, "http://localhost:8787"); !strings.Contains(got, want) {
		t.Fatalf("unexpected cover URLs: %s", got)
	}
}

func TestForwardLoginBodyLength(t *testing.T) {
	const form = "luci_username=test&luci_password=test"
	proxy := &ProxyServer{httpClient: &http.Client{Transport: testTransport(func(req *http.Request) (*http.Response, error) {
		if req.ContentLength != int64(len(form)) {
			t.Errorf("upstream length = %d, want %d", req.ContentLength, len(form))
		}
		body, err := io.ReadAll(req.Body)
		if err != nil || string(body) != form {
			t.Fatalf("upstream form differs: %v", err)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody}, nil
	})}}
	req := httptest.NewRequest(http.MethodPost, "http://proxy.example/http/router.example/cgi-bin/luci/", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	proxy.ServeHTTP(httptest.NewRecorder(), req)
}

func TestGoogleSearchLocationAlias(t *testing.T) {
	const html = `<head></head><script nonce="abc">function go(url){var nav;nav=location;nav.replace(url)}</script><script type="application/json">{"example":"nav=location;nav.replace(url)"}</script>`
	for _, host := range []string{"www.google.com", "example.org"} {
		target := &url.URL{Scheme: "https", Host: host, Path: "/search"}
		got := rewriteHTML(html, target, "http://proxy.example")
		if rewritten := strings.Contains(got, "nav=window.__wpLocation;nav.replace(url)"); rewritten != (host == "www.google.com") {
			t.Errorf("unexpected navigation rewrite on %s", host)
		}
		if !strings.Contains(got, `{"example":"nav=location;nav.replace(url)"}`) {
			t.Error("embedded JSON changed")
		}
	}
}

func TestPersistenceInitOnlyOnceAndDefaultProfile(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}

	port, hash, err := st.InitBootstrap("9123", "secret1")
	if err != nil {
		t.Fatal(err)
	}
	if port != "9123" || hash != hashPassword("secret1") {
		t.Fatalf("unexpected initial config: port=%q hash=%q", port, hash)
	}

	def, err := st.GetProfile("default")
	if err != nil {
		t.Fatalf("default profile missing: %v", err)
	}
	if def.ProxyURL != "" || !strings.HasPrefix(def.SSHPublicKey, "ssh-ed25519 ") {
		t.Fatalf("unexpected default profile: %+v", def)
	}
	if err := st.DeleteProfile("default"); err == nil {
		t.Fatal("expected error deleting default profile")
	}

	// Simulate updating password & port, then restarting with DIFFERENT env vars
	if err := st.SetSetting("password_hash", hashPassword("secret2")); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting("port", "9444"); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	st2, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	port2, hash2, err := st2.InitBootstrap("7777", "ignored")
	if err != nil {
		t.Fatal(err)
	}
	if port2 != "9444" || hash2 != hashPassword("secret2") {
		t.Fatalf("env vars overwrote persisted settings: port=%q hash=%q", port2, hash2)
	}
}

func TestProfileCookieIsolationAndManagement(t *testing.T) {
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, _, err := st.InitBootstrap("8787", ""); err != nil {
		t.Fatal(err)
	}

	work, err := st.CreateProfile("work", "socks5://127.0.0.1:1080")
	if err != nil {
		t.Fatal(err)
	}
	if work.ProxyURL != "socks5://127.0.0.1:1080" || work.SSHPublicKey == "" {
		t.Fatalf("unexpected work profile: %+v", work)
	}

	def, _ := st.GetProfile("default")
	if def.SSHPublicKey == work.SSHPublicKey {
		t.Fatal("profiles share identical SSH keys")
	}

	u, _ := url.Parse("https://app.example.com/dashboard")
	if err := st.SaveSetCookies("default", []string{"sid=def-val; Domain=.example.com; Path=/; HttpOnly"}, u); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveSetCookies("work", []string{"sid=work-val; Domain=.example.com; Path=/"}, u); err != nil {
		t.Fatal(err)
	}

	defCookies, err := st.GetMatchingCookies("default", u, true)
	if err != nil || len(defCookies) != 1 || defCookies[0].Value != "def-val" {
		t.Fatalf("default cookies mismatch: %+v, err=%v", defCookies, err)
	}
	workCookies, err := st.GetMatchingCookies("work", u, true)
	if err != nil || len(workCookies) != 1 || workCookies[0].Value != "work-val" {
		t.Fatalf("work cookies mismatch: %+v, err=%v", workCookies, err)
	}

	// HttpOnly cookie should be omitted when includeHTTPOnly=false (for document.cookie)
	docDef, err := st.GetMatchingCookies("default", u, false)
	if err != nil || len(docDef) != 0 {
		t.Fatalf("expected HttpOnly cookie to be excluded from document.cookie: %+v", docDef)
	}

	// Edit & delete site cookies
	if err := st.UpsertProfileCookie("work", ProfileCookie{
		ID:     workCookies[0].ID,
		Site:   "example.com",
		Domain: ".example.com",
		Path:   "/",
		Name:   "sid",
		Value:  "work-edited",
	}); err != nil {
		t.Fatal(err)
	}
	edited, _ := st.ListProfileCookies("work", "example.com")
	if len(edited) != 1 || edited[0].Value != "work-edited" {
		t.Fatalf("cookie edit failed: %+v", edited)
	}
	if err := st.DeleteProfileSiteCookies("work", "example.com"); err != nil {
		t.Fatal(err)
	}
	afterDel, _ := st.ListProfileCookies("work", "example.com")
	if len(afterDel) != 0 {
		t.Fatalf("expected work cookies deleted, got %+v", afterDel)
	}
	// Default profile cookie must remain intact!
	stillDef, _ := st.GetMatchingCookies("default", u, true)
	if len(stillDef) != 1 || stillDef[0].Value != "def-val" {
		t.Fatalf("deleting work cookie affected default profile: %+v", stillDef)
	}
}

func TestParseLsLaOutput(t *testing.T) {
	sample := `total 48
drwxr-xr-x  5 kasora kasora 4096 Dec  7 15:21 .
drwxr-xr-x  3 root   root   4096 Dec  1 10:00 ..
drwxr-xr-x  2 kasora kasora 4096 Dec  7 14:21 my folder
-rw-r--r--  1 kasora kasora 1234 Dec  7 14:21 report final.pdf
lrwxrwxrwx  1 kasora kasora   11 Dec  7 14:00 latest -> /var/log/syslog
-rw-r--r--  1 kasora kasora   88 2026-12-07 09:30 iso.txt
`
	entries := parseLsLaOutput(sample)
	if len(entries) != 4 {
		t.Fatalf("expected 4 entries, got %d: %+v", len(entries), entries)
	}
	if entries[0].Name != "my folder" || entries[0].Type != "dir" {
		t.Errorf("unexpected entry 0: %+v", entries[0])
	}
	if entries[1].Name != "report final.pdf" || entries[1].Size != 1234 || entries[1].Type != "file" {
		t.Errorf("unexpected entry 1: %+v", entries[1])
	}
	if entries[2].Name != "latest" || entries[2].Type != "symlink" || entries[2].LinkTarget != "/var/log/syslog" {
		t.Errorf("unexpected entry 2: %+v", entries[2])
	}
	if entries[3].Name != "iso.txt" || entries[3].Size != 88 || entries[3].Modified != "2026-12-07 09:30" {
		t.Errorf("unexpected entry 3: %+v", entries[3])
	}
}

func TestServerRoutesAuthSettingsAndPublicCert(t *testing.T) {
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_, hash, err := st.InitBootstrap("8787", "initpass")
	if err != nil {
		t.Fatal(err)
	}
	assets, err := NewAssetLoader(".")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewProxyServer(hash, st, assets, nil)

	// 1. Public SSH cert endpoint must succeed WITHOUT auth
	certRec := httptest.NewRecorder()
	srv.ServeHTTP(certRec, httptest.NewRequest(http.MethodGet, "/ssh/cert/default", nil))
	if certRec.Code != http.StatusOK || !strings.HasPrefix(certRec.Body.String(), "ssh-ed25519 ") {
		t.Fatalf("public ssh cert failed: code=%d body=%q", certRec.Code, certRec.Body.String())
	}

	// 2. Protected routes must reject unauthenticated requests
	unauthRec := httptest.NewRecorder()
	unauthReq := httptest.NewRequest(http.MethodGet, "/", nil)
	unauthReq.Header.Set("Accept", "text/html")
	srv.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on /, got %d", unauthRec.Code)
	}

	authCookie := &http.Cookie{Name: "wp_auth", Value: hash}

	// 3. Render home, profile, setting, ssh, vnc templates with auth
	for _, route := range []string{"/", "/profile/", "/profile/default", "/setting/", "/ssh/", "/vnc/"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, route, nil)
		req.AddCookie(authCookie)
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<!DOCTYPE html>") {
			t.Fatalf("route %s failed: code=%d", route, rec.Code)
		}
	}

	// 4. Change password via Control Panel API
	pwdPayload, _ := json.Marshal(map[string]string{
		"current_password": "initpass",
		"new_password":     "newpass456",
	})
	pwdRec := httptest.NewRecorder()
	pwdReq := httptest.NewRequest(http.MethodPost, "/__wp/api/settings/password", bytes.NewReader(pwdPayload))
	pwdReq.AddCookie(authCookie)
	srv.ServeHTTP(pwdRec, pwdReq)
	if pwdRec.Code != http.StatusOK {
		t.Fatalf("password update failed: %d %s", pwdRec.Code, pwdRec.Body.String())
	}
	if srv.getPasswordHash() != hashPassword("newpass456") {
		t.Fatal("in-memory password hash not updated")
	}
	storedHash, _ := st.GetSetting("password_hash", "")
	if storedHash != hashPassword("newpass456") {
		t.Fatal("sqlite password hash not updated")
	}

	// 5. Bookmarks & History API
	bmPayload, _ := json.Marshal(Bookmark{
		Title:       "Prod SSH",
		Protocol:    "ssh",
		Host:        "10.0.0.5",
		Port:        2222,
		Username:    "ops",
		Password:    "topsecret",
		AuthType:    "auto",
		ProfileName: "default",
	})
	bmRec := httptest.NewRecorder()
	bmReq := httptest.NewRequest(http.MethodPost, "/__wp/api/bookmarks", bytes.NewReader(bmPayload))
	bmReq.AddCookie(&http.Cookie{Name: "wp_auth", Value: hashPassword("newpass456")})
	srv.ServeHTTP(bmRec, bmReq)
	if bmRec.Code != http.StatusCreated {
		t.Fatalf("create bookmark failed: %d %s", bmRec.Code, bmRec.Body.String())
	}
	// Ensure list does NOT expose secret password
	listRec := httptest.NewRecorder()
	listReq := httptest.NewRequest(http.MethodGet, "/__wp/api/bookmarks", nil)
	listReq.AddCookie(&http.Cookie{Name: "wp_auth", Value: hashPassword("newpass456")})
	srv.ServeHTTP(listRec, listReq)
	if strings.Contains(listRec.Body.String(), "topsecret") {
		t.Fatal("bookmarks list leaked secret password")
	}
}
