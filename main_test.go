package main

import (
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
		"react":                           `"/https://cdn.example/react.js"`,
		"/https://github.com/owner/alias": `"/https://github.com/owner/module.js"`,
		"blocked":                         "null",
		"invalid":                         `"bare"`,
	} {
		if value := string(got.Imports[key]); value != want {
			t.Errorf("imports[%q] = %s, want %s", key, value, want)
		}
	}
	if value := got.Scopes["/https://cdn.example/"]["react"]; value != "/https://github.com/vendor/react.js" {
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
				"http://proxy.example/https://"+host+"/assets/router", nil))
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
	const address = "http://proxy.example/https://assets.example/cache-regression.js"
	t.Cleanup(func() {
		defaultCache.mu.Lock()
		defer defaultCache.mu.Unlock()
		delete(defaultCache.items, "GET:https://assets.example/cache-regression.js")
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
	want := `<picture><source srcset="/https://i2.hdslb.com/a.avif 1x, /https://i1.hdslb.com/b.avif 2x"><img srcset="data:image/png;base64,AAAA 1x, /https://www.bilibili.com/cover.png 2x"></picture>`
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
	req := httptest.NewRequest(http.MethodPost, "http://proxy.example/http://router.example/cgi-bin/luci/", strings.NewReader(form))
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
