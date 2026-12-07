package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	xproxy "golang.org/x/net/proxy"
)

type clientPoolKey struct {
	proxyURL         string
	disableSSLVerify bool
}

type ClientPool struct {
	mu      sync.RWMutex
	clients map[clientPoolKey]*http.Client
}

func NewClientPool() *ClientPool {
	return &ClientPool{
		clients: make(map[clientPoolKey]*http.Client),
	}
}

func (p *ClientPool) Get(proxyURL string, disableSSLVerify bool) (*http.Client, error) {
	key := clientPoolKey{proxyURL: proxyURL, disableSSLVerify: disableSSLVerify}
	p.mu.RLock()
	if c, ok := p.clients[key]; ok {
		p.mu.RUnlock()
		return c, nil
	}
	p.mu.RUnlock()

	tr, err := buildHTTPTransport(proxyURL, disableSSLVerify)
	if err != nil {
		return nil, err
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   60 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	p.mu.Lock()
	p.clients[key] = client
	p.mu.Unlock()
	return client, nil
}

func buildHTTPTransport(proxyURL string, disableSSLVerify bool) (*http.Transport, error) {
	baseDialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	tr := &http.Transport{
		DialContext:           baseDialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          200,
		MaxIdleConnsPerHost:   20,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DisableCompression:    true,
	}
	if disableSSLVerify {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}

	if proxyURL != "" {
		u, err := url.Parse(proxyURL)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy url %q: %w", proxyURL, err)
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "https":
			tr.Proxy = http.ProxyURL(u)
		case "socks5", "socks5h":
			var auth *xproxy.Auth
			if u.User != nil {
				pwd, _ := u.User.Password()
				auth = &xproxy.Auth{User: u.User.Username(), Password: pwd}
			}
			dialer, err := xproxy.SOCKS5("tcp", u.Host, auth, baseDialer)
			if err != nil {
				return nil, fmt.Errorf("socks5 dialer error: %w", err)
			}
			if ctxDialer, ok := dialer.(xproxy.ContextDialer); ok {
				tr.DialContext = ctxDialer.DialContext
			} else {
				tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
					return dialer.Dial(network, addr)
				}
			}
		default:
			return nil, fmt.Errorf("unsupported proxy scheme %q", u.Scheme)
		}
	}
	return tr, nil
}

// dialThroughProxy establishes a raw TCP connection to addr optionally routed via proxyURL
// (supporting direct, socks5/socks5h, and http/https CONNECT tunnels).
func dialThroughProxy(ctx context.Context, proxyURL, network, addr string) (net.Conn, error) {
	baseDialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	if strings.TrimSpace(proxyURL) == "" {
		return baseDialer.DialContext(ctx, network, addr)
	}

	u, err := url.Parse(proxyURL)
	if err != nil {
		return nil, err
	}

	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "socks5", "socks5h":
		var auth *xproxy.Auth
		if u.User != nil {
			pwd, _ := u.User.Password()
			auth = &xproxy.Auth{User: u.User.Username(), Password: pwd}
		}
		dialer, err := xproxy.SOCKS5("tcp", u.Host, auth, baseDialer)
		if err != nil {
			return nil, err
		}
		if ctxDialer, ok := dialer.(xproxy.ContextDialer); ok {
			return ctxDialer.DialContext(ctx, network, addr)
		}
		return dialer.Dial(network, addr)

	case "http", "https":
		proxyAddr := u.Host
		if !strings.Contains(proxyAddr, ":") {
			if scheme == "https" {
				proxyAddr += ":443"
			} else {
				proxyAddr += ":80"
			}
		}
		var conn net.Conn
		if scheme == "https" {
			conn, err = (&tls.Dialer{
				NetDialer: baseDialer,
				Config:    &tls.Config{ServerName: u.Hostname()},
			}).DialContext(ctx, "tcp", proxyAddr)
		} else {
			conn, err = baseDialer.DialContext(ctx, "tcp", proxyAddr)
		}
		if err != nil {
			return nil, err
		}

		req := &http.Request{
			Method: http.MethodConnect,
			URL:    &url.URL{Opaque: addr},
			Host:   addr,
			Header: make(http.Header),
		}
		if u.User != nil {
			pwd, _ := u.User.Password()
			token := base64.StdEncoding.EncodeToString([]byte(u.User.Username() + ":" + pwd))
			req.Header.Set("Proxy-Authorization", "Basic "+token)
		}
		if err := req.Write(conn); err != nil {
			_ = conn.Close()
			return nil, err
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, req)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			_ = conn.Close()
			return nil, fmt.Errorf("proxy CONNECT %s failed: %s", addr, resp.Status)
		}
		if br.Buffered() > 0 {
			return &bufferedConn{Conn: conn, br: br}, nil
		}
		return conn, nil

	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q", scheme)
	}
}

type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.br.Read(p)
}
