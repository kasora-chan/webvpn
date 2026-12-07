package main

import (
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type WebRDPManager struct {
	targetURL *url.URL
	proxy     *httputil.ReverseProxy
	cmd       *exec.Cmd
	mu        sync.Mutex
	stopCh    chan struct{}
}

func NewWebRDPManager(resourceDir string) *WebRDPManager {
	externalURL := strings.TrimSpace(os.Getenv("WEBRDP_URL"))
	port := strings.TrimSpace(os.Getenv("WEBRDP_PORT"))
	if port == "" {
		port = "14200"
	}

	targetStr := externalURL
	if targetStr == "" {
		targetStr = "http://127.0.0.1:" + port
	}
	u, err := url.Parse(targetStr)
	if err != nil {
		u, _ = url.Parse("http://127.0.0.1:14200")
	}

	rp := httputil.NewSingleHostReverseProxy(u)
	rp.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		http.Error(w, "WebRDP service unavailable: "+err.Error(), http.StatusBadGateway)
	}

	mgr := &WebRDPManager{
		targetURL: u,
		proxy:     rp,
		stopCh:    make(chan struct{}),
	}

	if externalURL == "" {
		appJS := filepath.Join(resourceDir, "webrdp", "app.js")
		if _, err := os.Stat(appJS); err != nil {
			// Also check working directory webrdp/app.js if RESOURCE only has static/templates
			if _, err2 := os.Stat("webrdp/app.js"); err2 == nil {
				appJS = "webrdp/app.js"
			} else {
				appJS = ""
			}
		}
		if appJS != "" {
			go mgr.supervise(filepath.Dir(appJS), port)
		} else {
			log.Printf("Warning: webrdp/app.js not found; /rdp/* requires WEBRDP_URL or webrdp directory")
		}
	}
	return mgr
}

func (m *WebRDPManager) supervise(webrdpDir, port string) {
	for {
		select {
		case <-m.stopCh:
			return
		default:
		}

		cmd := exec.Command("node", "app.js")
		cmd.Dir = webrdpDir
		cmd.Env = append(os.Environ(),
			"LISTEN_IP=127.0.0.1",
			"LISTEN_PORT="+port,
			"WEBRDP_DISABLE_BASIC_AUTH=1",
			"WEBRDP_SOCKET_PATH=/rdp/socket.io",
		)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr

		if err := cmd.Start(); err != nil {
			log.Printf("Failed to start WebRDP subprocess: %v", err)
			select {
			case <-m.stopCh:
				return
			case <-time.After(3 * time.Second):
				continue
			}
		}

		m.mu.Lock()
		m.cmd = cmd
		m.mu.Unlock()

		err := cmd.Wait()
		select {
		case <-m.stopCh:
			return
		default:
			log.Printf("WebRDP subprocess exited (%v); restarting in 2s...", err)
			time.Sleep(2 * time.Second)
		}
	}
}

func (m *WebRDPManager) Stop() {
	close(m.stopCh)
	m.mu.Lock()
	cmd := m.cmd
	m.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

func (m *WebRDPManager) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if isWebSocketUpgrade(r) {
		m.handleWSUpgrade(w, r)
		return
	}
	m.proxy.ServeHTTP(w, r)
}

func (m *WebRDPManager) handleWSUpgrade(w http.ResponseWriter, r *http.Request) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "WebSocket hijacking unsupported", http.StatusInternalServerError)
		return
	}
	upstreamConn, err := net.DialTimeout("tcp", m.targetURL.Host, 10*time.Second)
	if err != nil {
		http.Error(w, "WebRDP WebSocket dial error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer upstreamConn.Close()

	clientConn, clientBuf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	fmt.Fprintf(upstreamConn, "%s %s HTTP/1.1\r\n", r.Method, r.URL.RequestURI())
	fmt.Fprintf(upstreamConn, "Host: %s\r\n", m.targetURL.Host)
	for k, vals := range r.Header {
		if strings.EqualFold(k, "Host") {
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
