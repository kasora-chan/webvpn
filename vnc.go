package main

import (
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

var vncWSUpgrader = websocket.Upgrader{
	ReadBufferSize:  64 * 1024,
	WriteBufferSize: 64 * 1024,
	Subprotocols:    []string{"binary"},
	CheckOrigin: func(r *http.Request) bool {
		return true
	},
}

func (s *ProxyServer) handleVNCRoute(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/vnc/ws" {
		s.handleVNCWebSocket(w, r)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	s.assets.RenderTemplate(w, http.StatusOK, "vnc.html", map[string]any{
		"ActiveNav": "vnc",
	})
}

func (s *ProxyServer) handleVNCWebSocket(w http.ResponseWriter, r *http.Request) {
	host := strings.TrimSpace(r.URL.Query().Get("host"))
	portStr := strings.TrimSpace(r.URL.Query().Get("port"))
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		port = 5900
	}

	if bmIDStr := r.URL.Query().Get("bookmark"); bmIDStr != "" {
		if bmID, err := strconv.ParseInt(bmIDStr, 10, 64); err == nil && bmID > 0 {
			if bm, err := s.store.GetBookmark(bmID); err == nil && bm.Protocol == "vnc" {
				if host == "" {
					host = bm.Host
				}
				if bm.Port > 0 && portStr == "" {
					port = bm.Port
				}
			}
		}
	}

	if host == "" {
		http.Error(w, "missing vnc host", http.StatusBadRequest)
		return
	}

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	tcpConn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		http.Error(w, "VNC connect failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer tcpConn.Close()

	wsConn, err := vncWSUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer wsConn.Close()

	errCh := make(chan error, 2)

	// TCP -> WebSocket (binary)
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, rerr := tcpConn.Read(buf)
			if n > 0 {
				if werr := wsConn.WriteMessage(websocket.BinaryMessage, buf[:n]); werr != nil {
					errCh <- werr
					return
				}
			}
			if rerr != nil {
				errCh <- rerr
				return
			}
		}
	}()

	// WebSocket -> TCP
	go func() {
		for {
			_, data, rerr := wsConn.ReadMessage()
			if rerr != nil {
				errCh <- rerr
				return
			}
			if len(data) > 0 {
				if _, werr := tcpConn.Write(data); werr != nil {
					errCh <- werr
					return
				}
			}
		}
	}()

	<-errCh
}
