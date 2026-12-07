package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
)

func TestHTTPSDisableSSLVerifyAndCookieIsolation(t *testing.T) {
	// Self-signed TLS upstream server
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/set" {
			http.SetCookie(w, &http.Cookie{Name: "token", Value: r.URL.Query().Get("v"), Path: "/"})
			_, _ = w.Write([]byte("ok"))
			return
		}
		_, _ = w.Write([]byte("cookie=" + r.Header.Get("Cookie")))
	}))
	defer upstream.Close()

	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_, hash, _ := st.InitBootstrap("8787", "")
	_, _ = st.CreateProfile("p1", "")
	_, _ = st.CreateProfile("p2", "")

	assets, err := NewAssetLoader(".")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewProxyServer(hash, st, assets, nil)
	ts := httptest.NewServer(srv)
	defer ts.Close()

	upstreamHost := strings.TrimPrefix(upstream.URL, "https://")

	// 1. Without __wp_insecure=1 -> TLS error (502 Bad Gateway)
	resp, err := http.Get(ts.URL + "/https/" + upstreamHost + "/echo")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 for self-signed TLS without insecure flag, got %d", resp.StatusCode)
	}

	// 2. With __wp_insecure=1 -> sets cookies separately for p1 and p2
	r1, err := http.Get(ts.URL + "/https/" + upstreamHost + "/set?v=alpha&__wp_profile=p1&__wp_insecure=1")
	if err != nil {
		t.Fatal(err)
	}
	_ = r1.Body.Close()
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("p1 /set status=%d", r1.StatusCode)
	}

	r2, err := http.Get(ts.URL + "/https/" + upstreamHost + "/set?v=beta&__wp_profile=p2&__wp_insecure=1")
	if err != nil {
		t.Fatal(err)
	}
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusOK {
		t.Fatalf("p2 /set status=%d", r2.StatusCode)
	}

	readEcho := func(profile string) string {
		res, err := http.Get(ts.URL + "/https/" + upstreamHost + "/echo?__wp_profile=" + profile + "&__wp_insecure=1")
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return string(b)
	}

	if got := readEcho("p1"); got != "cookie=token=alpha" {
		t.Fatalf("p1 cookie mismatch: %q", got)
	}
	if got := readEcho("p2"); got != "cookie=token=beta" {
		t.Fatalf("p2 cookie mismatch: %q", got)
	}
}

func startTestSSHServer(t *testing.T, acceptedPub ssh.PublicKey, files map[string][]byte) string {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}

	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(c ssh.ConnMetadata, pub ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(pub.Marshal(), acceptedPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("rejected key")
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer nc.Close()
				_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for newChan := range chans {
					if newChan.ChannelType() != "session" {
						_ = newChan.Reject(ssh.UnknownChannelType, "unknown")
						continue
					}
					ch, requests, err := newChan.Accept()
					if err != nil {
						continue
					}
					go handleTestSSHChannel(ch, requests, files)
				}
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func handleTestSSHChannel(ch ssh.Channel, requests <-chan *ssh.Request, files map[string][]byte) {
	defer ch.Close()
	for req := range requests {
		switch req.Type {
		case "pty-req":
			_ = req.Reply(true, nil)
		case "shell":
			_ = req.Reply(true, nil)
			_, _ = ch.Write([]byte("welcome\r\n"))
		case "exec":
			if len(req.Payload) < 4 {
				_ = req.Reply(false, nil)
				return
			}
			cmdLen := binary.BigEndian.Uint32(req.Payload[:4])
			cmd := string(req.Payload[4 : 4+cmdLen])
			_ = req.Reply(true, nil)

			switch {
			case cmd == "pwd":
				_, _ = ch.Write([]byte("/home/tester\n"))
			case strings.Contains(cmd, "ls -la"):
				var out strings.Builder
				out.WriteString("total 8\n")
				out.WriteString("drwxr-xr-x 2 tester tester 4096 Dec  7 12:00 .\n")
				out.WriteString("drwxr-xr-x 3 root   root   4096 Dec  7 12:00 ..\n")
				for name, content := range files {
					out.WriteString(fmt.Sprintf("-rw-r--r-- 1 tester tester %d Dec  7 12:00 %s\n", len(content), filepath.Base(name)))
				}
				_, _ = ch.Write([]byte(out.String()))
			case strings.HasPrefix(cmd, "scp -f "):
				target := strings.Trim(strings.TrimPrefix(cmd, "scp -f "), "'")
				data := files[target]
				br := bufio.NewReader(ch)
				_, _ = br.ReadByte() // initial 0
				_, _ = fmt.Fprintf(ch, "C0644 %d %s\n", len(data), filepath.Base(target))
				_, _ = br.ReadByte() // ack header
				_, _ = ch.Write(data)
				_, _ = ch.Write([]byte{0})
				_, _ = br.ReadByte() // final ack
			case strings.HasPrefix(cmd, "scp -t "):
				dir := strings.Trim(strings.TrimPrefix(cmd, "scp -t "), "'")
				br := bufio.NewReader(ch)
				_, _ = ch.Write([]byte{0})
				hdr, _ := br.ReadString('\n')
				_, _ = ch.Write([]byte{0})
				parts := strings.SplitN(strings.TrimSpace(hdr), " ", 3)
				var sz int64
				_, _ = fmt.Sscan(parts[1], &sz)
				buf := make([]byte, sz)
				_, _ = io.ReadFull(br, buf)
				_, _ = br.ReadByte() // trailing 0
				files[filepath.Join(dir, parts[2])] = buf
				_, _ = ch.Write([]byte{0})
			}
			_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
			return
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

func TestSSHTerminalAndSCPFileBrowser(t *testing.T) {
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_, hash, _ := st.InitBootstrap("8787", "")
	def, _ := st.GetProfile("default")
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(def.SSHPublicKey))
	if err != nil {
		t.Fatal(err)
	}

	remoteFiles := map[string][]byte{
		"/home/tester/hello.txt": []byte("hello-scp-download"),
	}
	sshAddr := startTestSSHServer(t, pub, remoteFiles)
	host, portStr, _ := net.SplitHostPort(sshAddr)
	var port int
	_, _ = fmt.Sscan(portStr, &port)

	assets, err := NewAssetLoader(".")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewProxyServer(hash, st, assets, nil)
	ts := httptest.NewServer(srv)
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ssh/ws"
	ws, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()

	if err := ws.WriteJSON(map[string]any{
		"type":     "connect",
		"host":     host,
		"port":     port,
		"username": "tester",
		"profile":  "default",
		"cols":     80,
		"rows":     24,
	}); err != nil {
		t.Fatal(err)
	}

	var sessionID string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mt, payload, err := ws.ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		if mt == websocket.TextMessage {
			var msg map[string]any
			if json.Unmarshal(payload, &msg) == nil && msg["type"] == "connected" {
				if msg["canBrowseFiles"] != true || msg["usedProfileKey"] != true {
					t.Fatalf("expected canBrowseFiles=true with profile key: %+v", msg)
				}
				sessionID, _ = msg["sessionId"].(string)
				break
			}
		}
	}
	if sessionID == "" {
		t.Fatal("did not receive SSH connected sessionId")
	}

	// 1. Test ls -la
	lsRes, err := http.Get(fmt.Sprintf("%s/ssh/ls?sessionId=%s&path=~", ts.URL, sessionID))
	if err != nil {
		t.Fatal(err)
	}
	defer lsRes.Body.Close()
	if lsRes.StatusCode != http.StatusOK {
		t.Fatalf("ls status = %d", lsRes.StatusCode)
	}
	var lsData struct {
		Path    string        `json:"path"`
		Entries []LSFileEntry `json:"entries"`
	}
	if err := json.NewDecoder(lsRes.Body).Decode(&lsData); err != nil {
		t.Fatal(err)
	}
	if lsData.Path != "/home/tester" || len(lsData.Entries) != 1 || lsData.Entries[0].Name != "hello.txt" {
		t.Fatalf("unexpected ls data: %+v", lsData)
	}

	// 2. Test SCP download
	dlRes, err := http.Get(fmt.Sprintf("%s/ssh/scp/download?sessionId=%s&path=/home/tester/hello.txt", ts.URL, sessionID))
	if err != nil {
		t.Fatal(err)
	}
	dlBytes, _ := io.ReadAll(dlRes.Body)
	_ = dlRes.Body.Close()
	if string(dlBytes) != "hello-scp-download" {
		t.Fatalf("scp download got %q", string(dlBytes))
	}

	// 3. Test SCP upload
	var formBuf bytes.Buffer
	mw := multipart.NewWriter(&formBuf)
	_ = mw.WriteField("sessionId", sessionID)
	_ = mw.WriteField("dir", "/home/tester")
	fw, _ := mw.CreateFormFile("file", "uploaded.txt")
	_, _ = fw.Write([]byte("uploaded-scp-payload"))
	_ = mw.Close()

	upRes, err := http.Post(ts.URL+"/ssh/scp/upload", mw.FormDataContentType(), &formBuf)
	if err != nil {
		t.Fatal(err)
	}
	_ = upRes.Body.Close()
	if upRes.StatusCode != http.StatusOK {
		t.Fatalf("scp upload status = %d", upRes.StatusCode)
	}
	if string(remoteFiles["/home/tester/uploaded.txt"]) != "uploaded-scp-payload" {
		t.Fatalf("uploaded file mismatch: %q", string(remoteFiles["/home/tester/uploaded.txt"]))
	}
}

func TestWebRDPReverseProxyIntegration(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not available")
	}
	if _, err := os.Stat("webrdp/app.js"); err != nil {
		t.Skip("webrdp/app.js not present")
	}

	// Pick free port for internal WebRDP subprocess
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	_ = ln.Close()
	t.Setenv("WEBRDP_PORT", portStr)

	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_, hash, _ := st.InitBootstrap("8787", "")
	assets, err := NewAssetLoader(".")
	if err != nil {
		t.Fatal(err)
	}
	rdpMgr := NewWebRDPManager(".")
	defer rdpMgr.Stop()

	srv := NewProxyServer(hash, st, assets, rdpMgr)
	ts := httptest.NewServer(srv)
	defer ts.Close()

	var resp *http.Response
	for i := 0; i < 20; i++ {
		resp, err = http.Get(ts.URL + "/rdp/host/127.0.0.1")
		if err == nil && resp.StatusCode == http.StatusOK {
			break
		}
		if resp != nil {
			_ = resp.Body.Close()
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil || resp == nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("WebRDP proxy did not return 200: err=%v resp=%v", err, resp)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(body), "WebRDP") {
		t.Fatalf("unexpected WebRDP response body")
	}
}
