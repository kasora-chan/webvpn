package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
)

var wsUpgrader = websocket.Upgrader{
	ReadBufferSize:  32 * 1024,
	WriteBufferSize: 32 * 1024,
	CheckOrigin: func(r *http.Request) bool {
		return true
	},
}

type SSHSessionEntry struct {
	ID             string
	Client         *ssh.Client
	ProfileName    string
	Host           string
	Port           int
	Username       string
	HomeDir        string
	CanBrowseFiles bool
	UsedProfileKey bool
	HasStoredCreds bool
	mu             sync.Mutex
	closed         bool
}

type SSHSessionManager struct {
	mu       sync.RWMutex
	sessions map[string]*SSHSessionEntry
}

func NewSSHSessionManager() *SSHSessionManager {
	return &SSHSessionManager{
		sessions: make(map[string]*SSHSessionEntry),
	}
}

func (m *SSHSessionManager) Add(entry *SSHSessionEntry) string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	id := hex.EncodeToString(b)
	entry.ID = id
	m.mu.Lock()
	m.sessions[id] = entry
	m.mu.Unlock()
	return id
}

func (m *SSHSessionManager) Get(id string) (*SSHSessionEntry, bool) {
	m.mu.RLock()
	e, ok := m.sessions[id]
	m.mu.RUnlock()
	if !ok || e.closed {
		return nil, false
	}
	return e, true
}

func (m *SSHSessionManager) Remove(id string) {
	m.mu.Lock()
	e, ok := m.sessions[id]
	if ok {
		e.closed = true
		delete(m.sessions, id)
	}
	m.mu.Unlock()
	if ok && e.Client != nil {
		_ = e.Client.Close()
	}
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

func (s *ProxyServer) handleSSHCertExport(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/ssh/cert/")
	name = strings.Trim(name, "/")
	if name == "" || strings.Contains(name, "/") {
		http.NotFound(w, r)
		return
	}
	p, err := s.store.GetProfile(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(strings.TrimSpace(p.SSHPublicKey) + "\n"))
}

func (s *ProxyServer) handleSSHRoute(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/ssh/ws":
		s.handleSSHWebSocket(w, r)
		return
	case "/ssh/ls":
		s.handleSSHListDir(w, r)
		return
	case "/ssh/scp/download":
		s.handleSSHSCPDownload(w, r)
		return
	case "/ssh/scp/upload":
		s.handleSSHSCPUpload(w, r)
		return
	}

	profiles, err := s.store.ListProfiles()
	if err != nil {
		http.Error(w, "Database error", http.StatusInternalServerError)
		return
	}
	activeProfile := r.URL.Query().Get("profile")
	if activeProfile == "" {
		if c, err := r.Cookie("wp_profile"); err == nil && c.Value != "" {
			activeProfile = c.Value
		}
	}
	if activeProfile == "" {
		activeProfile = "default"
	}

	w.Header().Set("Cache-Control", "no-store")
	s.assets.RenderTemplate(w, http.StatusOK, "ssh.html", map[string]any{
		"ActiveNav":     "ssh",
		"Profiles":      profiles,
		"ActiveProfile": activeProfile,
	})
}

type sshWSControlMsg struct {
	Type       string `json:"type"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Username   string `json:"username"`
	AuthType   string `json:"authType"`
	Password   string `json:"password"`
	Profile    string `json:"profile"`
	BookmarkID int64  `json:"bookmarkId"`
	SaveCreds  bool   `json:"saveCreds"`
	Cols       int    `json:"cols"`
	Rows       int    `json:"rows"`
	Data       string `json:"data"`
}

func dialSSHWithAuth(ctx context.Context, proxyURL, addr, user string, auths []ssh.AuthMethod) (*ssh.Client, error) {
	conn, err := dialThroughProxy(ctx, proxyURL, "tcp", addr)
	if err != nil {
		return nil, err
	}
	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            auths,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         15 * time.Second,
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return ssh.NewClient(c, chans, reqs), nil
}

func (s *ProxyServer) handleSSHWebSocket(w http.ResponseWriter, r *http.Request) {
	wsConn, err := wsUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer wsConn.Close()

	var wsWriteMu sync.Mutex
	sendJSON := func(payload any) error {
		b, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		wsWriteMu.Lock()
		defer wsWriteMu.Unlock()
		return wsConn.WriteMessage(websocket.TextMessage, b)
	}
	sendBinary := func(data []byte) error {
		wsWriteMu.Lock()
		defer wsWriteMu.Unlock()
		return wsConn.WriteMessage(websocket.BinaryMessage, data)
	}

	// Wait for initial connect message
	_, initMsg, err := wsConn.ReadMessage()
	if err != nil {
		return
	}
	var req sshWSControlMsg
	if err := json.Unmarshal(initMsg, &req); err != nil || req.Type != "connect" {
		_ = sendJSON(map[string]any{"type": "error", "message": "无效的 SSH 连接请求"})
		return
	}

	hasStoredCreds := false
	if req.BookmarkID > 0 {
		bm, err := s.store.GetBookmark(req.BookmarkID)
		if err == nil && bm.Protocol == "ssh" {
			if req.Host == "" {
				req.Host = bm.Host
			}
			if req.Port <= 0 {
				req.Port = bm.Port
			}
			if req.Username == "" {
				req.Username = bm.Username
			}
			if req.Password == "" && bm.Password != "" {
				req.Password = bm.Password
				hasStoredCreds = true
			}
			if req.AuthType == "" {
				req.AuthType = bm.AuthType
			}
			if req.Profile == "" {
				req.Profile = bm.ProfileName
			}
		}
	}

	req.Host = strings.TrimSpace(req.Host)
	req.Username = strings.TrimSpace(req.Username)
	if req.Profile == "" {
		req.Profile = "default"
	}
	if req.Port <= 0 || req.Port > 65535 {
		req.Port = 22
	}
	if req.Cols <= 0 {
		req.Cols = 80
	}
	if req.Rows <= 0 {
		req.Rows = 24
	}
	if req.Host == "" || req.Username == "" {
		_ = sendJSON(map[string]any{"type": "auth_required", "message": "请输入主机地址与用户名"})
		_, authRaw, err := wsConn.ReadMessage()
		if err != nil {
			return
		}
		var authMsg sshWSControlMsg
		if err := json.Unmarshal(authRaw, &authMsg); err != nil {
			return
		}
		if authMsg.Host != "" {
			req.Host = strings.TrimSpace(authMsg.Host)
		}
		if authMsg.Port > 0 && authMsg.Port <= 65535 {
			req.Port = authMsg.Port
		}
		if authMsg.Username != "" {
			req.Username = strings.TrimSpace(authMsg.Username)
		}
		if authMsg.Password != "" {
			req.Password = authMsg.Password
		}
		if authMsg.AuthType != "" {
			req.AuthType = authMsg.AuthType
		}
		req.SaveCreds = authMsg.SaveCreds
	}

	if req.Host == "" || req.Username == "" {
		_ = sendJSON(map[string]any{"type": "error", "message": "主机名和用户名不能为空"})
		return
	}

	profile, err := s.store.GetProfile(req.Profile)
	if err != nil {
		_ = sendJSON(map[string]any{"type": "error", "message": fmt.Sprintf("Profile %q 不存在", req.Profile)})
		return
	}

	if req.Password == "" {
		if saved, err := s.store.GetSSHCredential(profile.Name, req.Host, req.Port, req.Username); err == nil && saved.Password != "" {
			req.Password = saved.Password
			hasStoredCreds = true
		}
	}

	addr := net.JoinHostPort(req.Host, strconv.Itoa(req.Port))
	signer, signerErr := ssh.ParsePrivateKey([]byte(profile.SSHPrivateKey))

	var sshClient *ssh.Client
	usedProfileKey := false

	// 1. Try profile certificate publickey first unless user explicitly requested password-only
	if req.AuthType != "password" && signerErr == nil {
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		client, dialErr := dialSSHWithAuth(ctx, profile.ProxyURL, addr, req.Username, []ssh.AuthMethod{ssh.PublicKeys(signer)})
		cancel()
		if dialErr == nil {
			sshClient = client
			usedProfileKey = true
		} else if req.AuthType == "key" {
			_ = sendJSON(map[string]any{"type": "error", "message": "SSH 密钥认证失败: " + dialErr.Error()})
			return
		}
	}

	// 2. Fall back to password / keyboard-interactive (either stored or interactive prompt)
	for sshClient == nil {
		if req.Password == "" {
			_ = sendJSON(map[string]any{
				"type":    "auth_required",
				"message": "服务器未信任当前 Profile 公钥，请输入 SSH 密码",
			})
			_, authRaw, readErr := wsConn.ReadMessage()
			if readErr != nil {
				return
			}
			var authMsg sshWSControlMsg
			if jsonErr := json.Unmarshal(authRaw, &authMsg); jsonErr != nil {
				continue
			}
			if authMsg.Username != "" {
				req.Username = strings.TrimSpace(authMsg.Username)
			}
			req.Password = authMsg.Password
			req.SaveCreds = authMsg.SaveCreds
			if req.Password == "" {
				continue
			}
		}

		pwd := req.Password
		auths := []ssh.AuthMethod{
			ssh.Password(pwd),
			ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range questions {
					answers[i] = pwd
				}
				return answers, nil
			}),
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		client, dialErr := dialSSHWithAuth(ctx, profile.ProxyURL, addr, req.Username, auths)
		cancel()
		if dialErr != nil {
			req.Password = ""
			hasStoredCreds = false
			_ = sendJSON(map[string]any{
				"type":    "auth_required",
				"message": "认证失败，请检查用户名或密码: " + dialErr.Error(),
			})
			continue
		}
		sshClient = client
		if req.SaveCreds {
			_ = s.store.SaveSSHCredential(SSHCredential{
				ProfileName: profile.Name,
				Host:        req.Host,
				Port:        req.Port,
				Username:    req.Username,
				Password:    pwd,
			})
			hasStoredCreds = true
		}
	}

	canBrowseFiles := usedProfileKey || hasStoredCreds
	homeDir := "/"
	if canBrowseFiles {
		if resolved, err := runSSHExec(sshClient, `pwd`); err == nil {
			trimmed := strings.TrimSpace(resolved)
			if trimmed != "" {
				homeDir = trimmed
			}
		}
	}

	entry := &SSHSessionEntry{
		Client:         sshClient,
		ProfileName:    profile.Name,
		Host:           req.Host,
		Port:           req.Port,
		Username:       req.Username,
		HomeDir:        homeDir,
		CanBrowseFiles: canBrowseFiles,
		UsedProfileKey: usedProfileKey,
		HasStoredCreds: hasStoredCreds,
	}
	sessionID := s.sshSessions.Add(entry)
	defer s.sshSessions.Remove(sessionID)

	session, err := sshClient.NewSession()
	if err != nil {
		_ = sendJSON(map[string]any{"type": "error", "message": "创建 SSH 会话失败: " + err.Error()})
		return
	}
	defer session.Close()

	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := session.RequestPty("xterm-256color", req.Rows, req.Cols, modes); err != nil {
		_ = sendJSON(map[string]any{"type": "error", "message": "申请 PTY 失败: " + err.Error()})
		return
	}

	stdin, err := session.StdinPipe()
	if err != nil {
		_ = sendJSON(map[string]any{"type": "error", "message": err.Error()})
		return
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		_ = sendJSON(map[string]any{"type": "error", "message": err.Error()})
		return
	}
	stderr, err := session.StderrPipe()
	if err != nil {
		_ = sendJSON(map[string]any{"type": "error", "message": err.Error()})
		return
	}

	if err := session.Shell(); err != nil {
		_ = sendJSON(map[string]any{"type": "error", "message": "启动 Shell 失败: " + err.Error()})
		return
	}

	authMethodLabel := "password"
	if usedProfileKey {
		authMethodLabel = "certificate"
	} else if hasStoredCreds {
		authMethodLabel = "saved_password"
	}
	_ = sendJSON(map[string]any{
		"type":           "connected",
		"sessionId":      sessionID,
		"canBrowseFiles": canBrowseFiles,
		"usedProfileKey": usedProfileKey,
		"hasStoredCreds": hasStoredCreds,
		"homeDir":        homeDir,
		"authMethod":     authMethodLabel,
		"profile":        profile.Name,
	})

	var wg sync.WaitGroup
	wg.Add(2)
	pipeReader := func(rd io.Reader) {
		defer wg.Done()
		buf := make([]byte, 16*1024)
		for {
			n, rerr := rd.Read(buf)
			if n > 0 {
				if sendErr := sendBinary(buf[:n]); sendErr != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}
	go pipeReader(stdout)
	go pipeReader(stderr)

	doneCh := make(chan struct{})
	go func() {
		_ = session.Wait()
		wg.Wait()
		_ = sendJSON(map[string]any{"type": "closed", "message": "SSH 会话已关闭"})
		close(doneCh)
	}()

	for {
		msgType, payload, rerr := wsConn.ReadMessage()
		if rerr != nil {
			break
		}
		if msgType == websocket.BinaryMessage {
			if _, werr := stdin.Write(payload); werr != nil {
				break
			}
			continue
		}
		var ctrl sshWSControlMsg
		if json.Unmarshal(payload, &ctrl) == nil {
			switch ctrl.Type {
			case "input":
				if _, werr := io.WriteString(stdin, ctrl.Data); werr != nil {
					return
				}
			case "resize":
				if ctrl.Cols > 0 && ctrl.Rows > 0 {
					_ = session.WindowChange(ctrl.Rows, ctrl.Cols)
				}
			}
		}
	}

	_ = stdin.Close()
	select {
	case <-doneCh:
	case <-time.After(500 * time.Millisecond):
	}
}

func runSSHExec(client *ssh.Client, cmd string) (string, error) {
	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	var stdout, stderr bytes.Buffer
	sess.Stdout = &stdout
	sess.Stderr = &stderr
	if err := sess.Run(cmd); err != nil {
		if stderr.Len() > 0 {
			return stdout.String(), fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
		}
		return stdout.String(), err
	}
	return stdout.String(), nil
}

// ======================= ls -la Parser & File Browser API =======================

type LSFileEntry struct {
	Name        string `json:"name"`
	Type        string `json:"type"` // "dir", "file", "symlink"
	Size        int64  `json:"size"`
	Permissions string `json:"permissions"`
	Owner       string `json:"owner"`
	Group       string `json:"group"`
	Modified    string `json:"modified"`
	LinkTarget  string `json:"linkTarget,omitempty"`
}

var (
	reISODate = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	reTZToken = regexp.MustCompile(`^[+-]\d{4}$`)
)

type fieldSpan struct {
	start int
	end   int
	text  string
}

func scanFieldSpans(line string) []fieldSpan {
	var spans []fieldSpan
	i := 0
	n := len(line)
	for i < n {
		for i < n && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i >= n {
			break
		}
		start := i
		for i < n && line[i] != ' ' && line[i] != '\t' {
			i++
		}
		spans = append(spans, fieldSpan{start: start, end: i, text: line[start:i]})
	}
	return spans
}

// parseLsLaOutput parses standard POSIX / GNU / BSD / BusyBox `ls -la` output.
func parseLsLaOutput(output string) []LSFileEntry {
	var entries []LSFileEntry
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r\n")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "total ") {
			continue
		}
		spans := scanFieldSpans(line)
		if len(spans) < 8 {
			continue
		}
		perms := spans[0].text
		if len(perms) < 10 {
			continue
		}
		firstChar := perms[0]
		switch firstChar {
		case 'd', '-', 'l', 'b', 'c', 'p', 's':
		default:
			continue
		}

		owner := spans[2].text
		group := spans[3].text

		// Handle device major,minor (e.g. "1, 3") where size spans two tokens
		sizeIdx := 4
		if strings.HasSuffix(spans[4].text, ",") && len(spans) > 9 {
			sizeIdx = 5
		}
		sizeVal, _ := strconv.ParseInt(spans[sizeIdx].text, 10, 64)

		dateIdx := sizeIdx + 1
		if dateIdx+2 >= len(spans) {
			continue
		}

		var modified string
		var nameStart int
		if reISODate.MatchString(spans[dateIdx].text) {
			// e.g. 2026-12-07 15:21 [optional +0800] <name>
			endDateTok := dateIdx + 1
			if dateIdx+2 < len(spans) && reTZToken.MatchString(spans[dateIdx+2].text) {
				endDateTok = dateIdx + 2
			}
			if endDateTok+1 >= len(spans) {
				continue
			}
			modified = strings.TrimSpace(line[spans[dateIdx].start:spans[endDateTok].end])
			nameStart = spans[endDateTok+1].start
		} else {
			// POSIX: Dec  7 15:21 <name>  OR  Dec  7  2025 <name>
			if dateIdx+3 >= len(spans) {
				continue
			}
			modified = strings.TrimSpace(line[spans[dateIdx].start:spans[dateIdx+2].end])
			nameStart = spans[dateIdx+3].start
		}

		rawName := line[nameStart:]
		name := rawName
		linkTarget := ""
		entryType := "file"
		switch firstChar {
		case 'd':
			entryType = "dir"
		case 'l':
			entryType = "symlink"
			if idx := strings.Index(rawName, " -> "); idx != -1 {
				name = rawName[:idx]
				linkTarget = rawName[idx+4:]
			}
		}

		if name == "." || name == ".." || name == "" {
			continue
		}

		entries = append(entries, LSFileEntry{
			Name:        name,
			Type:        entryType,
			Size:        sizeVal,
			Permissions: perms,
			Owner:       owner,
			Group:       group,
			Modified:    modified,
			LinkTarget:  linkTarget,
		})
	}
	return entries
}

func (s *ProxyServer) handleSSHListDir(w http.ResponseWriter, r *http.Request) {
	sessionID := r.URL.Query().Get("sessionId")
	entry, ok := s.sshSessions.Get(sessionID)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "SSH 会话不存在或已关闭")
		return
	}
	if !entry.CanBrowseFiles {
		writeJSONError(w, http.StatusForbidden, "当前连接未保存凭证且未使用 Profile 公钥认证，无法使用文件浏览器")
		return
	}

	reqPath := strings.TrimSpace(r.URL.Query().Get("path"))
	if reqPath == "" || reqPath == "~" {
		reqPath = entry.HomeDir
	} else if strings.HasPrefix(reqPath, "~/") {
		reqPath = path.Clean(entry.HomeDir + "/" + strings.TrimPrefix(reqPath, "~/"))
	} else {
		reqPath = path.Clean(reqPath)
	}
	if reqPath == "." || reqPath == "" {
		reqPath = entry.HomeDir
	}

	// Send `ls -la <path>` as required by spec (LC_ALL=C ensures consistent POSIX date/column formatting).
	// Using trailing slash on symlink directory check? Actually if user opens a symlink, `-L` or trailing `/`?
	// Let's keep exact `ls -la <path>`; if path is a symlink to dir, adding trailing `/` when navigating into symlink lists target dir!
	cmd := "LC_ALL=C ls -la " + shellQuote(reqPath)
	out, err := runSSHExec(entry.Client, cmd)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "读取目录失败: "+err.Error())
		return
	}

	entries := parseLsLaOutput(out)
	// If reqPath is a symlink to a directory, `ls -la /path/to/sym` prints only 1 line `lrwxrwxrwx ... /path/to/sym -> target`.
	// Retry with trailing `/` if that happened.
	if len(entries) == 1 && entries[0].Type == "symlink" && (entries[0].Name == reqPath || strings.HasSuffix(reqPath, "/"+entries[0].Name)) {
		if dirOut, derr := runSSHExec(entry.Client, "LC_ALL=C ls -la "+shellQuote(strings.TrimRight(reqPath, "/")+"/")); derr == nil {
			entries = parseLsLaOutput(dirOut)
		}
	}

	parent := path.Dir(reqPath)
	writeJSON(w, http.StatusOK, map[string]any{
		"path":    reqPath,
		"parent":  parent,
		"homeDir": entry.HomeDir,
		"entries": entries,
	})
}

func readSCPAck(r *bufio.Reader) error {
	b, err := r.ReadByte()
	if err != nil {
		return err
	}
	switch b {
	case 0:
		return nil
	case 1, 2:
		msg, _ := r.ReadString('\n')
		return errors.New(strings.TrimSpace(msg))
	default:
		return fmt.Errorf("unexpected scp response byte %d", b)
	}
}

func (s *ProxyServer) handleSSHSCPDownload(w http.ResponseWriter, r *http.Request) {
	sessionID := r.URL.Query().Get("sessionId")
	remotePath := strings.TrimSpace(r.URL.Query().Get("path"))
	entry, ok := s.sshSessions.Get(sessionID)
	if !ok {
		http.Error(w, "SSH 会话不存在或已关闭", http.StatusNotFound)
		return
	}
	if !entry.CanBrowseFiles {
		http.Error(w, "当前连接不允许浏览/下载文件", http.StatusForbidden)
		return
	}
	if remotePath == "" {
		http.Error(w, "缺少文件路径", http.StatusBadRequest)
		return
	}

	sess, err := entry.Client.NewSession()
	if err != nil {
		http.Error(w, "创建 SSH 会话失败: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer sess.Close()

	stdin, err := sess.StdinPipe()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	var stderr bytes.Buffer
	sess.Stderr = &stderr

	if err := sess.Start("scp -f " + shellQuote(remotePath)); err != nil {
		http.Error(w, "启动 scp 失败: "+err.Error(), http.StatusBadGateway)
		return
	}

	br := bufio.NewReader(stdout)
	// Step 1: Tell remote scp we are ready.
	if _, err := stdin.Write([]byte{0}); err != nil {
		http.Error(w, "scp 握手失败: "+err.Error(), http.StatusBadGateway)
		return
	}

	// Step 2: Read header (skip optional 'T' mtime header if sent, read 'C<mode> <size> <name>\n')
	var fileSize int64
	var fileName string
	for {
		b, err := br.ReadByte()
		if err != nil {
			errMsg := strings.TrimSpace(stderr.String())
			if errMsg == "" {
				errMsg = err.Error()
			}
			http.Error(w, "scp 读取头失败: "+errMsg, http.StatusBadGateway)
			return
		}
		if b == 1 || b == 2 {
			msg, _ := br.ReadString('\n')
			http.Error(w, "scp 错误: "+strings.TrimSpace(msg), http.StatusBadRequest)
			return
		}
		line, err := br.ReadString('\n')
		if err != nil {
			http.Error(w, "scp 读取协议头失败: "+err.Error(), http.StatusBadGateway)
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if b == 'T' {
			_, _ = stdin.Write([]byte{0})
			continue
		}
		if b == 'C' {
			parts := strings.SplitN(line, " ", 3)
			if len(parts) != 3 {
				http.Error(w, "无效 scp 文件头", http.StatusBadGateway)
				return
			}
			sz, err := strconv.ParseInt(parts[1], 10, 64)
			if err != nil || sz < 0 {
				http.Error(w, "无效 scp 文件大小", http.StatusBadGateway)
				return
			}
			fileSize = sz
			fileName = path.Base(parts[2])
			break
		}
		http.Error(w, fmt.Sprintf("不支持的 scp 响应类型 %q", b), http.StatusBadGateway)
		return
	}

	if fileName == "" || fileName == "." || fileName == "/" {
		fileName = path.Base(remotePath)
	}

	// Step 3: Acknowledge header to start file transfer
	if _, err := stdin.Write([]byte{0}); err != nil {
		http.Error(w, "scp 确认失败: "+err.Error(), http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(fileSize, 10))
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename*=UTF-8''%s", url.PathEscape(fileName)))
	w.WriteHeader(http.StatusOK)

	_, _ = io.CopyN(w, br, fileSize)
	_ = readSCPAck(br)
	_, _ = stdin.Write([]byte{0})
	_ = stdin.Close()
	_ = sess.Wait()
}

func (s *ProxyServer) handleSSHSCPUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	if err := r.ParseMultipartForm(64 << 20); err != nil {
		writeJSONError(w, http.StatusBadRequest, "解析上传表单失败: "+err.Error())
		return
	}

	sessionID := r.FormValue("sessionId")
	remoteDir := strings.TrimSpace(r.FormValue("dir"))
	entry, ok := s.sshSessions.Get(sessionID)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "SSH 会话不存在或已关闭")
		return
	}
	if !entry.CanBrowseFiles {
		writeJSONError(w, http.StatusForbidden, "当前连接不允许上传文件")
		return
	}
	if remoteDir == "" || remoteDir == "~" {
		remoteDir = entry.HomeDir
	}

	file, header, err := r.FormFile("file")
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "缺少上传文件: "+err.Error())
		return
	}
	defer file.Close()

	baseName := path.Base(strings.ReplaceAll(header.Filename, "\\", "/"))
	baseName = strings.NewReplacer("\n", "", "\r", "").Replace(baseName)
	if baseName == "" || baseName == "." || baseName == ".." {
		writeJSONError(w, http.StatusBadRequest, "非法文件名")
		return
	}

	// Ensure exact byte size even if Multipart FileHeader.Size is unknown (-1)
	fileSize := header.Size
	var uploadReader io.Reader = file
	if fileSize < 0 {
		data, err := io.ReadAll(file)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "读取上传文件失败: "+err.Error())
			return
		}
		fileSize = int64(len(data))
		uploadReader = bytes.NewReader(data)
	}

	sess, err := entry.Client.NewSession()
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "创建 SSH 会话失败: "+err.Error())
		return
	}
	defer sess.Close()

	stdin, err := sess.StdinPipe()
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	var stderr bytes.Buffer
	sess.Stderr = &stderr

	if err := sess.Start("scp -t " + shellQuote(remoteDir)); err != nil {
		writeJSONError(w, http.StatusBadGateway, "启动 scp 失败: "+err.Error())
		return
	}

	br := bufio.NewReader(stdout)
	if err := readSCPAck(br); err != nil {
		writeJSONError(w, http.StatusBadGateway, "scp 初始化失败: "+err.Error())
		return
	}

	if _, err := fmt.Fprintf(stdin, "C0644 %d %s\n", fileSize, baseName); err != nil {
		writeJSONError(w, http.StatusBadGateway, "scp 发送文件头失败: "+err.Error())
		return
	}
	if err := readSCPAck(br); err != nil {
		writeJSONError(w, http.StatusBadRequest, "scp 拒绝文件: "+err.Error())
		return
	}

	if _, err := io.CopyN(stdin, uploadReader, fileSize); err != nil {
		writeJSONError(w, http.StatusBadGateway, "scp 传输数据失败: "+err.Error())
		return
	}
	if _, err := stdin.Write([]byte{0}); err != nil {
		writeJSONError(w, http.StatusBadGateway, "scp 结束标记失败: "+err.Error())
		return
	}
	if err := readSCPAck(br); err != nil {
		writeJSONError(w, http.StatusBadGateway, "scp 校验失败: "+err.Error())
		return
	}

	_ = stdin.Close()
	if err := sess.Wait(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		writeJSONError(w, http.StatusBadGateway, "scp 上传完成异常: "+msg)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"name": baseName,
		"size": fileSize,
		"dir":  remoteDir,
	})
}
