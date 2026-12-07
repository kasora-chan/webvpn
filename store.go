package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"golang.org/x/crypto/ssh"
)

var reValidProfileName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

type Profile struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	ProxyURL      string `json:"proxy_url"`
	SSHPrivateKey string `json:"-"`
	SSHPublicKey  string `json:"ssh_public_key"`
	CreatedAt     string `json:"created_at"`
	UpdatedAt     string `json:"updated_at"`
}

type ProfileCookie struct {
	ID        int64  `json:"id"`
	ProfileID int64  `json:"profile_id"`
	Site      string `json:"site"`
	Domain    string `json:"domain"`
	Path      string `json:"path"`
	Name      string `json:"name"`
	Value     string `json:"value"`
	Secure    bool   `json:"secure"`
	HTTPOnly  bool   `json:"http_only"`
	SameSite  string `json:"same_site"`
	ExpiresAt int64  `json:"expires_at"`
	UpdatedAt string `json:"updated_at"`
}

type CookieSiteSummary struct {
	Site  string `json:"site"`
	Count int    `json:"count"`
}

type Bookmark struct {
	ID               int64  `json:"id"`
	Title            string `json:"title"`
	Description      string `json:"description"`
	Protocol         string `json:"protocol"`
	Target           string `json:"target"`
	Host             string `json:"host"`
	Port             int    `json:"port"`
	Username         string `json:"username"`
	Password         string `json:"password,omitempty"`
	HasPassword      bool   `json:"has_password"`
	Domain           string `json:"domain"`
	AuthType         string `json:"auth_type"`
	ProfileName      string `json:"profile_name"`
	DisableSSLVerify bool   `json:"disable_ssl_verify"`
	IconColor        string `json:"icon_color"`
	SortOrder        int    `json:"sort_order"`
	CreatedAt        string `json:"created_at"`
}

type HistoryEntry struct {
	ID               int64  `json:"id"`
	Protocol         string `json:"protocol"`
	DisplayURL       string `json:"display_url"`
	LaunchURL        string `json:"launch_url"`
	Host             string `json:"host"`
	ProfileName      string `json:"profile_name"`
	DisableSSLVerify bool   `json:"disable_ssl_verify"`
	CreatedAt        string `json:"created_at"`
}

type SSHCredential struct {
	ID          int64  `json:"id"`
	ProfileName string `json:"profile_name"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Username    string `json:"username"`
	Password    string `json:"password"`
	UpdatedAt   string `json:"updated_at"`
}

type Store struct {
	db      *sql.DB
	dataDir string
}

func hashPassword(pwd string) string {
	if pwd == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(pwd))
	return hex.EncodeToString(sum[:])
}

func generateSSHKeypair(comment string) (privatePEM string, publicAuthorized string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	pemBlock, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return "", "", err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", "", err
	}
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	if comment != "" {
		pubLine += " " + comment
	}
	return string(pem.EncodeToMemory(pemBlock)), pubLine, nil
}

func OpenStore(dataDir string) (*Store, error) {
	if dataDir == "" {
		dataDir = "./data"
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, fmt.Errorf("create data dir %s: %w", dataDir, err)
	}
	dbPath := filepath.Join(dataDir, "webvpn.db")
	db, err := sql.Open("sqlite3", dbPath+"?_journal_mode=WAL&_busy_timeout=5000&_foreign_keys=on")
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", dbPath, err)
	}
	db.SetMaxOpenConns(1)

	s := &Store{db: db, dataDir: dataDir}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	const schema = `
CREATE TABLE IF NOT EXISTS settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS profiles (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT UNIQUE NOT NULL,
	proxy_url TEXT NOT NULL DEFAULT '',
	ssh_private_key TEXT NOT NULL,
	ssh_public_key TEXT NOT NULL,
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
	updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS profile_cookies (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	profile_id INTEGER NOT NULL,
	site TEXT NOT NULL,
	domain TEXT NOT NULL,
	path TEXT NOT NULL DEFAULT '/',
	name TEXT NOT NULL,
	value TEXT NOT NULL DEFAULT '',
	secure INTEGER NOT NULL DEFAULT 0,
	http_only INTEGER NOT NULL DEFAULT 0,
	same_site TEXT NOT NULL DEFAULT '',
	expires_at INTEGER NOT NULL DEFAULT 0,
	updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
	UNIQUE(profile_id, domain, path, name),
	FOREIGN KEY(profile_id) REFERENCES profiles(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_profile_cookies_site ON profile_cookies(profile_id, site);

CREATE TABLE IF NOT EXISTS bookmarks (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	title TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	protocol TEXT NOT NULL,
	target TEXT NOT NULL,
	host TEXT NOT NULL DEFAULT '',
	port INTEGER NOT NULL DEFAULT 0,
	username TEXT NOT NULL DEFAULT '',
	password TEXT NOT NULL DEFAULT '',
	domain TEXT NOT NULL DEFAULT '',
	auth_type TEXT NOT NULL DEFAULT '',
	profile_name TEXT NOT NULL DEFAULT 'default',
	disable_ssl_verify INTEGER NOT NULL DEFAULT 0,
	icon_color TEXT NOT NULL DEFAULT '#2f5bff',
	sort_order INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS history (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	protocol TEXT NOT NULL,
	display_url TEXT NOT NULL,
	launch_url TEXT NOT NULL,
	host TEXT NOT NULL DEFAULT '',
	profile_name TEXT NOT NULL DEFAULT '',
	disable_ssl_verify INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS ssh_credentials (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	profile_name TEXT NOT NULL,
	host TEXT NOT NULL,
	port INTEGER NOT NULL DEFAULT 22,
	username TEXT NOT NULL,
	password TEXT NOT NULL,
	updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
	UNIQUE(profile_name, host, port, username)
);
`
	if _, err := s.db.Exec(schema); err != nil {
		return fmt.Errorf("migrate schema: %w", err)
	}
	return nil
}

// InitBootstrap initializes port, initial password, and default profile ONLY when first initialized.
func (s *Store) InitBootstrap(envPort, envPassword string) (port string, passwordHash string, err error) {
	if envPort == "" {
		envPort = "8787"
	}

	var initialized string
	err = s.db.QueryRow(`SELECT value FROM settings WHERE key = 'initialized'`).Scan(&initialized)
	if errors.Is(err, sql.ErrNoRows) || initialized != "1" {
		tx, txErr := s.db.Begin()
		if txErr != nil {
			return "", "", txErr
		}
		defer func() {
			if err != nil {
				_ = tx.Rollback()
			}
		}()

		port = strings.TrimSpace(envPort)
		if _, err = strconv.Atoi(port); err != nil {
			port = "8787"
		}
		passwordHash = hashPassword(envPassword)

		for k, v := range map[string]string{
			"port":          port,
			"password_hash": passwordHash,
			"initialized":   "1",
		} {
			if _, err = tx.Exec(`INSERT OR REPLACE INTO settings(key, value) VALUES(?, ?)`, k, v); err != nil {
				return "", "", err
			}
		}
		if err = tx.Commit(); err != nil {
			return "", "", err
		}
	} else if err != nil {
		return "", "", err
	} else {
		port, err = s.GetSetting("port", "8787")
		if err != nil {
			return "", "", err
		}
		passwordHash, err = s.GetSetting("password_hash", "")
		if err != nil {
			return "", "", err
		}
	}

	if err := s.EnsureDefaultProfile(); err != nil {
		return "", "", err
	}
	return port, passwordHash, nil
}

func (s *Store) EnsureDefaultProfile() error {
	_, err := s.GetProfile("default")
	if err == nil {
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	_, err = s.CreateProfile("default", "")
	return err
}

func (s *Store) GetSetting(key, fallback string) (string, error) {
	var val string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return fallback, nil
	}
	if err != nil {
		return "", err
	}
	return val, nil
}

func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT OR REPLACE INTO settings(key, value) VALUES(?, ?)`, key, value)
	return err
}

func ValidateProfileName(name string) error {
	if !reValidProfileName.MatchString(name) {
		return fmt.Errorf("profile名称仅支持字母、数字、点、下划线和连字符 (1-64位)")
	}
	return nil
}

func ValidateProxyURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("无效代理地址")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "http", "https", "socks5", "socks5h":
		u.Scheme = scheme
		return u.String(), nil
	default:
		return "", fmt.Errorf("代理协议仅支持 http、https、socks5、socks5h")
	}
}

func (s *Store) ListProfiles() ([]Profile, error) {
	rows, err := s.db.Query(`SELECT id, name, proxy_url, ssh_private_key, ssh_public_key, created_at, updated_at
		FROM profiles ORDER BY CASE WHEN name='default' THEN 0 ELSE 1 END, name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Profile
	for rows.Next() {
		var p Profile
		if err := rows.Scan(&p.ID, &p.Name, &p.ProxyURL, &p.SSHPrivateKey, &p.SSHPublicKey, &p.CreatedAt, &p.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) GetProfile(name string) (*Profile, error) {
	if name == "" {
		name = "default"
	}
	var p Profile
	err := s.db.QueryRow(`SELECT id, name, proxy_url, ssh_private_key, ssh_public_key, created_at, updated_at
		FROM profiles WHERE name = ?`, name).Scan(
		&p.ID, &p.Name, &p.ProxyURL, &p.SSHPrivateKey, &p.SSHPublicKey, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *Store) CreateProfile(name, proxyURL string) (*Profile, error) {
	name = strings.TrimSpace(name)
	if err := ValidateProfileName(name); err != nil {
		return nil, err
	}
	cleanProxy, err := ValidateProxyURL(proxyURL)
	if err != nil {
		return nil, err
	}
	privPEM, pubLine, err := generateSSHKeypair("webvpn-" + name)
	if err != nil {
		return nil, err
	}
	_, err = s.db.Exec(
		`INSERT INTO profiles(name, proxy_url, ssh_private_key, ssh_public_key) VALUES(?, ?, ?, ?)`,
		name, cleanProxy, privPEM, pubLine,
	)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, fmt.Errorf("profile %q 已存在", name)
		}
		return nil, err
	}
	return s.GetProfile(name)
}

func (s *Store) UpdateProfileProxy(name, proxyURL string) error {
	cleanProxy, err := ValidateProxyURL(proxyURL)
	if err != nil {
		return err
	}
	res, err := s.db.Exec(`UPDATE profiles SET proxy_url = ?, updated_at = CURRENT_TIMESTAMP WHERE name = ?`, cleanProxy, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) RegenerateProfileSSHKey(name string) (*Profile, error) {
	privPEM, pubLine, err := generateSSHKeypair("webvpn-" + name)
	if err != nil {
		return nil, err
	}
	res, err := s.db.Exec(
		`UPDATE profiles SET ssh_private_key = ?, ssh_public_key = ?, updated_at = CURRENT_TIMESTAMP WHERE name = ?`,
		privPEM, pubLine, name,
	)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, sql.ErrNoRows
	}
	return s.GetProfile(name)
}

func (s *Store) DeleteProfile(name string) error {
	if name == "default" {
		return fmt.Errorf("默认 profile 'default' 不可删除")
	}
	res, err := s.db.Exec(`DELETE FROM profiles WHERE name = ?`, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// ======================= Cookie Jar =======================

func normalizeCookieSite(domain string) string {
	d := strings.ToLower(strings.TrimSpace(domain))
	return strings.TrimPrefix(d, ".")
}

func domainMatchesHost(cookieDomain, host string) bool {
	cookieDomain = strings.ToLower(strings.TrimSpace(cookieDomain))
	host = strings.ToLower(strings.TrimSpace(host))
	if cookieDomain == "" || host == "" {
		return false
	}
	if strings.HasPrefix(cookieDomain, ".") {
		base := cookieDomain[1:]
		return host == base || strings.HasSuffix(host, cookieDomain)
	}
	return host == cookieDomain
}

func pathMatchesRequest(cookiePath, reqPath string) bool {
	if cookiePath == "" || cookiePath == "/" {
		return true
	}
	if reqPath == "" {
		reqPath = "/"
	}
	if !strings.HasPrefix(reqPath, cookiePath) {
		return false
	}
	if len(reqPath) == len(cookiePath) || strings.HasSuffix(cookiePath, "/") {
		return true
	}
	return reqPath[len(cookiePath)] == '/'
}

func (s *Store) ListProfileCookieSites(profileName string) ([]CookieSiteSummary, error) {
	p, err := s.GetProfile(profileName)
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	rows, err := s.db.Query(
		`SELECT site, COUNT(*) FROM profile_cookies
		 WHERE profile_id = ? AND (expires_at = 0 OR expires_at > ?)
		 GROUP BY site ORDER BY site ASC`,
		p.ID, now,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CookieSiteSummary
	for rows.Next() {
		var cs CookieSiteSummary
		if err := rows.Scan(&cs.Site, &cs.Count); err != nil {
			return nil, err
		}
		out = append(out, cs)
	}
	return out, rows.Err()
}

func (s *Store) ListProfileCookies(profileName, site string) ([]ProfileCookie, error) {
	p, err := s.GetProfile(profileName)
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	query := `SELECT id, profile_id, site, domain, path, name, value, secure, http_only, same_site, expires_at, updated_at
		FROM profile_cookies WHERE profile_id = ? AND (expires_at = 0 OR expires_at > ?)`
	args := []any{p.ID, now}
	if site != "" {
		query += ` AND site = ?`
		args = append(args, normalizeCookieSite(site))
	}
	query += ` ORDER BY site ASC, name ASC, path ASC`
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ProfileCookie
	for rows.Next() {
		var c ProfileCookie
		var sec, ho int
		if err := rows.Scan(&c.ID, &c.ProfileID, &c.Site, &c.Domain, &c.Path, &c.Name, &c.Value, &sec, &ho, &c.SameSite, &c.ExpiresAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		c.Secure = sec == 1
		c.HTTPOnly = ho == 1
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) GetMatchingCookies(profileName string, targetURL *url.URL, includeHTTPOnly bool) ([]ProfileCookie, error) {
	p, err := s.GetProfile(profileName)
	if err != nil {
		return nil, err
	}
	host := strings.ToLower(targetURL.Hostname())
	now := time.Now().Unix()
	rows, err := s.db.Query(
		`SELECT id, profile_id, site, domain, path, name, value, secure, http_only, same_site, expires_at, updated_at
		 FROM profile_cookies WHERE profile_id = ? AND (expires_at = 0 OR expires_at > ?)`,
		p.ID, now,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var matched []ProfileCookie
	for rows.Next() {
		var c ProfileCookie
		var sec, ho int
		if err := rows.Scan(&c.ID, &c.ProfileID, &c.Site, &c.Domain, &c.Path, &c.Name, &c.Value, &sec, &ho, &c.SameSite, &c.ExpiresAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		c.Secure = sec == 1
		c.HTTPOnly = ho == 1
		if !includeHTTPOnly && c.HTTPOnly {
			continue
		}
		if c.Secure && targetURL.Scheme != "https" {
			continue
		}
		if !domainMatchesHost(c.Domain, host) {
			continue
		}
		if !pathMatchesRequest(c.Path, targetURL.Path) {
			continue
		}
		matched = append(matched, c)
	}
	return matched, rows.Err()
}

func (s *Store) UpsertProfileCookie(profileName string, c ProfileCookie) error {
	p, err := s.GetProfile(profileName)
	if err != nil {
		return err
	}
	c.Name = strings.TrimSpace(c.Name)
	if c.Name == "" {
		return fmt.Errorf("cookie名称不能为空")
	}
	c.Domain = strings.ToLower(strings.TrimSpace(c.Domain))
	c.Site = normalizeCookieSite(c.Site)
	if c.Domain == "" && c.Site != "" {
		c.Domain = c.Site
	}
	if c.Site == "" && c.Domain != "" {
		c.Site = normalizeCookieSite(c.Domain)
	}
	if c.Domain == "" {
		return fmt.Errorf("cookie站点/域名不能为空")
	}
	if c.Path == "" {
		c.Path = "/"
	}
	sec := 0
	if c.Secure {
		sec = 1
	}
	ho := 0
	if c.HTTPOnly {
		ho = 1
	}

	if c.ID > 0 {
		res, err := s.db.Exec(
			`UPDATE profile_cookies SET site=?, domain=?, path=?, name=?, value=?, secure=?, http_only=?, same_site=?, expires_at=?, updated_at=CURRENT_TIMESTAMP
			 WHERE id=? AND profile_id=?`,
			c.Site, c.Domain, c.Path, c.Name, c.Value, sec, ho, c.SameSite, c.ExpiresAt, c.ID, p.ID,
		)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			return nil
		}
	}

	_, err = s.db.Exec(
		`INSERT INTO profile_cookies(profile_id, site, domain, path, name, value, secure, http_only, same_site, expires_at, updated_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
		 ON CONFLICT(profile_id, domain, path, name) DO UPDATE SET
		 site=excluded.site, value=excluded.value, secure=excluded.secure, http_only=excluded.http_only,
		 same_site=excluded.same_site, expires_at=excluded.expires_at, updated_at=CURRENT_TIMESTAMP`,
		p.ID, c.Site, c.Domain, c.Path, c.Name, c.Value, sec, ho, c.SameSite, c.ExpiresAt,
	)
	return err
}

func parseCookieTime(raw string) (time.Time, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, false
	}
	if t, err := http.ParseTime(raw); err == nil {
		return t, true
	}
	layouts := []string{
		"Mon, 02-Jan-2006 15:04:05 MST",
		"Monday, 02-Jan-06 15:04:05 MST",
		"Mon, 02 Jan 2006 15:04:05 -0700",
		"02-Jan-2006 15:04:05 MST",
		time.RFC3339,
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, raw); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func parseRawSetCookie(raw string, targetURL *url.URL) (cookie ProfileCookie, expired bool, ok bool) {
	parts := strings.Split(raw, ";")
	if len(parts) == 0 {
		return cookie, false, false
	}
	kv := strings.SplitN(strings.TrimSpace(parts[0]), "=", 2)
	if len(kv) != 2 {
		return cookie, false, false
	}
	name := strings.TrimSpace(kv[0])
	if name == "" {
		return cookie, false, false
	}
	host := strings.ToLower(targetURL.Hostname())
	cookie.Name = name
	cookie.Value = strings.TrimSpace(kv[1])
	cookie.Domain = host
	cookie.Site = host
	cookie.Path = "/"

	var hasMaxAge bool
	for _, attr := range parts[1:] {
		attr = strings.TrimSpace(attr)
		if attr == "" {
			continue
		}
		akv := strings.SplitN(attr, "=", 2)
		aName := strings.ToLower(strings.TrimSpace(akv[0]))
		var aVal string
		if len(akv) == 2 {
			aVal = strings.TrimSpace(akv[1])
		}
		switch aName {
		case "domain":
			d := strings.ToLower(strings.TrimPrefix(aVal, "."))
			if d != "" && (host == d || strings.HasSuffix(host, "."+d)) {
				cookie.Domain = "." + d
				cookie.Site = d
			}
		case "path":
			if strings.HasPrefix(aVal, "/") {
				cookie.Path = aVal
			}
		case "secure":
			cookie.Secure = true
		case "httponly":
			cookie.HTTPOnly = true
		case "samesite":
			cookie.SameSite = aVal
		case "max-age":
			if secs, err := strconv.ParseInt(aVal, 10, 64); err == nil {
				hasMaxAge = true
				if secs <= 0 {
					expired = true
				} else {
					cookie.ExpiresAt = time.Now().Unix() + secs
				}
			}
		case "expires":
			if !hasMaxAge {
				if t, parsed := parseCookieTime(aVal); parsed {
					if !t.After(time.Now()) {
						expired = true
					} else {
						cookie.ExpiresAt = t.Unix()
					}
				}
			}
		}
	}
	return cookie, expired, true
}

func (s *Store) SaveSetCookies(profileName string, rawSetCookies []string, targetURL *url.URL) error {
	if len(rawSetCookies) == 0 || targetURL == nil {
		return nil
	}
	p, err := s.GetProfile(profileName)
	if err != nil {
		return err
	}
	for _, raw := range rawSetCookies {
		c, expired, ok := parseRawSetCookie(raw, targetURL)
		if !ok {
			continue
		}
		if expired {
			_, _ = s.db.Exec(
				`DELETE FROM profile_cookies WHERE profile_id=? AND domain=? AND path=? AND name=?`,
				p.ID, c.Domain, c.Path, c.Name,
			)
			continue
		}
		if err := s.UpsertProfileCookie(profileName, c); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) SaveDocumentCookieString(profileName string, targetURL *url.URL, rawCookie string) error {
	c, expired, ok := parseRawSetCookie(rawCookie, targetURL)
	if !ok {
		return nil
	}
	// JS cannot set HttpOnly cookies.
	c.HTTPOnly = false
	p, err := s.GetProfile(profileName)
	if err != nil {
		return err
	}
	if expired {
		_, err := s.db.Exec(
			`DELETE FROM profile_cookies WHERE profile_id=? AND domain=? AND path=? AND name=? AND http_only=0`,
			p.ID, c.Domain, c.Path, c.Name,
		)
		return err
	}
	return s.UpsertProfileCookie(profileName, c)
}

func (s *Store) DeleteProfileCookie(profileName string, cookieID int64) error {
	p, err := s.GetProfile(profileName)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`DELETE FROM profile_cookies WHERE id=? AND profile_id=?`, cookieID, p.ID)
	return err
}

func (s *Store) DeleteProfileSiteCookies(profileName, site string) error {
	p, err := s.GetProfile(profileName)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`DELETE FROM profile_cookies WHERE profile_id=? AND site=?`, p.ID, normalizeCookieSite(site))
	return err
}

// ======================= Bookmarks (User Recommendations) =======================

func (s *Store) ListBookmarks(includeSecrets bool) ([]Bookmark, error) {
	rows, err := s.db.Query(
		`SELECT id, title, description, protocol, target, host, port, username, password, domain, auth_type,
		        profile_name, disable_ssl_verify, icon_color, sort_order, created_at
		 FROM bookmarks ORDER BY sort_order ASC, id DESC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Bookmark
	for rows.Next() {
		var b Bookmark
		var insecure int
		if err := rows.Scan(
			&b.ID, &b.Title, &b.Description, &b.Protocol, &b.Target, &b.Host, &b.Port,
			&b.Username, &b.Password, &b.Domain, &b.AuthType, &b.ProfileName,
			&insecure, &b.IconColor, &b.SortOrder, &b.CreatedAt,
		); err != nil {
			return nil, err
		}
		b.DisableSSLVerify = insecure == 1
		b.HasPassword = b.Password != ""
		if !includeSecrets {
			b.Password = ""
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *Store) GetBookmark(id int64) (*Bookmark, error) {
	var b Bookmark
	var insecure int
	err := s.db.QueryRow(
		`SELECT id, title, description, protocol, target, host, port, username, password, domain, auth_type,
		        profile_name, disable_ssl_verify, icon_color, sort_order, created_at
		 FROM bookmarks WHERE id = ?`, id,
	).Scan(
		&b.ID, &b.Title, &b.Description, &b.Protocol, &b.Target, &b.Host, &b.Port,
		&b.Username, &b.Password, &b.Domain, &b.AuthType, &b.ProfileName,
		&insecure, &b.IconColor, &b.SortOrder, &b.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	b.DisableSSLVerify = insecure == 1
	b.HasPassword = b.Password != ""
	return &b, nil
}

func (s *Store) CreateBookmark(b Bookmark) (*Bookmark, error) {
	b.Title = strings.TrimSpace(b.Title)
	b.Protocol = strings.ToLower(strings.TrimSpace(b.Protocol))
	if b.Title == "" {
		return nil, fmt.Errorf("名称不能为空")
	}
	switch b.Protocol {
	case "http", "https", "ssh", "vnc", "rdp":
	default:
		return nil, fmt.Errorf("不支持的协议: %s", b.Protocol)
	}
	if b.ProfileName == "" {
		b.ProfileName = "default"
	}
	if b.IconColor == "" {
		b.IconColor = "#2f5bff"
	}
	insecure := 0
	if b.DisableSSLVerify && b.Protocol == "https" {
		insecure = 1
	}
	res, err := s.db.Exec(
		`INSERT INTO bookmarks(title, description, protocol, target, host, port, username, password, domain, auth_type,
		                       profile_name, disable_ssl_verify, icon_color, sort_order)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		b.Title, b.Description, b.Protocol, b.Target, b.Host, b.Port, b.Username, b.Password,
		b.Domain, b.AuthType, b.ProfileName, insecure, b.IconColor, b.SortOrder,
	)
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	return s.GetBookmark(id)
}

func (s *Store) UpdateBookmark(b Bookmark) error {
	existing, err := s.GetBookmark(b.ID)
	if err != nil {
		return err
	}
	if b.Password == "" && b.HasPassword {
		b.Password = existing.Password
	}
	if b.ProfileName == "" {
		b.ProfileName = "default"
	}
	if b.IconColor == "" {
		b.IconColor = "#2f5bff"
	}
	insecure := 0
	if b.DisableSSLVerify && b.Protocol == "https" {
		insecure = 1
	}
	_, err = s.db.Exec(
		`UPDATE bookmarks SET title=?, description=?, protocol=?, target=?, host=?, port=?, username=?, password=?,
		 domain=?, auth_type=?, profile_name=?, disable_ssl_verify=?, icon_color=?, sort_order=? WHERE id=?`,
		strings.TrimSpace(b.Title), b.Description, strings.ToLower(strings.TrimSpace(b.Protocol)),
		b.Target, b.Host, b.Port, b.Username, b.Password, b.Domain, b.AuthType,
		b.ProfileName, insecure, b.IconColor, b.SortOrder, b.ID,
	)
	return err
}

func (s *Store) DeleteBookmark(id int64) error {
	_, err := s.db.Exec(`DELETE FROM bookmarks WHERE id = ?`, id)
	return err
}

// ======================= History =======================

func (s *Store) ListHistory(limit int) ([]HistoryEntry, error) {
	if limit <= 0 {
		limit = 30
	}
	rows, err := s.db.Query(
		`SELECT id, protocol, display_url, launch_url, host, profile_name, disable_ssl_verify, created_at
		 FROM history ORDER BY id DESC LIMIT ?`, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []HistoryEntry
	for rows.Next() {
		var h HistoryEntry
		var insecure int
		if err := rows.Scan(&h.ID, &h.Protocol, &h.DisplayURL, &h.LaunchURL, &h.Host, &h.ProfileName, &insecure, &h.CreatedAt); err != nil {
			return nil, err
		}
		h.DisableSSLVerify = insecure == 1
		out = append(out, h)
	}
	return out, rows.Err()
}

func (s *Store) AddHistory(h HistoryEntry) (*HistoryEntry, error) {
	h.Protocol = strings.ToLower(strings.TrimSpace(h.Protocol))
	h.DisplayURL = strings.TrimSpace(h.DisplayURL)
	h.LaunchURL = strings.TrimSpace(h.LaunchURL)
	if h.DisplayURL == "" || h.LaunchURL == "" {
		return nil, fmt.Errorf("invalid history entry")
	}
	insecure := 0
	if h.DisableSSLVerify {
		insecure = 1
	}
	// Deduplicate identical consecutive or previous exact entries so latest jumps to top.
	_, _ = s.db.Exec(
		`DELETE FROM history WHERE protocol=? AND display_url=? AND profile_name=? AND disable_ssl_verify=?`,
		h.Protocol, h.DisplayURL, h.ProfileName, insecure,
	)
	res, err := s.db.Exec(
		`INSERT INTO history(protocol, display_url, launch_url, host, profile_name, disable_ssl_verify)
		 VALUES(?, ?, ?, ?, ?, ?)`,
		h.Protocol, h.DisplayURL, h.LaunchURL, h.Host, h.ProfileName, insecure,
	)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	// Cap history table to 200 items.
	_, _ = s.db.Exec(`DELETE FROM history WHERE id NOT IN (SELECT id FROM history ORDER BY id DESC LIMIT 200)`)
	h.ID = id
	return &h, nil
}

func (s *Store) DeleteHistory(id int64) error {
	_, err := s.db.Exec(`DELETE FROM history WHERE id = ?`, id)
	return err
}

func (s *Store) ClearHistory() error {
	_, err := s.db.Exec(`DELETE FROM history`)
	return err
}

// ======================= SSH Credentials =======================

func (s *Store) SaveSSHCredential(c SSHCredential) error {
	if c.ProfileName == "" {
		c.ProfileName = "default"
	}
	if c.Port <= 0 {
		c.Port = 22
	}
	_, err := s.db.Exec(
		`INSERT INTO ssh_credentials(profile_name, host, port, username, password, updated_at)
		 VALUES(?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
		 ON CONFLICT(profile_name, host, port, username) DO UPDATE SET
		 password=excluded.password, updated_at=CURRENT_TIMESTAMP`,
		c.ProfileName, strings.ToLower(c.Host), c.Port, c.Username, c.Password,
	)
	return err
}

func (s *Store) GetSSHCredential(profileName, host string, port int, username string) (*SSHCredential, error) {
	if profileName == "" {
		profileName = "default"
	}
	if port <= 0 {
		port = 22
	}
	var c SSHCredential
	err := s.db.QueryRow(
		`SELECT id, profile_name, host, port, username, password, updated_at
		 FROM ssh_credentials WHERE profile_name=? AND host=? AND port=? AND username=?`,
		profileName, strings.ToLower(host), port, username,
	).Scan(&c.ID, &c.ProfileName, &c.Host, &c.Port, &c.Username, &c.Password, &c.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &c, nil
}
