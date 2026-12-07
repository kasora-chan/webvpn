package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}

func (s *ProxyServer) handleAPI(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/__wp/api/profiles":
		s.handleAPIProfiles(w, r)
	case "/__wp/api/profiles/proxy":
		s.handleAPIProfileProxy(w, r)
	case "/__wp/api/profiles/ssh-regenerate":
		s.handleAPIProfileSSHRegenerate(w, r)
	case "/__wp/api/cookies":
		s.handleAPICookies(w, r)
	case "/__wp/api/cookies/site":
		s.handleAPICookieSite(w, r)
	case "/__wp/api/jar-cookie":
		s.handleAPIJarCookie(w, r)
	case "/__wp/api/bookmarks":
		s.handleAPIBookmarks(w, r)
	case "/__wp/api/bookmarks/connect":
		s.handleAPIBookmarkConnect(w, r)
	case "/__wp/api/history":
		s.handleAPIHistory(w, r)
	case "/__wp/api/settings":
		s.handleAPISettings(w, r)
	case "/__wp/api/settings/password":
		s.handleAPISettingsPassword(w, r)
	case "/__wp/api/settings/port":
		s.handleAPISettingsPort(w, r)
	default:
		writeJSONError(w, http.StatusNotFound, "not found")
	}
}

func (s *ProxyServer) handleAPIProfiles(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		profiles, err := s.store.ListProfiles()
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"profiles": profiles})

	case http.MethodPost:
		var body struct {
			Name     string `json:"name"`
			ProxyURL string `json:"proxy_url"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSONError(w, http.StatusBadRequest, "无效请求体")
			return
		}
		p, err := s.store.CreateProfile(body.Name, body.ProxyURL)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"profile": p})

	case http.MethodDelete:
		name := strings.TrimSpace(r.URL.Query().Get("name"))
		if name == "" {
			writeJSONError(w, http.StatusBadRequest, "缺少 profile 名称")
			return
		}
		if err := s.store.DeleteProfile(name); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				writeJSONError(w, http.StatusNotFound, "profile 不存在")
				return
			}
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *ProxyServer) handleAPIProfileProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		Name     string `json:"name"`
		ProxyURL string `json:"proxy_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "无效请求体")
		return
	}
	if err := s.store.UpdateProfileProxy(body.Name, body.ProxyURL); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	p, _ := s.store.GetProfile(body.Name)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "profile": p})
}

func (s *ProxyServer) handleAPIProfileSSHRegenerate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "无效请求体")
		return
	}
	p, err := s.store.RegenerateProfileSSHKey(body.Name)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "profile": p})
}

func (s *ProxyServer) handleAPICookies(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		profile := r.URL.Query().Get("profile")
		if profile == "" {
			profile = "default"
		}
		site := r.URL.Query().Get("site")
		sites, err := s.store.ListProfileCookieSites(profile)
		if err != nil {
			writeJSONError(w, http.StatusNotFound, "profile 不存在")
			return
		}
		cookies, err := s.store.ListProfileCookies(profile, site)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"profile": profile,
			"sites":   sites,
			"cookies": cookies,
		})

	case http.MethodPost, http.MethodPut:
		var body struct {
			ID        int64  `json:"id"`
			Profile   string `json:"profile"`
			Site      string `json:"site"`
			Domain    string `json:"domain"`
			Path      string `json:"path"`
			Name      string `json:"name"`
			Value     string `json:"value"`
			Secure    bool   `json:"secure"`
			HTTPOnly  bool   `json:"http_only"`
			SameSite  string `json:"same_site"`
			ExpiresAt int64  `json:"expires_at"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSONError(w, http.StatusBadRequest, "无效请求体")
			return
		}
		if body.Profile == "" {
			body.Profile = "default"
		}
		err := s.store.UpsertProfileCookie(body.Profile, ProfileCookie{
			ID:        body.ID,
			Site:      body.Site,
			Domain:    body.Domain,
			Path:      body.Path,
			Name:      body.Name,
			Value:     body.Value,
			Secure:    body.Secure,
			HTTPOnly:  body.HTTPOnly,
			SameSite:  body.SameSite,
			ExpiresAt: body.ExpiresAt,
		})
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case http.MethodDelete:
		profile := r.URL.Query().Get("profile")
		if profile == "" {
			profile = "default"
		}
		id, err := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		if err != nil || id <= 0 {
			writeJSONError(w, http.StatusBadRequest, "无效 cookie id")
			return
		}
		if err := s.store.DeleteProfileCookie(profile, id); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *ProxyServer) handleAPICookieSite(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	profile := r.URL.Query().Get("profile")
	if profile == "" {
		profile = "default"
	}
	site := r.URL.Query().Get("site")
	if site == "" {
		writeJSONError(w, http.StatusBadRequest, "缺少站点名称")
		return
	}
	if err := s.store.DeleteProfileSiteCookies(profile, site); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *ProxyServer) handleAPIJarCookie(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		Profile string `json:"profile"`
		URL     string `json:"url"`
		Cookie  string `json:"cookie"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json")
		return
	}
	u, err := url.Parse(body.URL)
	if err != nil || u.Host == "" {
		writeJSONError(w, http.StatusBadRequest, "invalid url")
		return
	}
	if body.Profile == "" {
		body.Profile = "default"
	}
	if err := s.store.SaveDocumentCookieString(body.Profile, u, body.Cookie); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *ProxyServer) handleAPIBookmarks(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list, err := s.store.ListBookmarks(false)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"bookmarks": list})

	case http.MethodPost:
		var b Bookmark
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			writeJSONError(w, http.StatusBadRequest, "无效请求体")
			return
		}
		created, err := s.store.CreateBookmark(b)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		created.Password = ""
		writeJSON(w, http.StatusCreated, map[string]any{"bookmark": created})

	case http.MethodPut:
		var b Bookmark
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			writeJSONError(w, http.StatusBadRequest, "无效请求体")
			return
		}
		if err := s.store.UpdateBookmark(b); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case http.MethodDelete:
		id, err := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		if err != nil || id <= 0 {
			writeJSONError(w, http.StatusBadRequest, "无效 id")
			return
		}
		if err := s.store.DeleteBookmark(id); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *ProxyServer) handleAPIBookmarkConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	id, err := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSONError(w, http.StatusBadRequest, "无效 bookmark id")
		return
	}
	bm, err := s.store.GetBookmark(id)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "推荐站点不存在")
		return
	}
	writeJSON(w, http.StatusOK, bm)
}

func (s *ProxyServer) handleAPIHistory(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list, err := s.store.ListHistory(40)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"history": list})

	case http.MethodPost:
		var h HistoryEntry
		if err := json.NewDecoder(r.Body).Decode(&h); err != nil {
			writeJSONError(w, http.StatusBadRequest, "无效请求体")
			return
		}
		saved, err := s.store.AddHistory(h)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"entry": saved})

	case http.MethodDelete:
		if r.URL.Query().Get("all") == "1" {
			if err := s.store.ClearHistory(); err != nil {
				writeJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
			return
		}
		id, err := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		if err != nil || id <= 0 {
			writeJSONError(w, http.StatusBadRequest, "无效 id")
			return
		}
		if err := s.store.DeleteHistory(id); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *ProxyServer) handleAPISettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	port, _ := s.store.GetSetting("port", "8787")
	writeJSON(w, http.StatusOK, map[string]any{
		"port":             port,
		"password_enabled": s.getPasswordHash() != "",
		"data_dir":         s.store.dataDir,
		"resource_dir":     s.assets.BaseDir(),
	})
}

func (s *ProxyServer) handleAPISettingsPassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "无效请求体")
		return
	}
	curHash := s.getPasswordHash()
	if curHash != "" {
		if !strings.EqualFold(hashPassword(body.CurrentPassword), curHash) {
			writeJSONError(w, http.StatusForbidden, "当前密码错误")
			return
		}
	}

	newHash := hashPassword(body.NewPassword)
	if err := s.store.SetSetting("password_hash", newHash); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.setPasswordHash(newHash)

	// Keep current user session authorized with the new password hash.
	if newHash != "" {
		http.SetCookie(w, &http.Cookie{
			Name:     "wp_auth",
			Value:    newHash,
			Path:     "/",
			MaxAge:   7 * 86400,
			HttpOnly: false,
			SameSite: http.SameSiteLaxMode,
		})
	} else {
		http.SetCookie(w, &http.Cookie{
			Name:     "wp_auth",
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			SameSite: http.SameSiteLaxMode,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"password_enabled": newHash != "",
	})
}

func (s *ProxyServer) handleAPISettingsPort(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		Port string `json:"port"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "无效请求体")
		return
	}
	p, err := strconv.Atoi(strings.TrimSpace(body.Port))
	if err != nil || p < 1 || p > 65535 {
		writeJSONError(w, http.StatusBadRequest, "端口必须是 1-65535 的整数")
		return
	}
	portStr := strconv.Itoa(p)
	if err := s.store.SetSetting("port", portStr); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"port":             portStr,
		"restart_required": true,
	})
}
