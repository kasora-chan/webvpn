package main

import (
	"bytes"
	"fmt"
	"html/template"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type AssetLoader struct {
	baseDir string
	mu      sync.RWMutex

	hookBody  []byte
	hookMtime time.Time

	tpls      map[string]*template.Template
	tplMtimes map[string]time.Time
	navMtime  time.Time
}

func NewAssetLoader(baseDir string) (*AssetLoader, error) {
	loader := &AssetLoader{
		baseDir:   baseDir,
		tpls:      make(map[string]*template.Template),
		tplMtimes: make(map[string]time.Time),
	}
	if _, err := loader.GetHookJS(); err != nil {
		return nil, fmt.Errorf("加载 static/hook.js 失败: %w", err)
	}
	for _, name := range []string{"home.html", "auth.html", "profile.html", "setting.html", "ssh.html", "vnc.html"} {
		if _, err := loader.getTemplate(name); err != nil {
			return nil, fmt.Errorf("加载 templates/%s 失败: %w", name, err)
		}
	}
	return loader, nil
}

func (a *AssetLoader) StaticDir() string {
	return filepath.Join(a.baseDir, "static")
}

func (a *AssetLoader) TemplatesDir() string {
	return filepath.Join(a.baseDir, "templates")
}

func (a *AssetLoader) BaseDir() string {
	return a.baseDir
}

func (a *AssetLoader) GetHookJS() ([]byte, error) {
	fp := filepath.Join(a.baseDir, "static", "hook.js")
	info, err := os.Stat(fp)
	if err != nil {
		return nil, err
	}

	a.mu.RLock()
	if a.hookBody != nil && info.ModTime().Equal(a.hookMtime) {
		body := a.hookBody
		a.mu.RUnlock()
		return body, nil
	}
	a.mu.RUnlock()

	data, err := os.ReadFile(fp)
	if err != nil {
		return nil, err
	}

	a.mu.Lock()
	a.hookBody = data
	a.hookMtime = info.ModTime()
	a.mu.Unlock()
	return data, nil
}

func (a *AssetLoader) getTemplate(name string) (*template.Template, error) {
	fp := filepath.Join(a.baseDir, "templates", name)
	info, err := os.Stat(fp)
	if err != nil {
		return nil, err
	}

	navPath := filepath.Join(a.baseDir, "templates", "nav.html")
	navInfo, navErr := os.Stat(navPath)
	hasNav := navErr == nil

	a.mu.RLock()
	if tpl, ok := a.tpls[name]; ok && info.ModTime().Equal(a.tplMtimes[name]) &&
		(!hasNav || navInfo.ModTime().Equal(a.navMtime)) {
		a.mu.RUnlock()
		return tpl, nil
	}
	a.mu.RUnlock()

	var files []string
	files = append(files, fp)
	if hasNav {
		files = append(files, navPath)
	}
	tpl, err := template.ParseFiles(files...)
	if err != nil {
		return nil, err
	}

	a.mu.Lock()
	a.tpls[name] = tpl
	a.tplMtimes[name] = info.ModTime()
	if hasNav {
		a.navMtime = navInfo.ModTime()
	}
	a.mu.Unlock()
	return tpl, nil
}

func (a *AssetLoader) RenderTemplate(w http.ResponseWriter, status int, name string, data any) {
	tpl, err := a.getTemplate(name)
	if err != nil {
		http.Error(w, "Template load error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	if err := tpl.Execute(&buf, data); err != nil {
		http.Error(w, "Template render error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (a *AssetLoader) ServeStatic(w http.ResponseWriter, r *http.Request, relPath string) {
	clean := filepath.Clean(strings.TrimPrefix(relPath, "/"))
	if clean == "." || strings.HasPrefix(clean, "..") || filepath.IsAbs(clean) {
		http.NotFound(w, r)
		return
	}
	full := filepath.Join(a.baseDir, "static", clean)
	info, err := os.Stat(full)
	if err != nil || info.IsDir() {
		http.NotFound(w, r)
		return
	}
	if strings.HasSuffix(clean, ".js") || strings.HasSuffix(clean, ".mjs") {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	} else if strings.HasSuffix(clean, ".css") {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	}
	http.ServeFile(w, r, full)
}
