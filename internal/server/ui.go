package server

import (
	_ "embed"
	"net/http"
	"os"
)

//go:embed ui/index.html
var dashboardHTML []byte

func (a *api) handleUI(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/ui/download/client":
		path := a.s.cfg.ClientBinary
		if path == "" {
			http.NotFound(w, r)
			return
		}
		if _, err := os.Stat(path); err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="reverse-client-linux-amd64"`)
		http.ServeFile(w, r, path)
	case "/ui/", "/ui/index.html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(dashboardHTML)
	default:
		http.NotFound(w, r)
	}
}
