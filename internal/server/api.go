package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"reverse/internal/store"
)

const (
	sessionCookieName = "reverse_session"
	csrfCookieName    = "reverse_csrf"
	csrfHeader        = "X-CSRF-Token"
)

type api struct {
	s *Server
}

type tunnelDTO struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Token     string `json:"token"`
	LocalAddr string `json:"local_addr"`
	Mode      string `json:"mode"`
	Port      *int   `json:"port"`
	WebSocket bool   `json:"websocket"`
	URL       string `json:"url"`
	Active    bool   `json:"active"`
	LastSeen  string `json:"last_seen"`
	CreatedAt string `json:"created_at"`
}

func (a *api) handleAPI(w http.ResponseWriter, r *http.Request) {
	route := strings.TrimPrefix(r.URL.Path, "/api")
	route = strings.Trim(route, "/")
	parts := strings.Split(route, "/")

	if r.Method != http.MethodGet && r.Method != http.MethodHead && !a.validCSRF(w, r) {
		return
	}

	switch {
	case route == "csrf" && r.Method == http.MethodGet:
		a.issueCSRF(w, r)
	case route == "register" && r.Method == http.MethodPost:
		a.register(w, r)
	case route == "login" && r.Method == http.MethodPost:
		a.login(w, r)
	case route == "logout" && r.Method == http.MethodPost:
		a.logout(w, r)
	case route == "me" && r.Method == http.MethodGet:
		a.me(w, r)
	case route == "tunnels" && r.Method == http.MethodGet:
		a.listTunnels(w, r)
	case route == "tunnels" && r.Method == http.MethodPost:
		a.createTunnel(w, r)
	case len(parts) == 3 && parts[0] == "tunnels" && parts[2] == "rotate" && r.Method == http.MethodPost:
		a.rotateTunnel(w, r, parts[1])
	case len(parts) == 2 && parts[0] == "tunnels" && r.Method == http.MethodPut:
		a.updateTunnel(w, r, parts[1])
	case len(parts) == 2 && parts[0] == "tunnels" && r.Method == http.MethodDelete:
		a.deleteTunnel(w, r, parts[1])
	default:
		writeError(w, http.StatusNotFound, "not found")
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func readJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		writeError(w, http.StatusBadRequest, "cannot read request body")
		return false
	}
	if len(body) == 0 {
		writeError(w, http.StatusBadRequest, "empty request body")
		return false
	}
	if err := json.Unmarshal(body, target); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return false
	}
	return true
}

func isSecure(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func (a *api) currentUser(r *http.Request) (int64, bool) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		return 0, false
	}
	userID, err := a.s.cfg.Store.SessionUser(cookie.Value)
	return userID, err == nil
}

func (a *api) requireUser(w http.ResponseWriter, r *http.Request) (int64, bool) {
	userID, ok := a.currentUser(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "please log in")
	}
	return userID, ok
}

func (a *api) setSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   isSecure(r),
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().Add(7 * 24 * time.Hour),
	})
}

func (a *api) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   isSecure(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

func (a *api) issueCSRF(w http.ResponseWriter, r *http.Request) {
	token, err := randomCSRF()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "cannot create CSRF token")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     csrfCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   isSecure(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int((12 * time.Hour).Seconds()),
	})
	writeJSON(w, http.StatusOK, map[string]string{"csrf_token": token})
}

func (a *api) validCSRF(w http.ResponseWriter, r *http.Request) bool {
	cookie, err := r.Cookie(csrfCookieName)
	if err != nil || cookie.Value == "" {
		writeError(w, http.StatusForbidden, "missing CSRF token")
		return false
	}
	header := r.Header.Get(csrfHeader)
	if subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(header)) != 1 {
		writeError(w, http.StatusForbidden, "invalid CSRF token")
		return false
	}
	return true
}

func (a *api) register(w http.ResponseWriter, r *http.Request) {
	if !a.s.limiter.Allow("register:"+clientIP(r), 10, time.Hour) {
		writeError(w, http.StatusTooManyRequests, "too many registration attempts")
		return
	}
	var input struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	if err := a.s.cfg.Store.CreateUser(input.Email, input.Password); err != nil {
		if errors.Is(err, store.ErrEmailExists) {
			writeError(w, http.StatusConflict, "email already registered")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"status": "ok"})
}

func (a *api) login(w http.ResponseWriter, r *http.Request) {
	if !a.s.limiter.Allow("login-ip:"+clientIP(r), 10, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "too many login attempts")
		return
	}
	var input struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	email := strings.ToLower(strings.TrimSpace(input.Email))
	if !a.s.limiter.Allow("login-email:"+email, 5, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "too many login attempts for this email")
		return
	}
	userID, err := a.s.cfg.Store.Authenticate(email, input.Password)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid email or password")
		return
	}
	token, err := a.s.cfg.Store.CreateSession(userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "cannot create session")
		return
	}
	a.setSessionCookie(w, r, token)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *api) logout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionCookieName); err == nil {
		_ = a.s.cfg.Store.DeleteSession(cookie.Value)
	}
	a.clearSessionCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *api) me(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.requireUser(w, r)
	if !ok {
		return
	}
	email, err := a.s.cfg.Store.UserEmail(userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "cannot load user")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "email": email})
}

func (a *api) dto(t store.Tunnel) tunnelDTO {
	d := tunnelDTO{
		ID:        t.ID,
		Name:      t.Name,
		Token:     t.Token,
		LocalAddr: t.LocalAddr,
		Mode:      t.Mode,
		Port:      t.Port,
		WebSocket: t.WebSocket,
		Active:    a.s.lookup(t.Token) != nil,
		CreatedAt: t.CreatedAt.UTC().Format(time.RFC3339),
	}
	if t.Mode == "port" && t.Port != nil {
		d.URL = "http://" + net.JoinHostPort(a.s.cfg.PublicIP, strconv.Itoa(*t.Port)) + "/"
	} else {
		d.URL = strings.TrimRight(a.s.cfg.PublicBaseURL, "/") + "/t/" + t.Token + "/"
	}
	if t.LastSeen != nil {
		d.LastSeen = t.LastSeen.UTC().Format(time.RFC3339)
	}
	return d
}

func (a *api) listTunnels(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.requireUser(w, r)
	if !ok {
		return
	}
	tunnels, err := a.s.cfg.Store.ListTunnels(userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "cannot load tunnels")
		return
	}
	out := make([]tunnelDTO, 0, len(tunnels))
	for _, t := range tunnels {
		out = append(out, a.dto(t))
	}
	writeJSON(w, http.StatusOK, map[string]any{"tunnels": out})
}

func (a *api) parseTunnelInput(w http.ResponseWriter, r *http.Request) (name, localAddr, mode string, port *int, websocket, ok bool) {
	var input struct {
		Name      string `json:"name"`
		LocalAddr string `json:"local_addr"`
		Mode      string `json:"mode"`
		Port      *int   `json:"port"`
		WebSocket bool   `json:"websocket"`
	}
	if !readJSON(w, r, &input) {
		return "", "", "", nil, false, false
	}
	name = strings.TrimSpace(input.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return "", "", "", nil, false, false
	}
	mode = input.Mode
	if mode == "" {
		mode = "path"
	}
	port = input.Port
	if mode == "port" {
		if port == nil || *port < a.s.cfg.PortRangeStart || *port > a.s.cfg.PortRangeEnd {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("port must be between %d and %d", a.s.cfg.PortRangeStart, a.s.cfg.PortRangeEnd))
			return "", "", "", nil, false, false
		}
	} else {
		port = nil
	}
	return name, strings.TrimSpace(input.LocalAddr), mode, port, input.WebSocket, true
}

func (a *api) writeStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrPortInUse):
		writeError(w, http.StatusConflict, "port already in use")
	case errors.Is(err, store.ErrInvalidMode):
		writeError(w, http.StatusBadRequest, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "cannot save tunnel")
	}
}

func (a *api) createTunnel(w http.ResponseWriter, r *http.Request) {
	userID, ok := a.requireUser(w, r)
	if !ok {
		return
	}
	name, localAddr, mode, port, websocket, ok := a.parseTunnelInput(w, r)
	if !ok {
		return
	}
	t, err := a.s.cfg.Store.CreateTunnel(userID, name, localAddr, mode, port, websocket)
	if err != nil {
		a.writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, a.dto(t))
}

func (a *api) updateTunnel(w http.ResponseWriter, r *http.Request, rawID string) {
	userID, ok := a.requireUser(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}
	name, localAddr, mode, port, websocket, ok := a.parseTunnelInput(w, r)
	if !ok {
		return
	}
	if err := a.s.cfg.Store.UpdateTunnel(userID, id, name, localAddr, mode, port, websocket); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "tunnel not found")
			return
		}
		a.writeStoreError(w, err)
		return
	}
	t, err := a.s.cfg.Store.GetTunnel(userID, id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "cannot load tunnel")
		return
	}
	writeJSON(w, http.StatusOK, a.dto(t))
}

func (a *api) rotateTunnel(w http.ResponseWriter, r *http.Request, rawID string) {
	userID, ok := a.requireUser(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}
	current, err := a.s.cfg.Store.GetTunnel(userID, id)
	if err != nil {
		writeError(w, http.StatusNotFound, "tunnel not found")
		return
	}
	t, err := a.s.cfg.Store.RotateTunnelToken(userID, id)
	if err != nil {
		a.writeStoreError(w, err)
		return
	}
	a.s.disconnect(current.Token)
	writeJSON(w, http.StatusOK, a.dto(t))
}

func randomCSRF() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func (a *api) deleteTunnel(w http.ResponseWriter, r *http.Request, rawID string) {
	userID, ok := a.requireUser(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}
	if err := a.s.cfg.Store.DeleteTunnel(userID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "tunnel not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "cannot delete tunnel")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}
