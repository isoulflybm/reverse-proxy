// Package server implements the public side of the tunnel: it accepts client
// connections over WebSocket and forwards incoming HTTP requests to them.
package server

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	"reverse/internal/protocol"
	"reverse/internal/ratelimit"
	"reverse/internal/store"
)

const maxStreamsPerTunnel = 256

var tokenPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{3,64}$`)

type Config struct {
	Addr           string        // listen address, e.g. 0.0.0.0:8080
	MaxBodyBytes   int64         // max request/response body size
	RequestTimeout time.Duration // how long to wait for a client response

	Store          *store.Store // when set, enables auth, dashboard and token ownership checks
	PublicBaseURL  string       // e.g. https://hosto.sytes.net, used in dashboard links
	PublicIP       string       // IP used in links for port-mode tunnels
	ClientBinary   string       // path to the client binary offered for download
	AllowAnyToken  bool         // accept tokens not present in Store (dev only)
	PortRangeStart int          // first port allocated to port-mode tunnels
	PortRangeEnd   int          // last port allocated to port-mode tunnels
}

type Server struct {
	cfg      Config
	upgrader websocket.Upgrader
	limiter  *ratelimit.Limiter

	mu      sync.RWMutex
	tunnels map[string]*tunnel

	portsMu       sync.Mutex
	portListeners map[int]net.Listener
}

type tunnel struct {
	token  string
	conn   *websocket.Conn
	writer *protocol.FrameWriter

	nextID uint64

	mu        sync.Mutex
	inflight  map[uint64]*inflight
	wsStreams map[uint64]*wsStream
}

type wsStream struct {
	visitor *websocket.Conn
	done    chan struct{}
	once    sync.Once
}

func (s *wsStream) close() {
	s.once.Do(func() {
		close(s.done)
		_ = s.visitor.Close()
	})
}

type inflight struct {
	wait chan result
	res  result
}

type result struct {
	head *protocol.ResponseMeta
	body []byte
	err  error
}

func New(cfg Config) *Server {
	if cfg.Addr == "" {
		cfg.Addr = "127.0.0.1:8080"
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = 10 << 20
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = 30 * time.Second
	}
	if cfg.PortRangeStart <= 0 {
		cfg.PortRangeStart = 20000
	}
	if cfg.PortRangeEnd < cfg.PortRangeStart {
		cfg.PortRangeEnd = 20100
	}
	if cfg.PublicIP == "" {
		cfg.PublicIP = "107.174.204.213"
	}
	return &Server{
		cfg:           cfg,
		limiter:       ratelimit.New(),
		tunnels:       make(map[string]*tunnel),
		portListeners: make(map[int]net.Listener),
		upgrader: websocket.Upgrader{
			// Prototype: no origin restrictions. Tighten before exposing publicly.
			CheckOrigin: func(*http.Request) bool { return true },
		},
	}
}

func (s *Server) Run() error {
	ln, err := net.Listen("tcp", s.cfg.Addr)
	if err != nil {
		return err
	}
	if s.cfg.Store != nil {
		go s.listenPorts()
	}
	return s.Serve(ln)
}

func (s *Server) Serve(ln net.Listener) error {
	return http.Serve(ln, s.handler())
}

// listenPorts opens one listener per port in the configured range. Ports that
// are already occupied by another service are skipped.
func (s *Server) listenPorts() {
	for port := s.cfg.PortRangeStart; port <= s.cfg.PortRangeEnd; port++ {
		ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
		if err != nil {
			log.Printf("port %d unavailable: %v", port, err)
			continue
		}
		s.portsMu.Lock()
		s.portListeners[port] = ln
		s.portsMu.Unlock()
		go func(port int, ln net.Listener) {
			log.Printf("port-mode listener on :%d", port)
			_ = http.Serve(ln, s.portHandler(port))
		}(port, ln)
	}
}

func (s *Server) HasPort(port int) bool {
	s.portsMu.Lock()
	defer s.portsMu.Unlock()
	_, ok := s.portListeners[port]
	return ok
}

func (s *Server) portHandler(port int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.Store == nil {
			http.Error(w, "port mode requires a database", http.StatusServiceUnavailable)
			return
		}
		t, err := s.cfg.Store.TunnelByPort(port)
		if err != nil {
			http.Error(w, "no tunnel on this port", http.StatusBadGateway)
			return
		}
		s.proxyRequest(w, r, t.Token, r.URL.RequestURI(), "")
	}
}

// disconnect closes the active client connection for a token. Used after key
// rotation so the old key stops working immediately.
func (s *Server) disconnect(token string) {
	if t := s.lookup(token); t != nil {
		_ = t.conn.Close()
	}
}

func (s *Server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("/_tunnel", s.handleTunnel)
	if s.cfg.Store != nil {
		a := &api{s: s}
		mux.HandleFunc("/api", a.handleAPI)
		mux.HandleFunc("/api/", a.handleAPI)
		mux.HandleFunc("/ui", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/ui/", http.StatusFound)
		})
		mux.HandleFunc("/ui/", a.handleUI)
	}
	mux.HandleFunc("/", s.handlePublic)
	return mux
}

func (s *Server) lookup(token string) *tunnel {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.tunnels[token]
}

func (s *Server) handleTunnel(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	if !tokenPattern.MatchString(token) {
		http.Error(w, "invalid token", http.StatusBadRequest)
		return
	}
	if s.cfg.Store != nil && !s.cfg.AllowAnyToken {
		if _, err := s.cfg.Store.TokenOwner(token); err != nil {
			http.Error(w, "unknown token", http.StatusForbidden)
			return
		}
		if err := s.cfg.Store.TouchToken(token); err != nil {
			log.Printf("touch token %s: %v", token, err)
		}
	}

	s.mu.Lock()
	if _, exists := s.tunnels[token]; exists {
		s.mu.Unlock()
		http.Error(w, "token already connected", http.StatusConflict)
		return
	}
	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		s.mu.Unlock()
		log.Printf("upgrade failed for token %q: %v", token, err)
		return
	}
	t := &tunnel{
		token:     token,
		conn:      conn,
		writer:    protocol.NewFrameWriter(protocol.WebSocketWriter{Conn: conn}),
		inflight:  make(map[uint64]*inflight),
		wsStreams: make(map[uint64]*wsStream),
	}
	s.tunnels[token] = t
	s.mu.Unlock()

	log.Printf("tunnel connected: %s", token)
	defer func() {
		s.mu.Lock()
		if s.tunnels[token] == t {
			delete(s.tunnels, token)
		}
		s.mu.Unlock()
		conn.Close()
		log.Printf("tunnel disconnected: %s", token)
	}()

	s.readTunnel(t)
}

func (s *Server) readTunnel(t *tunnel) {
	for {
		mt, reader, err := t.conn.NextReader()
		if err != nil {
			return
		}
		if mt != websocket.BinaryMessage {
			continue
		}
		for {
			typ, streamID, payload, err := protocol.ReadFrame(reader)
			if err == io.EOF {
				break
			}
			if err != nil {
				log.Printf("bad frame from %s: %v", t.token, err)
				return
			}

			if typ == protocol.FrameWSData || typ == protocol.FrameWSEnd {
				t.mu.Lock()
				ws := t.wsStreams[streamID]
				t.mu.Unlock()
				if ws != nil {
					switch typ {
					case protocol.FrameWSData:
						if len(payload) >= 1 {
							_ = ws.visitor.WriteMessage(int(payload[0]), payload[1:])
						}
					case protocol.FrameWSEnd:
						t.mu.Lock()
						delete(t.wsStreams, streamID)
						t.mu.Unlock()
						ws.close()
					}
				}
				continue
			}

			t.mu.Lock()
			inf := t.inflight[streamID]
			t.mu.Unlock()
			if inf == nil {
				continue // stream was cancelled or timed out
			}

			switch typ {
			case protocol.FrameResponseHead:
				var head protocol.ResponseMeta
				if err := json.Unmarshal(payload, &head); err != nil {
					s.failStream(t, streamID, inf, err)
					continue
				}
				inf.res.head = &head
			case protocol.FrameResponseBody:
				if len(inf.res.body)+len(payload) > int(s.cfg.MaxBodyBytes) {
					s.failStream(t, streamID, inf, fmt.Errorf("response body too large"))
					continue
				}
				inf.res.body = append(inf.res.body, payload...)
			case protocol.FrameResponseEnd:
				t.mu.Lock()
				delete(t.inflight, streamID)
				t.mu.Unlock()
				inf.res.err = nil
				select {
				case inf.wait <- inf.res:
				default:
				}
			case protocol.FrameError:
				s.failStream(t, streamID, inf, fmt.Errorf("client error: %s", string(payload)))
			}
		}
	}
}

func (s *Server) failStream(t *tunnel, streamID uint64, inf *inflight, err error) {
	t.mu.Lock()
	if t.inflight[streamID] == inf {
		delete(t.inflight, streamID)
	}
	t.mu.Unlock()
	inf.res.err = err
	select {
	case inf.wait <- inf.res:
	default:
	}
}

func (s *Server) handlePublic(w http.ResponseWriter, r *http.Request) {
	token, requestPath, prefix := extractRequest(r)
	if token == "" {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/ui/", http.StatusFound)
			return
		}
		http.Error(w, "no tunnel token: use /t/<token>/..., Host: <token>.localhost or X-Tunnel-Token", http.StatusBadRequest)
		return
	}
	s.proxyRequest(w, r, token, requestPath, prefix)
}

func (s *Server) proxyRequest(w http.ResponseWriter, r *http.Request, token, requestPath, prefix string) {
	if !s.limiter.Allow("public:"+clientIP(r)+":"+token, 300, time.Minute) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	if isWebSocketUpgrade(r) {
		s.handleWebSocketProxy(w, r, token, requestPath)
		return
	}
	t := s.lookup(token)
	if t == nil {
		http.Error(w, "tunnel is not connected", http.StatusBadGateway)
		return
	}

	streamID := atomic.AddUint64(&t.nextID, 1)
	inf := &inflight{wait: make(chan result, 1)}

	t.mu.Lock()
	if len(t.inflight) >= maxStreamsPerTunnel {
		t.mu.Unlock()
		http.Error(w, "too many concurrent requests", http.StatusServiceUnavailable)
		return
	}
	t.inflight[streamID] = inf
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		delete(t.inflight, streamID)
		t.mu.Unlock()
	}()

	body, err := io.ReadAll(io.LimitReader(r.Body, s.cfg.MaxBodyBytes+1))
	if err != nil {
		s.failStream(t, streamID, inf, err)
		http.Error(w, "failed to read request body", http.StatusBadRequest)
		return
	}
	if int64(len(body)) > s.cfg.MaxBodyBytes {
		s.failStream(t, streamID, inf, fmt.Errorf("request body too large"))
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}

	meta := protocol.RequestMeta{
		Method: r.Method,
		Path:   requestPath,
		Host:   r.Host,
		Header: protocol.SanitizeHeaders(r.Header),
	}
	rawMeta, err := json.Marshal(meta)
	if err != nil {
		s.failStream(t, streamID, inf, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	frames := []protocol.Frame{{Type: protocol.FrameRequest, StreamID: streamID, Payload: rawMeta}}
	for offset := 0; offset < len(body); offset += protocol.ChunkSize {
		end := offset + protocol.ChunkSize
		if end > len(body) {
			end = len(body)
		}
		frames = append(frames, protocol.Frame{Type: protocol.FrameRequestBody, StreamID: streamID, Payload: body[offset:end]})
	}
	frames = append(frames, protocol.Frame{Type: protocol.FrameRequestEnd, StreamID: streamID})
	if err := t.writer.WriteFrames(frames...); err != nil {
		s.failStream(t, streamID, inf, err)
		http.Error(w, "tunnel write failed", http.StatusBadGateway)
		return
	}

	timer := time.NewTimer(s.cfg.RequestTimeout)
	defer timer.Stop()
	select {
	case res := <-inf.wait:
		if res.err != nil {
			http.Error(w, res.err.Error(), http.StatusBadGateway)
			return
		}
		if res.head == nil {
			http.Error(w, "malformed response from client", http.StatusBadGateway)
			return
		}
		headers := res.head.Header.Clone()
		if prefix != "" {
			// Local apps often redirect to an absolute path ("/admin/").
			// Keep the visitor inside the tunnel prefix.
			if locations := headers.Values("Location"); len(locations) > 0 {
				headers.Del("Location")
				for _, value := range locations {
					if strings.HasPrefix(value, "/") && value != prefix && !strings.HasPrefix(value, prefix+"/") {
						value = prefix + value
					}
					headers.Add("Location", value)
				}
			}
		}
		copyHeaders(w.Header(), headers)
		w.WriteHeader(res.head.Status)
		_, _ = w.Write(rewriteAssets(res.body, res.head.Header.Get("Content-Type"), prefix))
	case <-timer.C:
		http.Error(w, "tunnel request timed out", http.StatusGatewayTimeout)
	case <-r.Context().Done():
	}
}

// rewriteAssets adds the tunnel prefix to absolute URLs in HTML/CSS responses.
// Without this, "/style.css" would be loaded from the root of the public host
// instead of /t/<token>/style.css. JS fetch("/api/...") still needs relative URLs.
func rewriteAssets(body []byte, contentType, prefix string) []byte {
	if prefix == "" || len(body) == 0 {
		return body
	}
	ct := strings.ToLower(contentType)
	switch {
	case strings.Contains(ct, "text/html"):
		s := string(body)
		for _, attr := range []string{"src", "href", "action", "poster"} {
			for _, quote := range []string{`"`, `'`} {
				needle := attr + "=" + quote + "/"
				replaced := attr + "=" + quote + prefix + "/"
				s = strings.ReplaceAll(s, needle, replaced)
				// Avoid double prefixing if the app already emits tunnel URLs.
				s = strings.ReplaceAll(s, attr+"="+quote+prefix+prefix+"/", attr+"="+quote+prefix+"/")
			}
		}
		return []byte(s)
	case strings.Contains(ct, "text/css"):
		s := string(body)
		s = strings.ReplaceAll(s, "url(/", "url("+prefix+"/")
		s = strings.ReplaceAll(s, "url("+prefix+prefix+"/", "url("+prefix+"/")
		return []byte(s)
	case strings.Contains(ct, "javascript"):
		// Some SPAs hardcode absolute paths ("/api/", "/client/", ...).
		// Rewrite them in a single left-to-right pass, longest match first, so
		// "/static/client/" is not later re-processed as "/client/".
		patterns := []string{"/static/client/", "/ws/realtime/", "/api/", "/client/", "/ws/"}
		s := string(body)
		var b strings.Builder
		b.Grow(len(s) + len(s)/4)
		i := 0
		for i < len(s) {
			matched := false
			for _, p := range patterns {
				if strings.HasPrefix(s[i:], p) {
					b.WriteString(prefix)
					b.WriteString(p)
					i += len(p)
					matched = true
					break
				}
			}
			if !matched {
				b.WriteByte(s[i])
				i++
			}
		}
		return []byte(b.String())
	}
	return body
}

func isWebSocketUpgrade(r *http.Request) bool {
	for _, value := range strings.Split(r.Header.Get("Upgrade"), ",") {
		if strings.EqualFold(strings.TrimSpace(value), "websocket") {
			return true
		}
	}
	return false
}

func (s *Server) handleWebSocketProxy(w http.ResponseWriter, r *http.Request, token, requestPath string) {
	if s.cfg.Store == nil {
		http.Error(w, "websocket mode requires a database", http.StatusServiceUnavailable)
		return
	}
	record, err := s.cfg.Store.TunnelByToken(token)
	if err != nil || !record.WebSocket {
		http.Error(w, "WebSocket is not enabled for this tunnel (enable it in the dashboard)", http.StatusBadRequest)
		return
	}
	t := s.lookup(token)
	if t == nil {
		http.Error(w, "tunnel is not connected", http.StatusBadGateway)
		return
	}

	// The visitor sees the 101 from our server; the local app performs its own
	// handshake against the client. Message payloads are relayed as tunnel frames.
	visitor, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("visitor websocket upgrade failed: %v", err)
		return
	}
	streamID := atomic.AddUint64(&t.nextID, 1)
	ws := &wsStream{visitor: visitor, done: make(chan struct{})}
	t.mu.Lock()
	t.wsStreams[streamID] = ws
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		delete(t.wsStreams, streamID)
		t.mu.Unlock()
		ws.close()
	}()

	meta := protocol.RequestMeta{
		Method: r.Method,
		Path:   requestPath,
		Host:   r.Host,
		Header: r.Header.Clone(), // client needs Upgrade/Sec-WebSocket-* to dial locally
	}
	rawMeta, err := json.Marshal(meta)
	if err != nil {
		return
	}
	if err := t.writer.WriteFrame(protocol.FrameRequest, streamID, rawMeta); err != nil {
		return
	}

	go func() {
		for {
			messageType, data, err := visitor.ReadMessage()
			if err != nil {
				break
			}
			payload := append([]byte{byte(messageType)}, data...)
			if err := t.writer.WriteFrame(protocol.FrameWSData, streamID, payload); err != nil {
				break
			}
		}
		_ = t.writer.WriteFrame(protocol.FrameWSEnd, streamID, nil)
		ws.close()
	}()
	<-ws.done
}

func copyHeaders(dst, src http.Header) {
	for key, values := range src {
		for _, value := range values {
			dst.Add(key, value)
		}
	}
}

func clientIP(r *http.Request) string {
	if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
		return strings.TrimSpace(strings.Split(forwarded, ",")[0])
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// extractRequest determines the tunnel token and the path the local app
// should see. Path prefix wins so a single public hostname can serve many
// tunnels (needed with No-IP Free, which has no wildcard subdomains).
func extractRequest(r *http.Request) (token, requestPath, prefix string) {
	requestPath = r.URL.RequestURI()
	if strings.HasPrefix(r.URL.Path, "/t/") {
		parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/t/"), "/", 2)
		if tokenPattern.MatchString(parts[0]) {
			requestPath = "/"
			if len(parts) == 2 {
				requestPath = "/" + parts[1]
			}
			if r.URL.RawQuery != "" {
				requestPath += "?" + r.URL.RawQuery
			}
			return parts[0], requestPath, "/t/" + parts[0]
		}
	}
	if token := r.Header.Get("X-Tunnel-Token"); tokenPattern.MatchString(token) {
		return token, requestPath, ""
	}
	// Host-based tokens are only for local development. The public hostname
	// (hosto.sytes.net) has no per-tunnel subdomains, so treating its first
	// label as a token would turn every ordinary page into a fake tunnel.
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(host, ".")
	if strings.HasSuffix(host, ".localhost") {
		parts := strings.SplitN(host, ".", 2)
		if tokenPattern.MatchString(parts[0]) {
			return parts[0], requestPath, ""
		}
	}
	return "", requestPath, ""
}
