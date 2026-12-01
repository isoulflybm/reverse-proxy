// Package client implements the side running behind NAT. It connects to the
// public server and forwards tunneled HTTP requests to a local application.
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"reverse/internal/protocol"
)

const (
	maxStreams   = 128
	pingInterval = 20 * time.Second
	readTimeout  = 60 * time.Second
	maxBackoff   = 30 * time.Second
)

type Config struct {
	ServerURL      string // ws://host:port/_tunnel or wss://...
	Token          string
	LocalURL       string // e.g. http://127.0.0.1:3000
	Insecure       bool   // skip TLS verification (prototype only)
	RequestTimeout time.Duration
	MaxBodyBytes   int64
	Stop           <-chan struct{} // optional, used by tests / graceful shutdown
}

// Run dials the server and reconnects with exponential backoff until Stop closes.
func Run(cfg Config) error {
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = 30 * time.Second
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = 10 << 20
	}

	u, err := url.Parse(cfg.ServerURL)
	if err != nil {
		return fmt.Errorf("invalid server URL: %w", err)
	}
	query := u.Query()
	query.Set("token", cfg.Token)
	u.RawQuery = query.Encode()

	dialer := websocket.Dialer{}
	if cfg.Insecure && u.Scheme == "wss" {
		dialer.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // #nosec G402 -- explicit prototype flag
	}

	var (
		mu      sync.Mutex
		current *websocket.Conn
	)
	if cfg.Stop != nil {
		go func() {
			<-cfg.Stop
			mu.Lock()
			if current != nil {
				current.Close()
			}
			mu.Unlock()
		}()
	}

	backoff := time.Second
	for {
		select {
		case <-cfg.Stop:
			return nil
		default:
		}

		conn, _, err := dialer.Dial(u.String(), nil)
		if err != nil {
			log.Printf("dial %s failed: %v (retry in %s)", u.String(), err, backoff)
		} else {
			mu.Lock()
			current = conn
			mu.Unlock()
			log.Printf("connected as %q -> %s", cfg.Token, cfg.LocalURL)
			backoff = time.Second
			err = serve(conn, cfg)
			conn.Close()
			mu.Lock()
			if current == conn {
				current = nil
			}
			mu.Unlock()
			log.Printf("connection closed: %v", err)
		}

		select {
		case <-cfg.Stop:
			return nil
		case <-time.After(backoff):
		}
		if backoff < maxBackoff {
			backoff *= 2
		}
	}
}

type stream struct {
	meta protocol.RequestMeta
	body []byte
}

type wsStream struct {
	local *websocket.Conn
	done  chan struct{}
	once  sync.Once
}

func (s *wsStream) close() {
	s.once.Do(func() {
		close(s.done)
		if s.local != nil {
			_ = s.local.Close()
		}
	})
}

func serve(conn *websocket.Conn, cfg Config) error {
	writer := protocol.NewFrameWriter(protocol.WebSocketWriter{Conn: conn})
	local, err := url.Parse(cfg.LocalURL)
	if err != nil {
		return fmt.Errorf("invalid local URL: %w", err)
	}

	transport := &http.Transport{DisableCompression: true}
	httpClient := &http.Client{
		Transport: transport,
		Timeout:   cfg.RequestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // let the visitor follow redirects
		},
	}

	stopPing := make(chan struct{})
	defer close(stopPing)
	go func() {
		ticker := time.NewTicker(pingInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				_ = conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(5*time.Second))
			case <-stopPing:
				return
			}
		}
	}()

	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(readTimeout))
	})
	_ = conn.SetReadDeadline(time.Now().Add(readTimeout))

	streams := make(map[uint64]*stream)
	wsStreams := make(map[uint64]*wsStream)
	sem := make(chan struct{}, maxStreams)

	for {
		messageType, reader, err := conn.NextReader()
		if err != nil {
			return err
		}
		if messageType != websocket.BinaryMessage {
			continue
		}
		for {
			frameType, streamID, payload, err := protocol.ReadFrame(reader)
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}

			switch frameType {
			case protocol.FrameRequest:
				var meta protocol.RequestMeta
				if err := json.Unmarshal(payload, &meta); err != nil {
					_ = writer.WriteFrame(protocol.FrameError, streamID, errorJSON(err))
					continue
				}
				select {
				case sem <- struct{}{}:
				default:
					_ = writer.WriteFrame(protocol.FrameError, streamID, errorJSON(fmt.Errorf("too many concurrent streams")))
					continue
				}
				if isWebSocketUpgradeHeaders(meta.Header) {
					wsLocal, err := dialLocalWebSocket(meta, local, cfg)
					if err != nil {
						<-sem
						_ = writer.WriteFrame(protocol.FrameError, streamID, errorJSON(err))
						continue
					}
					ws := &wsStream{local: wsLocal, done: make(chan struct{})}
					wsStreams[streamID] = ws
					go func(id uint64, ws *wsStream) {
						defer func() {
							<-sem
							ws.close()
						}()
						for {
							messageType, data, err := wsLocal.ReadMessage()
							if err != nil {
								break
							}
							payload := append([]byte{byte(messageType)}, data...)
							if err := writer.WriteFrame(protocol.FrameWSData, id, payload); err != nil {
								break
							}
						}
						_ = writer.WriteFrame(protocol.FrameWSEnd, id, nil)
					}(streamID, ws)
					continue
				}
				streams[streamID] = &stream{meta: meta}
			case protocol.FrameRequestBody:
				if s := streams[streamID]; s != nil && int64(len(s.body)+len(payload)) <= cfg.MaxBodyBytes {
					s.body = append(s.body, payload...)
				}
			case protocol.FrameRequestEnd:
				s := streams[streamID]
				delete(streams, streamID)
				if s == nil {
					<-sem
					continue
				}
				go func(id uint64, s *stream) {
					defer func() { <-sem }()
					handleStream(writer, httpClient, local, id, *s, cfg.MaxBodyBytes)
				}(streamID, s)
			case protocol.FrameWSData:
				if ws := wsStreams[streamID]; ws != nil && ws.local != nil && len(payload) >= 1 {
					_ = ws.local.WriteMessage(int(payload[0]), payload[1:])
				}
			case protocol.FrameWSEnd:
				if ws := wsStreams[streamID]; ws != nil {
					delete(wsStreams, streamID)
					ws.close()
				}
			case protocol.FrameError:
				if _, ok := streams[streamID]; ok {
					delete(streams, streamID)
					<-sem
				}
			}
		}
	}
}

func isWebSocketUpgradeHeaders(h http.Header) bool {
	for _, value := range strings.Split(h.Get("Upgrade"), ",") {
		if strings.EqualFold(strings.TrimSpace(value), "websocket") {
			return true
		}
	}
	return false
}

func dialLocalWebSocket(meta protocol.RequestMeta, local *url.URL, cfg Config) (*websocket.Conn, error) {
	requestURI, err := url.ParseRequestURI(meta.Path)
	if err != nil {
		return nil, err
	}
	u := url.URL{Scheme: "ws", Host: local.Host}
	if local.Scheme == "https" {
		u.Scheme = "wss"
	}
	base := strings.TrimRight(local.Path, "/")
	if requestURI.Path == "/" {
		u.Path = base + "/"
	} else {
		u.Path = base + requestURI.Path
	}
	u.RawQuery = requestURI.RawQuery

	headers := meta.Header.Clone()
	for _, key := range []string{
		"Host", "Connection", "Upgrade", "Content-Length",
		"Sec-WebSocket-Key", "Sec-WebSocket-Version",
		"Sec-WebSocket-Extensions", "Sec-WebSocket-Accept",
	} {
		headers.Del(key)
	}
	var subprotocols []string
	for _, proto := range strings.Split(meta.Header.Get("Sec-WebSocket-Protocol"), ",") {
		if proto = strings.TrimSpace(proto); proto != "" {
			subprotocols = append(subprotocols, proto)
		}
	}
	dialer := websocket.Dialer{
		HandshakeTimeout: cfg.RequestTimeout,
		Subprotocols:     subprotocols,
	}
	if cfg.Insecure && u.Scheme == "wss" {
		dialer.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // #nosec G402 -- explicit flag
	}
	conn, _, err := dialer.Dial(u.String(), headers)
	return conn, err
}

func handleStream(writer *protocol.FrameWriter, client *http.Client, local *url.URL, streamID uint64, s stream, maxBody int64) {
	target := *local
	requestURI, err := url.ParseRequestURI(s.meta.Path)
	if err != nil {
		_ = writer.WriteFrame(protocol.FrameError, streamID, errorJSON(err))
		return
	}
	// Keep the trailing slash: many local apps redirect "/dir" -> "/dir/"
	// and would loop if the slash were stripped by path.Join.
	base := strings.TrimRight(local.Path, "/")
	if requestURI.Path == "/" {
		target.Path = base + "/"
	} else {
		target.Path = base + requestURI.Path
	}
	target.RawQuery = requestURI.RawQuery

	ctx, cancel := context.WithTimeout(context.Background(), client.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, s.meta.Method, target.String(), bytes.NewReader(s.body))
	if err != nil {
		_ = writer.WriteFrame(protocol.FrameError, streamID, errorJSON(err))
		return
	}
	req.Header = protocol.SanitizeHeaders(s.meta.Header)
	req.Host = local.Host

	resp, err := client.Do(req)
	if err != nil {
		_ = writer.WriteFrame(protocol.FrameError, streamID, errorJSON(err))
		return
	}
	defer resp.Body.Close()

	head, err := json.Marshal(protocol.ResponseMeta{
		Status: resp.StatusCode,
		Header: protocol.SanitizeHeaders(resp.Header),
	})
	if err != nil {
		_ = writer.WriteFrame(protocol.FrameError, streamID, errorJSON(err))
		return
	}

	if err := writer.WriteFrame(protocol.FrameResponseHead, streamID, head); err != nil {
		return
	}
	buf := make([]byte, protocol.ChunkSize)
	written := int64(0)
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			written += int64(n)
			if written > maxBody {
				_ = writer.WriteFrame(protocol.FrameError, streamID, errorJSON(fmt.Errorf("response body too large")))
				return
			}
			// Send each chunk immediately: buf is reused on the next read, so
			// collecting slices in a batch would alias the final chunk.
			if err := writer.WriteFrame(protocol.FrameResponseBody, streamID, buf[:n]); err != nil {
				return
			}
		}
		if readErr != nil {
			if readErr != io.EOF {
				_ = writer.WriteFrame(protocol.FrameError, streamID, errorJSON(readErr))
				return
			}
			break
		}
	}
	_ = writer.WriteFrame(protocol.FrameResponseEnd, streamID, nil)
}

func errorJSON(err error) []byte {
	payload, _ := json.Marshal(protocol.ErrorPayload{Message: err.Error()})
	return payload
}
