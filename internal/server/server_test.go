package server

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"reverse/internal/client"
	"reverse/internal/store"
)

func TestTunnelEndToEnd(t *testing.T) {
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			w.Header().Set("Location", "/next/")
			w.WriteHeader(http.StatusFound)
			return
		}
		if r.URL.Path == "/large" {
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write(bytes.Repeat([]byte("abcdefgh"), 10000)) // 80 KiB, several chunks
			return
		}
		if r.URL.Path == "/js" {
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `fetch("/api/login"); new WebSocket("wss://x/ws/realtime/"); const b="/client/"; const s="/static/client/x.js"`)
			return
		}
		if r.URL.Path == "/assets" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, `<link href="/index.css"><script src="/static/client/assets/index.js"></script>`)
			return
		}
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Local", "yes")
		fmt.Fprintf(w, "%s %s host=%s body=%s", r.Method, r.URL.RequestURI(), r.Host, body)
	}))
	defer local.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := New(Config{})
	go func() { _ = s.Serve(ln) }()
	defer ln.Close()

	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- client.Run(client.Config{
			ServerURL: "ws://" + ln.Addr().String() + "/_tunnel",
			Token:     "demo",
			LocalURL:  local.URL,
			Stop:      stop,
		})
	}()
	defer func() { close(stop); <-done }()

	deadline := time.Now().Add(5 * time.Second)
	for s.lookup("demo") == nil {
		if time.Now().After(deadline) {
			t.Fatal("client did not connect")
		}
		time.Sleep(20 * time.Millisecond)
	}

	request := func(i int) (string, error) {
		req, err := http.NewRequest(http.MethodPost, "http://"+ln.Addr().String()+fmt.Sprintf("/hello/%d?x=1", i), strings.NewReader("payload"))
		if err != nil {
			return "", err
		}
		req.Header.Set("X-Tunnel-Token", "demo")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("status %d", resp.StatusCode)
		}
		if resp.Header.Get("X-Local") != "yes" {
			return "", fmt.Errorf("missing X-Local header")
		}
		body, err := io.ReadAll(resp.Body)
		return string(body), err
	}

	got, err := request(0)
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("POST /hello/0?x=1 host=%s body=payload", strings.TrimPrefix(local.URL, "http://"))
	if got != want {
		t.Fatalf("body mismatch:\n got: %q\nwant: %q", got, want)
	}

	// Single-hostname mode: token comes from the /t/<token>/ prefix.
	pathReq, err := http.NewRequest(http.MethodGet, "http://"+ln.Addr().String()+"/t/demo/hello/path?x=2", nil)
	if err != nil {
		t.Fatal(err)
	}
	pathResp, err := http.DefaultClient.Do(pathReq)
	if err != nil {
		t.Fatal(err)
	}
	pathBody, err := io.ReadAll(pathResp.Body)
	pathResp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	pathWant := fmt.Sprintf("GET /hello/path?x=2 host=%s body=", strings.TrimPrefix(local.URL, "http://"))
	if string(pathBody) != pathWant {
		t.Fatalf("path-prefix mismatch:\n got: %q\nwant: %q", pathBody, pathWant)
	}

	// Large responses must not be corrupted by reusing the read buffer.
	largeResp, err := http.Get("http://" + ln.Addr().String() + "/t/demo/large")
	if err != nil {
		t.Fatal(err)
	}
	largeBody, err := io.ReadAll(largeResp.Body)
	largeResp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	wantLarge := bytes.Repeat([]byte("abcdefgh"), 10000)
	if !bytes.Equal(largeBody, wantLarge) {
		t.Fatalf("large body corrupted: got %d bytes, want %d", len(largeBody), len(wantLarge))
	}

	// Absolute paths in JS are rewritten under the tunnel prefix.
	jsResp, err := http.Get("http://" + ln.Addr().String() + "/t/demo/js")
	if err != nil {
		t.Fatal(err)
	}
	jsBody, err := io.ReadAll(jsResp.Body)
	jsResp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	js := string(jsBody)
	for _, want := range []string{"/t/demo/api/login", "/t/demo/ws/realtime/", "/t/demo/client/", "/t/demo/static/client/x.js"} {
		if !strings.Contains(js, want) {
			t.Fatalf("JS not rewritten, missing %q in %q", want, js)
		}
	}

	// Absolute asset URLs in HTML are rewritten under the tunnel prefix.
	assetsResp, err := http.Get("http://" + ln.Addr().String() + "/t/demo/assets")
	if err != nil {
		t.Fatal(err)
	}
	assetsBody, err := io.ReadAll(assetsResp.Body)
	assetsResp.Body.Close()
	if err != nil || !strings.Contains(string(assetsBody), "/t/demo/index.css") ||
		!strings.Contains(string(assetsBody), "/t/demo/static/client/assets/index.js") {
		t.Fatalf("assets not rewritten: %q, %v", assetsBody, err)
	}

	// Trailing slash must reach the local app (otherwise "/dir" -> "/dir/" loops).
	trailingReq, err := http.NewRequest(http.MethodGet, "http://"+ln.Addr().String()+"/t/demo/trailing/", nil)
	if err != nil {
		t.Fatal(err)
	}
	trailingResp, err := http.DefaultClient.Do(trailingReq)
	if err != nil {
		t.Fatal(err)
	}
	trailingBody, err := io.ReadAll(trailingResp.Body)
	trailingResp.Body.Close()
	if err != nil || !strings.Contains(string(trailingBody), "GET /trailing/ ") {
		t.Fatalf("trailing slash lost: %q, %v", trailingBody, err)
	}

	// Absolute redirects from the local app must stay inside the path prefix.
	noRedirectClient := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	redirectResp, err := noRedirectClient.Get("http://" + ln.Addr().String() + "/t/demo/redirect")
	if err != nil {
		t.Fatal(err)
	}
	redirectResp.Body.Close()
	if got := redirectResp.Header.Get("Location"); got != "/t/demo/next/" {
		t.Fatalf("redirect Location = %q, want /t/demo/next/", got)
	}

	// The public hostname must not be mistaken for a token (would give 502).
	rootResp, err := noRedirectClient.Get("http://" + ln.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	rootResp.Body.Close()
	if rootResp.StatusCode != http.StatusFound || rootResp.Header.Get("Location") != "/ui/" {
		t.Fatalf("root redirect: %d %q", rootResp.StatusCode, rootResp.Header.Get("Location"))
	}

	// Concurrent requests must not interfere with each other.
	var wg sync.WaitGroup
	errs := make(chan error, 10)
	for i := 1; i <= 10; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			body, err := request(i)
			if err != nil {
				errs <- err
				return
			}
			want := fmt.Sprintf("POST /hello/%d?x=1 host=%s body=payload", i, strings.TrimPrefix(local.URL, "http://"))
			if body != want {
				errs <- fmt.Errorf("concurrent body mismatch: %q", body)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestWebSocketPassthrough(t *testing.T) {
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			messageType, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if err := conn.WriteMessage(messageType, append([]byte("echo:"), data...)); err != nil {
				return
			}
		}
	}))
	defer local.Close()

	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.CreateUser("ws@example.com", "password123"); err != nil {
		t.Fatal(err)
	}
	userID, err := st.Authenticate("ws@example.com", "password123")
	if err != nil {
		t.Fatal(err)
	}
	record, err := st.CreateTunnel(userID, "WS", local.URL, "path", nil, true)
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := New(Config{Store: st, PublicBaseURL: "https://example.com"})
	go func() { _ = s.Serve(ln) }()
	defer ln.Close()

	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- client.Run(client.Config{
			ServerURL: "ws://" + ln.Addr().String() + "/_tunnel",
			Token:     record.Token,
			LocalURL:  local.URL,
			Stop:      stop,
		})
	}()
	defer func() { close(stop); <-done }()

	deadline := time.Now().Add(5 * time.Second)
	for s.lookup(record.Token) == nil {
		if time.Now().After(deadline) {
			t.Fatal("client did not connect")
		}
		time.Sleep(20 * time.Millisecond)
	}

	visitor, _, err := websocket.DefaultDialer.Dial(
		"ws://"+ln.Addr().String()+"/t/"+record.Token+"/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer visitor.Close()
	if err := visitor.WriteMessage(websocket.TextMessage, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	_ = visitor.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, reply, err := visitor.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	if string(reply) != "echo:hello" {
		t.Fatalf("reply = %q", reply)
	}
}
