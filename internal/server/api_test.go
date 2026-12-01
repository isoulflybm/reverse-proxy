package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"reverse/internal/store"
)

func TestDashboardAPI(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	s := New(Config{Store: st, PublicBaseURL: "https://hosto.sytes.net"})
	ts := httptest.NewServer(s.handler())
	defer ts.Close()

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar}

	csrfResp, err := client.Get(ts.URL + "/api/csrf")
	if err != nil {
		t.Fatal(err)
	}
	var csrfData struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.NewDecoder(csrfResp.Body).Decode(&csrfData); err != nil {
		t.Fatal(err)
	}
	csrfResp.Body.Close()
	csrfToken := csrfData.CSRFToken
	if csrfToken == "" {
		t.Fatal("empty CSRF token")
	}

	do := func(method, path, body string) (int, map[string]any) {
		t.Helper()
		req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if method != http.MethodGet {
			req.Header.Set(csrfHeader, csrfToken)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		data := map[string]any{}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &data); err != nil {
				t.Fatalf("invalid JSON response: %s", raw)
			}
		}
		return resp.StatusCode, data
	}

	if status, _ := do(http.MethodPost, "/api/register", `{"email":"a@b.com","password":"password123"}`); status != http.StatusCreated {
		t.Fatalf("register status %d", status)
	}
	if status, _ := do(http.MethodPost, "/api/login", `{"email":"a@b.com","password":"wrong"}`); status != http.StatusUnauthorized {
		t.Fatalf("bad login status %d", status)
	}
	if status, _ := do(http.MethodPost, "/api/login", `{"email":"a@b.com","password":"password123"}`); status != http.StatusOK {
		t.Fatalf("login status %d", status)
	}
	status, me := do(http.MethodGet, "/api/me", "")
	if status != http.StatusOK || me["email"] != "a@b.com" {
		t.Fatalf("me: %d %v", status, me)
	}

	status, created := do(http.MethodPost, "/api/tunnels", `{"name":"Site","local_addr":"http://127.0.0.1:3000","mode":"path"}`)
	if status != http.StatusCreated {
		t.Fatalf("create status %d: %v", status, created)
	}
	token, _ := created["token"].(string)
	if len(token) != 32 {
		t.Fatalf("bad token: %q", token)
	}
	if url, _ := created["url"].(string); url != "https://hosto.sytes.net/t/"+token+"/" {
		t.Fatalf("bad URL: %q", url)
	}
	if created["active"] != false {
		t.Fatalf("unexpected active state: %v", created["active"])
	}

	status, list := do(http.MethodGet, "/api/tunnels", "")
	if status != http.StatusOK {
		t.Fatalf("list status %d", status)
	}
	tunnels, _ := list["tunnels"].([]any)
	if len(tunnels) != 1 {
		t.Fatalf("tunnels count: %d", len(tunnels))
	}
	id := tunnels[0].(map[string]any)["id"].(float64)

	tunnelID := strconv.FormatInt(int64(id), 10)
	status, _ = do(http.MethodPut, "/api/tunnels/"+tunnelID, `{"name":"Renamed","local_addr":"http://127.0.0.1:4000","mode":"path"}`)
	if status != http.StatusOK {
		t.Fatalf("update status %d", status)
	}

	// CSRF: a state-changing request without the header is rejected.
	noCSRF, err := http.NewRequest(http.MethodPost, ts.URL+"/api/logout", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	noCSRF.Header.Set("Content-Type", "application/json")
	csrfResp2, err := client.Do(noCSRF)
	if err != nil {
		t.Fatal(err)
	}
	csrfResp2.Body.Close()
	if csrfResp2.StatusCode != http.StatusForbidden {
		t.Fatalf("CSRF status %d", csrfResp2.StatusCode)
	}

	// Key rotation invalidates the old token immediately.
	status, rotated := do(http.MethodPost, "/api/tunnels/"+tunnelID+"/rotate", "")
	if status != http.StatusOK {
		t.Fatalf("rotate status %d: %v", status, rotated)
	}
	newToken, _ := rotated["token"].(string)
	if newToken == "" || newToken == token {
		t.Fatalf("bad rotated token: %q", newToken)
	}
	if _, err := st.TokenOwner(token); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("old token still in DB: %v", err)
	}

	if status, _ = do(http.MethodDelete, "/api/tunnels/"+tunnelID, ""); status != http.StatusOK {
		t.Fatalf("delete status %d", status)
	}

	// Login rate limiting: 10 attempts per IP per minute.
	rateStatus := 0
	for i := 0; i < 11; i++ {
		req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/login",
			strings.NewReader(fmt.Sprintf(`{"email":"rate%d@b.com","password":"wrongpass"}`, i)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(csrfHeader, csrfToken)
		req.Header.Set("X-Forwarded-For", "10.9.8.7")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		rateStatus = resp.StatusCode
	}
	if rateStatus != http.StatusTooManyRequests {
		t.Fatalf("rate limit status %d", rateStatus)
	}

	resp, err := client.Get(ts.URL + "/ui/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	page, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "Reverse Tunnel") {
		t.Fatalf("dashboard: %d", resp.StatusCode)
	}
}
