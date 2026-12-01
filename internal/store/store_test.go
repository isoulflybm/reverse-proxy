package store

import (
	"errors"
	"path/filepath"
	"testing"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestUsersAndSessions(t *testing.T) {
	s := openTestStore(t)

	if err := s.CreateUser("User@Example.COM ", "password123"); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateUser("user@example.com", "password123"); !errors.Is(err, ErrEmailExists) {
		t.Fatalf("duplicate email: got %v", err)
	}
	if err := s.CreateUser("other@example.com", "short"); err == nil {
		t.Fatal("short password accepted")
	}

	userID, err := s.Authenticate("user@example.com", "password123")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate("user@example.com", "wrong"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong password: %v", err)
	}
	if _, err := s.Authenticate("nobody@example.com", "password123"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("unknown email: %v", err)
	}

	email, err := s.UserEmail(userID)
	if err != nil || email != "user@example.com" {
		t.Fatalf("email: %q, %v", email, err)
	}

	token, err := s.CreateSession(userID)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.SessionUser(token)
	if err != nil || got != userID {
		t.Fatalf("session user: %d, %v", got, err)
	}
	if err := s.DeleteSession(token); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SessionUser(token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("deleted session: %v", err)
	}
}

func TestTunnelCRUD(t *testing.T) {
	s := openTestStore(t)
	if err := s.CreateUser("user@example.com", "password123"); err != nil {
		t.Fatal(err)
	}
	userID, err := s.Authenticate("user@example.com", "password123")
	if err != nil {
		t.Fatal(err)
	}

	created, err := s.CreateTunnel(userID, "Site", "http://127.0.0.1:3000", "path", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(created.Token) != 32 {
		t.Fatalf("unexpected token: %q", created.Token)
	}
	owner, err := s.TokenOwner(created.Token)
	if err != nil || owner != userID {
		t.Fatalf("token owner: %d, %v", owner, err)
	}
	if _, err := s.TokenOwner("unknown-token"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown token: %v", err)
	}
	if err := s.TouchToken(created.Token); err != nil {
		t.Fatal(err)
	}

	if err := s.UpdateTunnel(userID, created.ID, "Renamed", "http://127.0.0.1:4000", "path", nil, false); err != nil {
		t.Fatal(err)
	}
	updated, err := s.GetTunnel(userID, created.ID)
	if err != nil || updated.Name != "Renamed" || updated.LocalAddr != "http://127.0.0.1:4000" {
		t.Fatalf("updated: %+v, %v", updated, err)
	}
	if updated.LastSeen == nil {
		t.Fatal("last_seen was not stored")
	}

	list, err := s.ListTunnels(userID)
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %d, %v", len(list), err)
	}
	if err := s.DeleteTunnel(userID, created.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetTunnel(userID, created.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted tunnel: %v", err)
	}

	port := 20001
	portTunnel, err := s.CreateTunnel(userID, "Port", "", "port", &port, false)
	if err != nil {
		t.Fatal(err)
	}
	byPort, err := s.TunnelByPort(port)
	if err != nil || byPort.ID != portTunnel.ID {
		t.Fatalf("by port: %+v, %v", byPort, err)
	}
	if _, err := s.CreateTunnel(userID, "Duplicate", "", "port", &port, false); !errors.Is(err, ErrPortInUse) {
		t.Fatalf("duplicate port: %v", err)
	}

	rotated, err := s.RotateTunnelToken(userID, portTunnel.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rotated.Token == portTunnel.Token {
		t.Fatal("token was not rotated")
	}
	if _, err := s.TokenOwner(portTunnel.Token); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old token still valid: %v", err)
	}
	if _, err := s.TokenOwner(rotated.Token); err != nil {
		t.Fatalf("new token invalid: %v", err)
	}
}
