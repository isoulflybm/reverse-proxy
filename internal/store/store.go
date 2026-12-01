// Package store persists users, sessions and tunnel definitions in SQLite.
package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

var (
	ErrEmailExists        = errors.New("email already registered")
	ErrInvalidCredentials = errors.New("invalid email or password")
	ErrUnauthorized       = errors.New("unauthorized")
	ErrNotFound           = errors.New("not found")
	ErrInvalidMode        = errors.New("mode must be path or port")
	ErrPortInUse          = errors.New("port already in use")
)

const sessionLifetime = 7 * 24 * time.Hour

const schema = `
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS tunnels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    token TEXT NOT NULL UNIQUE,
    local_addr TEXT NOT NULL DEFAULT '',
    mode TEXT NOT NULL DEFAULT 'path',
    port INTEGER,
    websocket INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    last_seen INTEGER
);
CREATE INDEX IF NOT EXISTS idx_tunnels_user ON tunnels(user_id);
`

// migrate adds columns introduced after the first deployment.
func migrate(db *sql.DB) error {
	rows, err := db.Query(`PRAGMA table_info(tunnels)`)
	if err != nil {
		return err
	}
	columns := map[string]bool{}
	for rows.Next() {
		var cid int
		var name, typ string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		columns[name] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if !columns["mode"] {
		if _, err := db.Exec(`ALTER TABLE tunnels ADD COLUMN mode TEXT NOT NULL DEFAULT 'path'`); err != nil {
			return err
		}
	}
	if !columns["port"] {
		if _, err := db.Exec(`ALTER TABLE tunnels ADD COLUMN port INTEGER`); err != nil {
			return err
		}
	}
	if !columns["websocket"] {
		if _, err := db.Exec(`ALTER TABLE tunnels ADD COLUMN websocket INTEGER NOT NULL DEFAULT 0`); err != nil {
			return err
		}
	}
	_, err = db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_tunnels_port ON tunnels(port) WHERE port IS NOT NULL`)
	return err
}

type Store struct {
	db *sql.DB
}

func Open(path string) (*Store, error) {
	dsn := "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// SQLite handles one writer at a time; a single connection avoids SQLITE_BUSY.
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("schema: %w", err)
	}
	if err := migrate(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func normalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func (s *Store) CreateUser(email, password string) error {
	if len(password) < 8 {
		return errors.New("password must be at least 8 characters")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO users(email, password_hash, created_at) VALUES(?, ?, ?)`,
		normalizeEmail(email), string(hash), time.Now().Unix(),
	)
	if err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed") {
		return ErrEmailExists
	}
	return err
}

func (s *Store) Authenticate(email, password string) (int64, error) {
	var id int64
	var hash string
	err := s.db.QueryRow(`SELECT id, password_hash FROM users WHERE email = ?`, normalizeEmail(email)).Scan(&id, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		// Still run bcrypt to avoid a timing oracle for unknown emails.
		_ = bcrypt.CompareHashAndPassword([]byte(dummyHash), []byte(password))
		return 0, ErrInvalidCredentials
	}
	if err != nil {
		return 0, err
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		return 0, ErrInvalidCredentials
	}
	return id, nil
}

// dummyHash is a bcrypt hash of a random string, used to equalize timing.
const dummyHash = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"

func (s *Store) UserEmail(userID int64) (string, error) {
	var email string
	err := s.db.QueryRow(`SELECT email FROM users WHERE id = ?`, userID).Scan(&email)
	return email, err
}

func (s *Store) CreateSession(userID int64) (string, error) {
	token, err := randomHex(32)
	if err != nil {
		return "", err
	}
	_, err = s.db.Exec(
		`INSERT INTO sessions(token, user_id, expires_at) VALUES(?, ?, ?)`,
		token, userID, time.Now().Add(sessionLifetime).Unix(),
	)
	return token, err
}

func (s *Store) SessionUser(token string) (int64, error) {
	var userID int64
	var expires int64
	err := s.db.QueryRow(`SELECT user_id, expires_at FROM sessions WHERE token = ?`, token).Scan(&userID, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrUnauthorized
	}
	if err != nil {
		return 0, err
	}
	if time.Now().Unix() >= expires {
		_, _ = s.db.Exec(`DELETE FROM sessions WHERE token = ?`, token)
		return 0, ErrUnauthorized
	}
	return userID, nil
}

func (s *Store) DeleteSession(token string) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE token = ?`, token)
	return err
}

type Tunnel struct {
	ID        int64
	UserID    int64
	Name      string
	Token     string
	LocalAddr string
	Mode      string // "path" or "port"
	Port      *int
	WebSocket bool
	CreatedAt time.Time
	UpdatedAt time.Time
	LastSeen  *time.Time
}

func scanTunnel(row interface{ Scan(...any) error }) (Tunnel, error) {
	var t Tunnel
	var created, updated int64
	var last, port sql.NullInt64
	var websocket int
	err := row.Scan(&t.ID, &t.UserID, &t.Name, &t.Token, &t.LocalAddr, &t.Mode, &port, &websocket, &created, &updated, &last)
	if err != nil {
		return t, err
	}
	t.CreatedAt = time.Unix(created, 0)
	t.UpdatedAt = time.Unix(updated, 0)
	if last.Valid {
		seen := time.Unix(last.Int64, 0)
		t.LastSeen = &seen
	}
	if port.Valid {
		p := int(port.Int64)
		t.Port = &p
	}
	t.WebSocket = websocket != 0
	return t, nil
}

const tunnelColumns = `id, user_id, name, token, local_addr, mode, port, websocket, created_at, updated_at, last_seen`

func validateMode(mode string, port *int) error {
	if mode != "path" && mode != "port" {
		return ErrInvalidMode
	}
	if mode == "port" && port == nil {
		return errors.New("port is required in port mode")
	}
	if mode == "path" && port != nil {
		return errors.New("port is only allowed in port mode")
	}
	return nil
}

func isPortConflict(err error) bool {
	return err != nil && strings.Contains(err.Error(), "port")
}

func (s *Store) ListTunnels(userID int64) ([]Tunnel, error) {
	rows, err := s.db.Query(`SELECT `+tunnelColumns+` FROM tunnels WHERE user_id = ? ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	tunnels := make([]Tunnel, 0)
	for rows.Next() {
		t, err := scanTunnel(rows)
		if err != nil {
			return nil, err
		}
		tunnels = append(tunnels, t)
	}
	return tunnels, rows.Err()
}

func (s *Store) GetTunnel(userID, id int64) (Tunnel, error) {
	t, err := scanTunnel(s.db.QueryRow(`SELECT `+tunnelColumns+` FROM tunnels WHERE id = ? AND user_id = ?`, id, userID))
	if errors.Is(err, sql.ErrNoRows) {
		return t, ErrNotFound
	}
	return t, err
}

func (s *Store) CreateTunnel(userID int64, name, localAddr, mode string, port *int, websocket bool) (Tunnel, error) {
	var t Tunnel
	if err := validateMode(mode, port); err != nil {
		return t, err
	}
	for attempt := 0; attempt < 5; attempt++ {
		token, err := randomHex(16)
		if err != nil {
			return t, err
		}
		now := time.Now().Unix()
		res, err := s.db.Exec(
			`INSERT INTO tunnels(user_id, name, token, local_addr, mode, port, websocket, created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			userID, name, token, localAddr, mode, port, websocket, now, now,
		)
		if err != nil {
			if isPortConflict(err) {
				return t, ErrPortInUse
			}
			if strings.Contains(err.Error(), "UNIQUE constraint failed") {
				continue
			}
			return t, err
		}
		id, err := res.LastInsertId()
		if err != nil {
			return t, err
		}
		return s.GetTunnel(userID, id)
	}
	return t, errors.New("could not generate a unique token")
}

func (s *Store) UpdateTunnel(userID, id int64, name, localAddr, mode string, port *int, websocket bool) error {
	if err := validateMode(mode, port); err != nil {
		return err
	}
	res, err := s.db.Exec(
		`UPDATE tunnels SET name = ?, local_addr = ?, mode = ?, port = ?, websocket = ?, updated_at = ? WHERE id = ? AND user_id = ?`,
		name, localAddr, mode, port, websocket, time.Now().Unix(), id, userID,
	)
	if err != nil {
		if isPortConflict(err) {
			return ErrPortInUse
		}
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// RotateTunnelToken replaces the access key. The previous key stops working as
// soon as the server closes the active connection for it.
func (s *Store) RotateTunnelToken(userID, id int64) (Tunnel, error) {
	current, err := s.GetTunnel(userID, id)
	if err != nil {
		return current, err
	}
	for attempt := 0; attempt < 5; attempt++ {
		token, err := randomHex(16)
		if err != nil {
			return current, err
		}
		if token == current.Token {
			continue
		}
		res, err := s.db.Exec(
			`UPDATE tunnels SET token = ?, updated_at = ?, last_seen = NULL WHERE id = ? AND user_id = ?`,
			token, time.Now().Unix(), id, userID,
		)
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE constraint failed") {
				continue
			}
			return current, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return current, err
		}
		if n == 0 {
			return current, ErrNotFound
		}
		return s.GetTunnel(userID, id)
	}
	return current, errors.New("could not generate a unique token")
}

func (s *Store) TunnelByPort(port int) (Tunnel, error) {
	t, err := scanTunnel(s.db.QueryRow(`SELECT `+tunnelColumns+` FROM tunnels WHERE port = ?`, port))
	if errors.Is(err, sql.ErrNoRows) {
		return t, ErrNotFound
	}
	return t, err
}

func (s *Store) DeleteTunnel(userID, id int64) error {
	res, err := s.db.Exec(`DELETE FROM tunnels WHERE id = ? AND user_id = ?`, id, userID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) TokenOwner(token string) (int64, error) {
	var userID int64
	err := s.db.QueryRow(`SELECT user_id FROM tunnels WHERE token = ?`, token).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	return userID, err
}

func (s *Store) TunnelByToken(token string) (Tunnel, error) {
	t, err := scanTunnel(s.db.QueryRow(`SELECT `+tunnelColumns+` FROM tunnels WHERE token = ?`, token))
	if errors.Is(err, sql.ErrNoRows) {
		return t, ErrNotFound
	}
	return t, err
}

func (s *Store) TouchToken(token string) error {
	_, err := s.db.Exec(`UPDATE tunnels SET last_seen = ? WHERE token = ?`, time.Now().Unix(), token)
	return err
}

func randomHex(bytes int) (string, error) {
	buf := make([]byte, bytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
