package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
	_ "modernc.org/sqlite"
)

const sessionCookie = "godrop_session"
const csrfCookie = "godrop_csrf"
const sessionTTL = 12 * time.Hour
const maxLoginAttemptIPs = 4096
const maxFailedLoginAuditRows = 10000
const failedLoginAuditRetention = 30 * 24 * time.Hour

// Store owns authentication persistence and keeps reusable session secrets only as hashes.
type Store struct {
	db            *sql.DB
	secureCookies bool
	mu            sync.Mutex
	attempts      map[string][]time.Time
	overflowUntil time.Time
	now           func() time.Time
}

type User struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
	Role     string `json:"role"`
}

func Open(ctx context.Context, path string, secureCookies bool) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("database path is required")
	}
	if err := EnsureDir(path); err != nil {
		return nil, fmt.Errorf("create database directory: %w", err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	for _, q := range []string{"PRAGMA foreign_keys = ON", "PRAGMA busy_timeout = 5000", "PRAGMA journal_mode = WAL"} {
		if _, err = db.ExecContext(ctx, q); err != nil {
			db.Close()
			return nil, fmt.Errorf("sqlite setup: %w", err)
		}
	}
	if _, err = db.ExecContext(ctx, "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)"); err != nil {
		db.Close()
		return nil, fmt.Errorf("create migration ledger: %w", err)
	}
	var version int
	if err = db.QueryRowContext(ctx, "SELECT COALESCE(MAX(version),0) FROM schema_migrations").Scan(&version); err != nil {
		db.Close()
		return nil, err
	}
	if version > 3 {
		db.Close()
		return nil, fmt.Errorf("database schema version %d is newer than supported version 3", version)
	}
	if version < 1 {
		tx, txErr := db.BeginTx(ctx, nil)
		if txErr == nil {
			_, txErr = tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS users (
			id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
			role TEXT NOT NULL CHECK(role IN ('admin','user')), created_at INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS sessions (
			token_hash BLOB PRIMARY KEY, csrf_hash BLOB NOT NULL, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL
		);
		CREATE INDEX IF NOT EXISTS sessions_expiry_idx ON sessions(expires_at);
		CREATE TABLE IF NOT EXISTS audit_events (
			id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
			event TEXT NOT NULL, created_at INTEGER NOT NULL
		);`)
		}
		if txErr == nil {
			_, txErr = tx.ExecContext(ctx, "INSERT INTO schema_migrations(version,applied_at) VALUES(1,?)", time.Now().Unix())
		}
		if txErr == nil {
			txErr = tx.Commit()
		} else if tx != nil {
			_ = tx.Rollback()
		}
		if txErr != nil {
			db.Close()
			return nil, fmt.Errorf("schema migration 1: %w", txErr)
		}
	}
	if version < 2 {
		tx, txErr := db.BeginTx(ctx, nil)
		if txErr == nil {
			_, txErr = tx.ExecContext(ctx, "CREATE INDEX IF NOT EXISTS users_role_idx ON users(role)")
		}
		if txErr == nil {
			_, txErr = tx.ExecContext(ctx, "INSERT INTO schema_migrations(version,applied_at) VALUES(2,?)", time.Now().Unix())
		}
		if txErr == nil {
			txErr = tx.Commit()
		} else if tx != nil {
			_ = tx.Rollback()
		}
		if txErr != nil {
			db.Close()
			return nil, fmt.Errorf("schema migration 2: %w", txErr)
		}
	}
	if version < 3 {
		tx, txErr := db.BeginTx(ctx, nil)
		if txErr == nil {
			_, txErr = tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS files (
				id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				name TEXT NOT NULL, storage_id TEXT NOT NULL UNIQUE, size INTEGER NOT NULL CHECK(size >= 0),
				sha256 TEXT NOT NULL, created_at INTEGER NOT NULL
			)`)
		}
		if txErr == nil {
			_, txErr = tx.ExecContext(ctx, "CREATE INDEX IF NOT EXISTS files_owner_created_idx ON files(owner_id,created_at DESC)")
		}
		if txErr == nil {
			_, txErr = tx.ExecContext(ctx, "INSERT INTO schema_migrations(version,applied_at) VALUES(3,?)", time.Now().Unix())
		}
		if txErr == nil {
			txErr = tx.Commit()
		} else if tx != nil {
			_ = tx.Rollback()
		}
		if txErr != nil {
			db.Close()
			return nil, fmt.Errorf("schema migration 3: %w", txErr)
		}
	}
	if _, err = db.ExecContext(ctx, "CREATE INDEX IF NOT EXISTS audit_events_event_created_idx ON audit_events(event,created_at DESC,id DESC)"); err != nil {
		db.Close()
		return nil, fmt.Errorf("create audit index: %w", err)
	}
	return &Store{db: db, secureCookies: secureCookies, attempts: make(map[string][]time.Time), now: time.Now}, nil
}

func (s *Store) Close() error                    { return s.db.Close() }
func (s *Store) Ready(ctx context.Context) error { return s.db.PingContext(ctx) }
func (s *Store) Database() *sql.DB               { return s.db }

func (s *Store) SetupRequired(ctx context.Context) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM users").Scan(&n)
	return n == 0, err
}

func (s *Store) Setup(ctx context.Context, username, password string, r *http.Request, w http.ResponseWriter) error {
	username = strings.TrimSpace(username)
	if len(username) < 3 || len(username) > 64 || strings.ContainsAny(username, "\r\n\x00") {
		return errors.New("username must be 3–64 characters")
	}
	if len(password) < 12 || len(password) > 1024 {
		return errors.New("password must be 12–1024 bytes")
	}
	ph, err := hashPassword(password)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "DELETE FROM sessions WHERE expires_at <= ?", s.now().Unix()); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, "INSERT INTO users(username,password_hash,role,created_at) SELECT ?,?,'admin',? WHERE NOT EXISTS (SELECT 1 FROM users)", username, ph, s.now().Unix())
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return errors.New("administrator setup already completed")
	}
	id, err := res.LastInsertId()
	if err != nil {
		return err
	}
	if err = s.auditTx(ctx, tx, id, "admin_setup"); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return s.issueSession(ctx, id, r, w)
}

func (s *Store) Login(ctx context.Context, username, password string, r *http.Request, w http.ResponseWriter) error {
	ip := clientIP(r)
	if s.limited(ip) {
		return errors.New("too many login attempts; try again later")
	}
	var u User
	var ph string
	err := s.db.QueryRowContext(ctx, "SELECT id,username,role,password_hash FROM users WHERE username=?", strings.TrimSpace(username)).Scan(&u.ID, &u.Username, &u.Role, &ph)
	if err != nil || !verifyPassword(password, ph) {
		s.recordAttempt(ip)
		s.recordLoginFailure(ctx)
		return errors.New("invalid username or password")
	}
	s.clearAttempts(ip)
	return s.issueSession(ctx, u.ID, r, w)
}

func (s *Store) issueSession(ctx context.Context, userID int64, r *http.Request, w http.ResponseWriter) error {
	token, err := randomToken(32)
	if err != nil {
		return err
	}
	csrf, err := randomToken(32)
	if err != nil {
		return err
	}
	expires := s.now().Add(sessionTTL).Unix()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if old, cookieErr := r.Cookie(sessionCookie); cookieErr == nil {
		if _, err = tx.ExecContext(ctx, "DELETE FROM sessions WHERE token_hash=?", digest(old.Value)); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO sessions(token_hash,csrf_hash,user_id,expires_at,created_at) VALUES(?,?,?,?,?)`, digest(token), digest(csrf), userID, expires, s.now().Unix())
	if err != nil {
		return err
	}
	if err = s.auditTx(ctx, tx, userID, "login_success"); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	s.setCookie(w, sessionCookie, token, true, expires)
	s.setCookie(w, csrfCookie, csrf, false, expires)
	return nil
}

func (s *Store) setCookie(w http.ResponseWriter, name, value string, httpOnly bool, expires int64) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", Expires: time.Unix(expires, 0), MaxAge: int(sessionTTL.Seconds()), HttpOnly: httpOnly, Secure: s.secureCookies, SameSite: http.SameSiteStrictMode})
}
func (s *Store) clearCookie(w http.ResponseWriter, name string, httpOnly bool) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, HttpOnly: httpOnly, Secure: s.secureCookies, SameSite: http.SameSiteStrictMode})
}

func (s *Store) Authenticate(r *http.Request) (User, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return User{}, false
	}
	var u User
	err = s.db.QueryRowContext(r.Context(), `SELECT u.id,u.username,u.role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?`, digest(c.Value), s.now().Unix()).Scan(&u.ID, &u.Username, &u.Role)
	return u, err == nil
}

func (s *Store) CSRFValid(r *http.Request) bool {
	cookie, err := r.Cookie(csrfCookie)
	if err != nil || cookie.Value == "" {
		return false
	}
	header := r.Header.Get("X-CSRF-Token")
	if header == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(header)) != 1 {
		return false
	}
	var stored []byte
	err = s.db.QueryRowContext(r.Context(), "SELECT csrf_hash FROM sessions WHERE token_hash=? AND expires_at>?", sessionHashFromRequest(r), s.now().Unix()).Scan(&stored)
	if err != nil {
		return false
	}
	got := digest(cookie.Value)
	return subtle.ConstantTimeCompare(stored, got) == 1
}

func (s *Store) Logout(ctx context.Context, r *http.Request, w http.ResponseWriter) error {
	c, err := r.Cookie(sessionCookie)
	if err == nil {
		_, err = s.db.ExecContext(ctx, "DELETE FROM sessions WHERE token_hash=?", digest(c.Value))
		if err != nil {
			return err
		}
	}
	s.clearCookie(w, sessionCookie, true)
	s.clearCookie(w, csrfCookie, false)
	return nil
}

func (s *Store) ChangePassword(ctx context.Context, u User, current, next string, r *http.Request, w http.ResponseWriter) error {
	if len(next) < 12 || len(next) > 1024 {
		return errors.New("password must be 12–1024 bytes")
	}
	var old string
	if err := s.db.QueryRowContext(ctx, "SELECT password_hash FROM users WHERE id=?", u.ID).Scan(&old); err != nil || !verifyPassword(current, old) {
		return errors.New("current password is incorrect")
	}
	ph, err := hashPassword(next)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "UPDATE users SET password_hash=? WHERE id=?", ph, u.ID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM sessions WHERE user_id=?", u.ID); err != nil {
		return err
	}
	if err = s.auditTx(ctx, tx, u.ID, "password_changed"); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	s.clearCookie(w, sessionCookie, true)
	s.clearCookie(w, csrfCookie, false)
	return nil
}

func (s *Store) auditTx(ctx context.Context, tx *sql.Tx, userID int64, event string) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO audit_events(user_id,event,created_at) VALUES(?,?,?)", userID, event, s.now().Unix())
	return err
}
func (s *Store) limited(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if now.Before(s.overflowUntil) {
		return true
	}
	for key, times := range s.attempts {
		active := times[:0]
		for _, t := range times {
			if now.Sub(t) < time.Minute {
				active = append(active, t)
			}
		}
		if len(active) == 0 {
			delete(s.attempts, key)
		} else {
			s.attempts[key] = active
		}
	}
	xs := s.attempts[ip][:0]
	for _, t := range s.attempts[ip] {
		if now.Sub(t) < time.Minute {
			xs = append(xs, t)
		}
	}
	if len(xs) == 0 {
		delete(s.attempts, ip)
	} else {
		s.attempts[ip] = xs
	}
	return len(xs) >= 5
}
func (s *Store) recordAttempt(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.attempts[ip]; !exists && len(s.attempts) >= maxLoginAttemptIPs {
		now := s.now()
		for key, times := range s.attempts {
			active := times[:0]
			for _, t := range times {
				if now.Sub(t) < time.Minute {
					active = append(active, t)
				}
			}
			if len(active) == 0 {
				delete(s.attempts, key)
			} else {
				s.attempts[key] = active
			}
		}
	}
	if _, exists := s.attempts[ip]; !exists && len(s.attempts) >= maxLoginAttemptIPs {
		// Keep the limiter bounded without evicting an active source's throttle.
		s.overflowUntil = s.now().Add(time.Minute)
		return
	}
	s.attempts[ip] = append(s.attempts[ip], s.now())
}
func (s *Store) clearAttempts(ip string) { s.mu.Lock(); delete(s.attempts, ip); s.mu.Unlock() }

func (s *Store) recordLoginFailure(ctx context.Context) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	defer tx.Rollback()
	now := s.now()
	if _, err = tx.ExecContext(ctx, `INSERT INTO audit_events(event,created_at) VALUES(?,?)`, "login_failure", now.Unix()); err != nil {
		return
	}
	// Retain recent individual events, then trim excess failures in bounded batches.
	if _, err = tx.ExecContext(ctx, `DELETE FROM audit_events WHERE event=? AND created_at < ?`, "login_failure", now.Add(-failedLoginAuditRetention).Unix()); err != nil {
		return
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM audit_events WHERE id IN (
		SELECT id FROM audit_events WHERE event=? ORDER BY created_at DESC, id DESC LIMIT -1 OFFSET ?
	)`, "login_failure", maxFailedLoginAuditRows); err != nil {
		return
	}
	_ = tx.Commit()
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().String()
	}
	return "unknown"
}
func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func digest(v string) []byte { h := sha256.Sum256([]byte(v)); return h[:] }
func sessionHashFromRequest(r *http.Request) []byte {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil
	}
	return digest(c.Value)
}
func hashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, 2, 19*1024, 1, 32)
	return fmt.Sprintf("$argon2id$v=19$m=19456,t=2,p=1$%s$%s", base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}
func verifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" {
		return false
	}
	var memory, timeCost, parallelism uint64
	for _, item := range strings.Split(parts[3], ",") {
		kv := strings.SplitN(item, "=", 2)
		if len(kv) != 2 {
			return false
		}
		n, err := strconv.ParseUint(kv[1], 10, 32)
		if err != nil {
			return false
		}
		switch kv[0] {
		case "m":
			memory = n
		case "t":
			timeCost = n
		case "p":
			parallelism = n
		default:
			return false
		}
	}
	if memory < 19456 || memory > 262144 || timeCost < 2 || timeCost > 10 || parallelism < 1 || parallelism > 8 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 16 || len(salt) > 64 {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) != 32 {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, uint32(timeCost), uint32(memory), uint8(parallelism), uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// Ensure database paths stay rooted and parent directories are private.
func EnsureDir(path string) error {
	if path == ":memory:" || strings.Contains(path, "mode=memory") {
		return nil
	}
	parent := filepath.Dir(path)
	if parent == "." {
		return nil
	}
	return os.MkdirAll(parent, 0700)
}
