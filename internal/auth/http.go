package auth

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
)

type userKey struct{}

type Handler struct{ Store *Store }
type credentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
}
type passwordChange struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}
type createUser struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Role     string `json:"role"`
}

func (h Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/setup", h.setupStatus)
	mux.HandleFunc("POST /api/v1/setup", h.setup)
	mux.HandleFunc("POST /api/v1/auth/login", h.login)
	mux.Handle("POST /api/v1/auth/logout", h.requireAuth(http.HandlerFunc(h.logout)))
	mux.Handle("GET /api/v1/auth/me", h.requireAuth(http.HandlerFunc(h.me)))
	mux.Handle("POST /api/v1/auth/change-password", h.requireAuth(http.HandlerFunc(h.changePassword)))
	mux.Handle("POST /api/v1/admin/users", h.requireAdmin(http.HandlerFunc(h.createUser)))
}
func (h Handler) setupStatus(w http.ResponseWriter, r *http.Request) {
	needed, err := h.Store.SetupRequired(r.Context())
	if err != nil {
		writeError(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, map[string]bool{"setup_required": needed})
}
func (h Handler) setup(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		writeError(w, 403, "origin rejected")
		return
	}
	var in credentials
	if !decodeJSON(w, r, &in) {
		return
	}
	if err := h.Store.Setup(r.Context(), in.Username, in.Password, r, w); err != nil {
		writeError(w, 409, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"user": User{ID: 1, Username: strings.TrimSpace(in.Username), Role: "admin"}})
}
func (h Handler) login(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		writeError(w, 403, "origin rejected")
		return
	}
	var in credentials
	if !decodeJSON(w, r, &in) {
		return
	}
	if err := h.Store.Login(r.Context(), in.Username, in.Password, r, w); err != nil {
		status := 401
		if strings.HasPrefix(err.Error(), "too many") {
			status = 429
		}
		writeError(w, status, err.Error())
		return
	}
	var u User
	if err := h.Store.db.QueryRowContext(r.Context(), "SELECT id,username,role FROM users WHERE username=?", strings.TrimSpace(in.Username)).Scan(&u.ID, &u.Username, &u.Role); err != nil {
		writeError(w, 500, "internal error")
		return
	}
	writeJSON(w, 200, map[string]User{"user": u})
}
func (h Handler) logout(w http.ResponseWriter, r *http.Request) {
	if !h.Store.CSRFValid(r) {
		writeError(w, 403, "csrf check failed")
		return
	}
	if err := h.Store.Logout(r.Context(), r, w); err != nil {
		writeError(w, 500, "internal error")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
func (h Handler) me(w http.ResponseWriter, r *http.Request) {
	u, _ := h.Store.Authenticate(r)
	writeJSON(w, 200, map[string]User{"user": u})
}
func (h Handler) changePassword(w http.ResponseWriter, r *http.Request) {
	if !h.Store.CSRFValid(r) {
		writeError(w, 403, "csrf check failed")
		return
	}
	var in passwordChange
	if !decodeJSON(w, r, &in) {
		return
	}
	u, _ := h.Store.Authenticate(r)
	if err := h.Store.ChangePassword(r.Context(), u, in.CurrentPassword, in.NewPassword, r, w); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
func (h Handler) createUser(w http.ResponseWriter, r *http.Request) {
	if !h.Store.CSRFValid(r) {
		writeError(w, 403, "csrf check failed")
		return
	}
	var in createUser
	if !decodeJSON(w, r, &in) {
		return
	}
	in.Username = strings.TrimSpace(in.Username)
	if len(in.Username) < 3 || len(in.Username) > 64 || len(in.Password) < 12 || len(in.Password) > 1024 || (in.Role != "admin" && in.Role != "user") {
		writeError(w, 400, "invalid user data")
		return
	}
	hash, err := hashPassword(in.Password)
	if err != nil {
		writeError(w, 500, "internal error")
		return
	}
	tx, err := h.Store.db.BeginTx(r.Context(), nil)
	if err != nil {
		writeError(w, 500, "internal error")
		return
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(r.Context(), "INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)", in.Username, hash, in.Role, h.Store.now().Unix())
	if err != nil {
		writeError(w, 409, "username may already exist")
		return
	}
	id, err := res.LastInsertId()
	if err != nil {
		writeError(w, 500, "internal error")
		return
	}
	actor, _ := r.Context().Value(userKey{}).(User)
	if err = h.Store.auditTx(r.Context(), tx, actor.ID, "user_created"); err != nil {
		writeError(w, 500, "internal error")
		return
	}
	if err = tx.Commit(); err != nil {
		writeError(w, 500, "internal error")
		return
	}
	writeJSON(w, 201, map[string]User{"user": {ID: id, Username: in.Username, Role: in.Role}})
}
func (h Handler) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, ok := h.Store.Authenticate(r)
		if !ok {
			writeError(w, 401, "authentication required")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey{}, u)))
	})
}
func (h Handler) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, ok := h.Store.Authenticate(r)
		if !ok {
			writeError(w, 401, "authentication required")
			return
		}
		if u.Role != "admin" {
			writeError(w, 403, "administrator required")
			return
		}
		if !h.Store.CSRFValid(r) {
			writeError(w, 403, "csrf check failed")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey{}, u)))
	})
}
func decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		writeError(w, 400, "invalid JSON request")
		return false
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		writeError(w, 400, "request must contain one JSON value")
		return false
	}
	return true
}
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
func sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || u.User != nil {
		return false
	}
	return strings.EqualFold(u.Host, r.Host) && ((u.Scheme == "http") || (u.Scheme == "https"))
}
