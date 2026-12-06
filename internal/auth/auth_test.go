package auth

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(context.Background(), "file:"+t.Name()+"?mode=memory&cache=shared", false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}
func request(method, path, body string) *http.Request {
	return httptest.NewRequest(method, path, strings.NewReader(body))
}
func TestPasswordHash(t *testing.T) {
	h, err := hashPassword("long-enough-password")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$") || !verifyPassword("long-enough-password", h) || verifyPassword("wrong-password", h) || verifyPassword("long-enough-password", "bad") {
		t.Fatal("password verification invariant failed")
	}
}
func TestOneTimeSetupLoginCSRFLogoutAndExpiry(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	r := request("POST", "/api/v1/setup", "")
	w := httptest.NewRecorder()
	if err := s.Setup(ctx, "admin", "correct horse battery staple", r, w); err != nil {
		t.Fatal(err)
	}
	if err := s.Setup(ctx, "other", "correct horse battery staple", r, httptest.NewRecorder()); err == nil {
		t.Fatal("second setup unexpectedly succeeded")
	}
	cookies := w.Result().Cookies()
	var session, csrf *http.Cookie
	for _, c := range cookies {
		if c.Name == sessionCookie {
			session = c
		}
		if c.Name == csrfCookie {
			csrf = c
		}
	}
	if session == nil || csrf == nil || session.Value == "" || csrf.Value == "" {
		t.Fatal("session cookies missing")
	}
	var stored string
	if err := s.db.QueryRow("SELECT hex(token_hash) FROM sessions").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(stored, hexDigest(session.Value)) {
		t.Fatal("session token hash mismatch")
	}
	authReq := httptest.NewRequest("GET", "/", nil)
	authReq.AddCookie(session)
	if _, ok := s.Authenticate(authReq); !ok {
		t.Fatal("new session rejected")
	}
	badCSRF := authReq.Clone(ctx)
	badCSRF.AddCookie(csrf)
	badCSRF.Header.Set("X-CSRF-Token", "wrong")
	if s.CSRFValid(badCSRF) {
		t.Fatal("invalid CSRF token accepted")
	}
	goodCSRF := authReq.Clone(ctx)
	goodCSRF.AddCookie(csrf)
	goodCSRF.Header.Set("X-CSRF-Token", csrf.Value)
	if !s.CSRFValid(goodCSRF) {
		t.Fatal("valid CSRF token rejected")
	}
	logoutReq := authReq.Clone(ctx)
	logoutReq.AddCookie(csrf)
	logoutReq.Header.Set("X-CSRF-Token", csrf.Value)
	lw := httptest.NewRecorder()
	if err := s.Logout(ctx, logoutReq, lw); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Authenticate(authReq); ok {
		t.Fatal("logged-out session still valid")
	}
	if err := s.issueSession(ctx, 1, r, httptest.NewRecorder()); err != nil {
		t.Fatal(err)
	}
	oldNow := s.now
	s.now = func() time.Time { return oldNow().Add(sessionTTL + time.Second) }
	defer func() { s.now = oldNow }()
	if _, ok := s.Authenticate(authReq); ok {
		t.Fatal("expired session accepted")
	}
}
func hexDigest(v string) string {
	const hex = "0123456789abcdef"
	b := digest(v)
	out := make([]byte, len(b)*2)
	for i, x := range b {
		out[2*i] = hex[x>>4]
		out[2*i+1] = hex[x&15]
	}
	return string(out)
}
func TestFailedLoginAuditBoundedByCountAndAge(t *testing.T) {
	s := testStore(t)
	now := time.Unix(2_000_000_000, 0)
	s.now = func() time.Time { return now }
	if _, err := s.db.Exec(`WITH RECURSIVE rows(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM rows WHERE n<=?)
		INSERT INTO audit_events(event,created_at) SELECT 'login_failure', ? FROM rows`, maxFailedLoginAuditRows, now.Unix()); err != nil {
		t.Fatal(err)
	}
	s.recordLoginFailure(context.Background())
	var count int
	if err := s.db.QueryRow("SELECT count(*) FROM audit_events WHERE event='login_failure'").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count > maxFailedLoginAuditRows {
		t.Fatalf("failed-login rows=%d, limit=%d", count, maxFailedLoginAuditRows)
	}
	if _, err := s.db.Exec("INSERT INTO audit_events(event,created_at) VALUES('login_failure',?)", now.Add(-failedLoginAuditRetention-time.Second).Unix()); err != nil {
		t.Fatal(err)
	}
	s.recordLoginFailure(context.Background())
	if err := s.db.QueryRow("SELECT count(*) FROM audit_events WHERE event='login_failure' AND created_at<?", now.Add(-failedLoginAuditRetention).Unix()).Scan(&count); err != nil || count != 0 {
		t.Fatalf("expired failed-login rows=%d, err=%v", count, err)
	}
}

func TestLoginAttemptOverflowDoesNotEvictActiveSource(t *testing.T) {
	s := testStore(t)
	now := time.Unix(2_000_000_000, 0)
	s.now = func() time.Time { return now }
	for i := 0; i < maxLoginAttemptIPs; i++ {
		s.recordAttempt(fmt.Sprintf("192.0.2.%d", i))
	}
	ip := "192.0.2.1"
	for i := 0; i < 5; i++ {
		s.recordAttempt(ip)
	}
	if !s.limited(ip) {
		t.Fatal("active throttled source was evicted")
	}
	s.recordAttempt("198.51.100.1")
	if !s.limited("198.51.100.1") || len(s.attempts) > maxLoginAttemptIPs {
		t.Fatal("overflow cardinality did not fail closed within bound")
	}
	now = now.Add(time.Minute + time.Second)
	if s.limited("198.51.100.1") || len(s.attempts) != 0 {
		t.Fatal("expired attempts did not recover")
	}
}

func TestLoginFailureAuditBoundedThroughLogin(t *testing.T) {
	s := testStore(t)
	if err := s.Setup(context.Background(), "admin", "correct horse battery staple", request("POST", "/", ""), httptest.NewRecorder()); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		r := request("POST", "/login", "")
		r.RemoteAddr = "192.0.2.1:1234"
		_ = s.Login(context.Background(), "admin", "wrong", r, httptest.NewRecorder())
	}
	var count int
	if err := s.db.QueryRow("SELECT count(*) FROM audit_events WHERE event='login_failure'").Scan(&count); err != nil || count != 5 {
		t.Fatalf("failed-login audit count=%d, err=%v", count, err)
	}
}

func TestConcurrentOneTimeSetup(t *testing.T) {
	s := testStore(t)
	var wg sync.WaitGroup
	success := 0
	var mu sync.Mutex
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			err := s.Setup(context.Background(), "admin", "correct horse battery staple", request("POST", "/", ""), httptest.NewRecorder())
			if err == nil {
				mu.Lock()
				success++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if success != 1 {
		t.Fatalf("successful setup calls=%d, want 1", success)
	}
}
func TestLoginAndPasswordChangeRevokesSessions(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	setupWriter := httptest.NewRecorder()
	if err := s.Setup(ctx, "admin", "correct horse battery staple", request("POST", "/", ""), setupWriter); err != nil {
		t.Fatal(err)
	}
	var user User
	if err := s.db.QueryRow("SELECT id,username,role FROM users WHERE username='admin'").Scan(&user.ID, &user.Username, &user.Role); err != nil {
		t.Fatal(err)
	}
	loginWriter := httptest.NewRecorder()
	if err := s.Login(ctx, "admin", "correct horse battery staple", request("POST", "/", ""), loginWriter); err != nil {
		t.Fatal(err)
	}
	var loginSession *http.Cookie
	for _, c := range loginWriter.Result().Cookies() {
		if c.Name == sessionCookie {
			loginSession = c
		}
	}
	if loginSession == nil {
		t.Fatal("login session cookie missing")
	}
	if err := s.Login(ctx, "admin", "incorrect password", request("POST", "/", ""), httptest.NewRecorder()); err == nil {
		t.Fatal("invalid password accepted")
	}
	changeWriter := httptest.NewRecorder()
	if err := s.ChangePassword(ctx, user, "correct horse battery staple", "another secure password", request("POST", "/", ""), changeWriter); err != nil {
		t.Fatal(err)
	}
	oldReq := httptest.NewRequest("GET", "/", nil)
	oldReq.AddCookie(loginSession)
	if _, ok := s.Authenticate(oldReq); ok {
		t.Fatal("password change did not revoke previous session")
	}
	if err := s.Login(ctx, "admin", "correct horse battery staple", request("POST", "/", ""), httptest.NewRecorder()); err == nil {
		t.Fatal("old password still works")
	}
	if err := s.Login(ctx, "admin", "another secure password", request("POST", "/", ""), httptest.NewRecorder()); err != nil {
		t.Fatalf("new password rejected: %v", err)
	}
}

func TestHTTPLoginAdminCreateAndLogout(t *testing.T) {
	s := testStore(t)
	mux := http.NewServeMux()
	(Handler{Store: s}).Register(mux)
	r := httptest.NewRequest("POST", "/api/v1/setup", strings.NewReader(`{"username":"admin","password":"correct horse battery staple"}`))
	r.Host = "example.com"
	r.Header.Set("Origin", "http://example.com")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != 201 {
		t.Fatalf("setup=%d %s", w.Code, w.Body.String())
	}
	jar := w.Result().Cookies()
	var session, csrf *http.Cookie
	for _, c := range jar {
		if c.Name == sessionCookie {
			session = c
		}
		if c.Name == csrfCookie {
			csrf = c
		}
	}
	if session == nil || csrf == nil {
		t.Fatal("setup failed to issue cookies")
	}
	login := httptest.NewRequest("POST", "/api/v1/auth/login", strings.NewReader(`{"username":"admin","password":"correct horse battery staple"}`))
	login.Host = "example.com"
	login.Header.Set("Origin", "http://example.com")
	lw := httptest.NewRecorder()
	mux.ServeHTTP(lw, login)
	if lw.Code != 200 {
		t.Fatalf("login=%d %s", lw.Code, lw.Body.String())
	}
	var loginSession, loginCSRF *http.Cookie
	for _, c := range lw.Result().Cookies() {
		if c.Name == sessionCookie {
			loginSession = c
		}
		if c.Name == csrfCookie {
			loginCSRF = c
		}
	}
	if loginSession == nil || loginCSRF == nil || loginSession.Value == session.Value {
		t.Fatal("login did not rotate to a fresh session")
	}
	create := httptest.NewRequest("POST", "/api/v1/admin/users", strings.NewReader(`{"username":"member","password":"another secure password","role":"user"}`))
	create.Host = "example.com"
	create.Header.Set("Origin", "http://example.com")
	create.AddCookie(loginSession)
	create.AddCookie(loginCSRF)
	create.Header.Set("X-CSRF-Token", loginCSRF.Value)
	cw := httptest.NewRecorder()
	mux.ServeHTTP(cw, create)
	if cw.Code != 201 {
		t.Fatalf("admin create=%d %s", cw.Code, cw.Body.String())
	}
	var count int
	if err := s.db.QueryRow("SELECT count(*) FROM users WHERE username='member'").Scan(&count); err != nil || count != 1 {
		t.Fatalf("new user persistence count=%d err=%v", count, err)
	}
	logout := httptest.NewRequest("POST", "/api/v1/auth/logout", nil)
	logout.Host = "example.com"
	logout.Header.Set("Origin", "http://example.com")
	logout.AddCookie(loginSession)
	logout.AddCookie(loginCSRF)
	logout.Header.Set("X-CSRF-Token", loginCSRF.Value)
	out := httptest.NewRecorder()
	mux.ServeHTTP(out, logout)
	if out.Code != 204 {
		t.Fatalf("logout=%d %s", out.Code, out.Body.String())
	}
	check := httptest.NewRequest("GET", "/api/v1/auth/me", nil)
	check.AddCookie(loginSession)
	checkW := httptest.NewRecorder()
	mux.ServeHTTP(checkW, check)
	if checkW.Code != 401 {
		t.Fatalf("revoked session accepted: status=%d", checkW.Code)
	}
}

func TestHTTPLimitsAndPasswordChange(t *testing.T) {
	s := testStore(t)
	mux := http.NewServeMux()
	(Handler{Store: s}).Register(mux)
	origin := "http://example.com"
	do := func(path, method, body, cookie, csrf string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = "example.com"
		r.Header.Set("Origin", origin)
		if cookie != "" {
			r.Header.Set("Cookie", cookie)
		}
		if csrf != "" {
			r.Header.Set("X-CSRF-Token", csrf)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	setup := do("/api/v1/setup", "POST", `{"username":"admin","password":"correct horse battery staple"}`, "", "")
	if setup.Code != 201 {
		t.Fatalf("setup status=%d", setup.Code)
	}
	// Login supplies a fresh, independent session and CSRF pair.
	login := do("/api/v1/auth/login", "POST", `{"username":"admin","password":"correct horse battery staple"}`, "", "")
	if login.Code != 200 {
		t.Fatalf("login status=%d %s", login.Code, login.Body.String())
	}
	var session, csrfSession *http.Cookie
	for _, c := range login.Result().Cookies() {
		if c.Name == sessionCookie {
			session = c
		}
		if c.Name == csrfCookie {
			csrfSession = c
		}
	}
	if session == nil || csrfSession == nil {
		t.Fatal("login cookies missing")
	}
	cookie := session.Name + "=" + session.Value + "; " + csrfSession.Name + "=" + csrfSession.Value
	if got := do("/api/v1/admin/users", "POST", `{"username":"userA","password":"long-enough-password","role":"user"}`, cookie, ""); got.Code != 403 {
		t.Fatalf("missing CSRF status=%d", got.Code)
	}
	if got := do("/api/v1/admin/users", "POST", `{"username":"userA","password":"long-enough-password","role":"user"}`, cookie, "invalid-csrf"); got.Code != 403 {
		t.Fatalf("old CSRF token status=%d", got.Code)
	}
	if got := do("/api/v1/admin/users", "POST", `{"username":"userA","password":"long-enough-password","role":"user"}`, cookie, csrfSession.Value); got.Code != 201 {
		t.Fatalf("admin create status=%d: %s", got.Code, got.Body.String())
	}
	if err := s.Login(context.Background(), "userA", "long-enough-password", request("POST", "/", ""), httptest.NewRecorder()); err != nil {
		t.Fatal(err)
	}
	memberLogin := httptest.NewRecorder()
	if err := s.Login(context.Background(), "userA", "long-enough-password", request("POST", "/", ""), memberLogin); err != nil {
		t.Fatal(err)
	}
	var memberSession, memberCSRF *http.Cookie
	for _, c := range memberLogin.Result().Cookies() {
		if c.Name == sessionCookie {
			memberSession = c
		}
		if c.Name == csrfCookie {
			memberCSRF = c
		}
	}
	memberCookie := memberSession.Name + "=" + memberSession.Value + "; " + memberCSRF.Name + "=" + memberCSRF.Value
	if got := do("/api/v1/admin/users", "POST", `{"username":"y","password":"long-enough-password","role":"user"}`, memberCookie, memberCSRF.Value); got.Code != 403 {
		t.Fatalf("non-admin user creation status=%d", got.Code)
	}
	if got := do("/api/v1/auth/change-password", "POST", `{"current_password":"wrong","new_password":"a different long password"}`, cookie, csrfSession.Value); got.Code != 400 {
		t.Fatalf("wrong current password status=%d", got.Code)
	}
	if got := do("/api/v1/auth/change-password", "POST", `{"current_password":"correct horse battery staple","new_password":"a different long password"}`, cookie, csrfSession.Value); got.Code != 204 {
		t.Fatalf("password change status=%d: %s", got.Code, got.Body.String())
	}
	if got := do("/api/v1/auth/me", "GET", "", cookie, ""); got.Code != 401 {
		t.Fatalf("old session survived password change: %d", got.Code)
	}
	if err := s.Login(context.Background(), "admin", "a different long password", request("POST", "/", ""), httptest.NewRecorder()); err != nil {
		t.Fatalf("new password login: %v", err)
	}
}

func TestHTTPLoginRateLimit(t *testing.T) {
	s := testStore(t)
	if err := s.Setup(context.Background(), "admin", "correct horse battery staple", request("POST", "/", ""), httptest.NewRecorder()); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	(Handler{Store: s}).Register(mux)
	for i := 0; i < 6; i++ {
		r := httptest.NewRequest("POST", "/api/v1/auth/login", strings.NewReader(`{"username":"admin","password":"wrong password"}`))
		r.Header.Set("Origin", "http://example.com")
		r.Host = "example.com"
		r.RemoteAddr = "192.0.2.10:1234"
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		want := 401
		if i == 5 {
			want = 429
		}
		if w.Code != want {
			t.Fatalf("login attempt %d status=%d want %d", i+1, w.Code, want)
		}
	}
}

func TestLoginRateLimit(t *testing.T) {
	s := testStore(t)
	for i := 0; i < 5; i++ {
		if s.limited("127.0.0.1") {
			t.Fatal("limited before five failures")
		}
		s.recordAttempt("127.0.0.1")
	}
	if !s.limited("127.0.0.1") {
		t.Fatal("not limited after five failures")
	}
}
func TestHTTPSetupAndCSRFProtectedAdmin(t *testing.T) {
	s := testStore(t)
	mux := http.NewServeMux()
	(Handler{Store: s}).Register(mux)
	r := httptest.NewRequest("GET", "/api/v1/auth/me", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("unauthenticated me status=%d", w.Code)
	}
	r = httptest.NewRequest("POST", "/api/v1/setup", strings.NewReader(`{"username":"admin","password":"correct horse battery staple"}`))
	r.Header.Set("Origin", "https://evil.example")
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("foreign origin status=%d", w.Code)
	}
	r = httptest.NewRequest("POST", "/api/v1/setup", strings.NewReader(`{"username":"admin","password":"correct horse battery staple"}`))
	r.Header.Set("Origin", "http://example.com")
	r.Host = "example.com"
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != 201 {
		t.Fatalf("setup status=%d body=%s", w.Code, w.Body.String())
	}
	cookies := w.Result().Cookies()
	req := httptest.NewRequest("POST", "/api/v1/admin/users", strings.NewReader(`{"username":"member","password":"correct horse battery staple","role":"user"}`))
	req.Host = "example.com"
	for _, c := range cookies {
		req.AddCookie(c)
	}
	req.Header.Set("Origin", "http://example.com")
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatalf("admin write without CSRF status=%d", w.Code)
	}
}
