package dashboard

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tkingovr/agent-guard/api"
)

const testToken = "test-token-0123456789abcdef"

func serve(t *testing.T, s *Server, req *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	if req.Host == "example.com" { // httptest default
		req.Host = "127.0.0.1:8080"
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	return w
}

func sessionFrom(t *testing.T, w *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, c := range w.Result().Cookies() {
		if strings.HasPrefix(c.Name, "agentguard_") && c.Value != "" {
			return c
		}
	}
	t.Fatalf("no session cookie set (status %d)", w.Code)
	return nil
}

func loginCookie(t *testing.T, s *Server) *http.Cookie {
	t.Helper()
	return sessionFrom(t, serve(t, s, httptest.NewRequest("GET", "/login?token="+testToken, nil)))
}

func TestAuthRejectsAnonymous(t *testing.T) {
	s := testServer(t)
	for _, tc := range []struct{ method, path string }{
		{"GET", "/api/v1/stats"},
		{"POST", "/api/v1/check"},
		{"POST", "/approval/x/approve"},
		{"POST", "/approval/x/deny"},
		{"GET", "/events"},
	} {
		w := serve(t, s, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != http.StatusUnauthorized {
			t.Errorf("%s %s: expected 401, got %d", tc.method, tc.path, w.Code)
		}
	}
}

func TestAuthBrowserRedirectsToLogin(t *testing.T) {
	s := testServer(t)
	req := httptest.NewRequest("GET", "/approval", nil)
	req.Header.Set("Accept", "text/html")
	w := serve(t, s, req)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
		t.Fatalf("expected redirect to /login, got %d %q", w.Code, w.Header().Get("Location"))
	}
}

func TestAuthLoginPageIsPublic(t *testing.T) {
	s := testServer(t)
	w := serve(t, s, httptest.NewRequest("GET", "/login", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `name="token"`) {
		t.Fatalf("expected login form, got %d", w.Code)
	}
	if strings.Contains(w.Body.String(), "https://") {
		t.Error("the login page must not load anything from another host")
	}
	for _, asset := range []string{"/assets/style.css", "/assets/app.js"} {
		if w := serve(t, s, httptest.NewRequest("GET", asset, nil)); w.Code != http.StatusOK {
			t.Errorf("%s: expected 200 before login, got %d", asset, w.Code)
		}
	}
}

func TestAuthBearerToken(t *testing.T) {
	s := testServer(t)
	req := httptest.NewRequest("GET", "/api/v1/stats", nil)
	req.Header.Set("Authorization", "Bearer "+testToken)
	if w := serve(t, s, req); w.Code != http.StatusOK {
		t.Fatalf("expected 200 with bearer token, got %d", w.Code)
	}

	req = httptest.NewRequest("GET", "/api/v1/stats", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	if w := serve(t, s, req); w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong token, got %d", w.Code)
	}
}

func TestAuthLoginViaLink(t *testing.T) {
	s := testServer(t)
	w := serve(t, s, httptest.NewRequest("GET", "/login?token="+testToken, nil))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
		t.Fatalf("expected redirect to /, got %d %q", w.Code, w.Header().Get("Location"))
	}
	c := sessionFrom(t, w)
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Errorf("session cookie must be HttpOnly and SameSite=Strict: %+v", c)
	}
	if strings.Contains(c.Value, testToken) {
		t.Error("session cookie must not contain the token")
	}

	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(c)
	if w := serve(t, s, req); w.Code != http.StatusOK {
		t.Fatalf("expected 200 with session cookie, got %d", w.Code)
	}
}

func TestAuthLoginViaForm(t *testing.T) {
	s := testServer(t)

	post := func(token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/login", strings.NewReader(url.Values{"token": {token}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "http://127.0.0.1:8080")
		return serve(t, s, req)
	}

	if w := post("nope"); w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad token, got %d", w.Code)
	}
	sessionFrom(t, post(testToken))
}

func TestAuthForgedCookieRejected(t *testing.T) {
	s := testServer(t)
	req := httptest.NewRequest("GET", "/api/v1/stats", nil)
	req.AddCookie(&http.Cookie{Name: s.auth.cookie, Value: testToken})
	if w := serve(t, s, req); w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestAuthCrossOriginPostBlocked(t *testing.T) {
	s := testServer(t)
	c := loginCookie(t, s)
	done := make(chan api.Verdict, 1)
	go func() {
		v, _ := s.approvalQ.Submit(t.Context(), "tools/call", "rm", "ask-rm", "needs approval", nil)
		done <- v
	}()
	deadline := time.Now().Add(2 * time.Second)
	for len(s.approvalQ.Pending()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("request never reached the queue")
		}
		time.Sleep(5 * time.Millisecond)
	}
	id := s.approvalQ.Pending()[0].ID

	for name, hdr := range map[string][2]string{
		"origin":         {"Origin", "http://evil.example"},
		"sec-fetch-site": {"Sec-Fetch-Site", "cross-site"},
	} {
		req := httptest.NewRequest("POST", "/approval/"+id+"/approve", nil)
		req.AddCookie(c)
		req.Header.Set(hdr[0], hdr[1])
		if w := serve(t, s, req); w.Code != http.StatusForbidden {
			t.Errorf("%s: expected 403, got %d", name, w.Code)
		}
	}
	if len(s.approvalQ.Pending()) != 1 {
		t.Fatal("cross-origin request must not approve anything")
	}

	req := httptest.NewRequest("POST", "/approval/"+id+"/approve", nil)
	req.AddCookie(c)
	req.Header.Set("Origin", "http://127.0.0.1:8080")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if w := serve(t, s, req); w.Code != http.StatusSeeOther {
		t.Fatalf("same-origin approve: expected 303, got %d", w.Code)
	}
	select {
	case v := <-done:
		if v != api.VerdictAllow {
			t.Fatalf("expected allow after approval, got %s", v)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("same-origin approve should resolve the request")
	}
}

func TestAuthCrossOriginLoginBlocked(t *testing.T) {
	// Login CSRF: a hostile page must not log the browser in either.
	s := testServer(t)
	req := httptest.NewRequest("POST", "/login", strings.NewReader("token="+testToken))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://evil.example")
	if w := serve(t, s, req); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", w.Code)
	}
}

func TestAuthDNSRebindingBlocked(t *testing.T) {
	s := testServer(t)
	req := httptest.NewRequest("GET", "/api/v1/stats", nil)
	req.Host = "evil.example:8080"
	req.Header.Set("Authorization", "Bearer "+testToken)
	if w := serve(t, s, req); w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback Host, got %d", w.Code)
	}

	for _, host := range []string{"localhost:8080", "127.0.0.1:8080", "[::1]:8080"} {
		req := httptest.NewRequest("GET", "/api/v1/stats", nil)
		req.Host = host
		req.Header.Set("Authorization", "Bearer "+testToken)
		if w := serve(t, s, req); w.Code != http.StatusOK {
			t.Errorf("Host %s: expected 200, got %d", host, w.Code)
		}
	}
}

func TestAuthLogout(t *testing.T) {
	s := testServer(t)
	req := httptest.NewRequest("POST", "/logout", nil)
	req.AddCookie(loginCookie(t, s))
	req.Header.Set("Origin", "http://127.0.0.1:8080")
	w := serve(t, s, req)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect, got %d", w.Code)
	}
	for _, c := range w.Result().Cookies() {
		if strings.HasPrefix(c.Name, "agentguard_") && c.MaxAge < 0 {
			return
		}
	}
	t.Fatal("logout should clear the session cookie")
}

func TestAuthSecurityHeaders(t *testing.T) {
	s := testServer(t)
	w := serve(t, s, httptest.NewRequest("GET", "/login", nil))
	if w.Header().Get("X-Frame-Options") != "DENY" {
		t.Error("missing X-Frame-Options: DENY")
	}
	if w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Error("missing Referrer-Policy: no-referrer")
	}
}

func TestListenAndServeRequiresToken(t *testing.T) {
	s := testServer(t)
	s.auth = newAuth("", "127.0.0.1:0")
	if err := s.ListenAndServe(t.Context()); err == nil {
		t.Fatal("expected an error without a token")
	}
}

func TestIsLoopbackListen(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:8080": true,
		"localhost:8080": true,
		"[::1]:8080":     true,
		":8080":          false,
		"0.0.0.0:8080":   false,
		"10.0.0.5:8080":  false,
	} {
		if got := isLoopbackListen(addr); got != want {
			t.Errorf("isLoopbackListen(%q) = %v, want %v", addr, got, want)
		}
	}
}
