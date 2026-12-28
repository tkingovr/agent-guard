package dashboard

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// TokenEnv is the environment variable that sets the dashboard token.
const TokenEnv = "AGENTGUARD_DASHBOARD_TOKEN"

// auth protects the dashboard. Every request needs either the token as a
// bearer header (scripts, SDKs) or a session cookie set by /login (browsers).
//
// On top of the token it blocks the two ways a hostile web page could reach a
// local dashboard:
//   - DNS rebinding: when the dashboard listens on loopback, the Host header
//     must be a loopback name, so evil.example resolved to 127.0.0.1 is
//     refused.
//   - Cross-site requests: state-changing requests carrying a cookie must come
//     from the dashboard's own origin. The cookie is also SameSite=Strict.
type auth struct {
	token        string
	sessionValue string // HMAC of a fixed label under the token; never the token itself
	cookie       string
	loopbackOnly bool
}

func newAuth(token, listenAddr string) *auth {
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write([]byte("agentguard-dashboard-session-v1"))
	session := hex.EncodeToString(mac.Sum(nil))
	return &auth{
		token:        token,
		sessionValue: session,
		// Browsers share cookies between ports, so two dashboards on one
		// machine need different names.
		cookie:       "agentguard_" + session[:8],
		loopbackOnly: isLoopbackListen(listenAddr),
	}
}

// GenerateToken returns a random 256-bit token, hex encoded.
func GenerateToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (a *auth) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)

		if a.loopbackOnly && !isLoopbackHost(r.Host) {
			http.Error(w, "forbidden: unexpected Host header", http.StatusForbidden)
			return
		}

		if r.URL.Path == "/login" {
			a.handleLogin(w, r)
			return
		}

		// The login page needs its stylesheet. Assets hold no user data.
		if strings.HasPrefix(r.URL.Path, "/assets/") && isSafeMethod(r.Method) {
			next.ServeHTTP(w, r)
			return
		}

		if a.validBearer(r) {
			// Bearer requests can't be forged by a browser on another
			// site, so they need no origin check.
			next.ServeHTTP(w, r)
			return
		}

		if !a.validCookie(r) {
			if wantsHTML(r) {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}
			w.Header().Set("WWW-Authenticate", `Bearer realm="agentguard"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		if !isSafeMethod(r.Method) && !sameOrigin(r) {
			http.Error(w, "forbidden: cross-origin request", http.StatusForbidden)
			return
		}

		if r.URL.Path == "/logout" && r.Method == http.MethodPost {
			http.SetCookie(w, &http.Cookie{Name: a.cookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (a *auth) handleLogin(w http.ResponseWriter, r *http.Request) {
	var supplied string
	switch r.Method {
	case http.MethodGet:
		// The link printed at startup carries the token in the query, as
		// Jupyter does. Redirect at once so it doesn't sit in the address bar.
		supplied = r.URL.Query().Get("token")
		if supplied == "" {
			render(w, "login", map[string]string{}, http.StatusOK)
			return
		}
	case http.MethodPost:
		if !sameOrigin(r) {
			http.Error(w, "forbidden: cross-origin request", http.StatusForbidden)
			return
		}
		supplied = r.PostFormValue("token")
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if !a.tokenMatches(supplied) {
		render(w, "login", map[string]string{"Error": "That token is not valid."}, http.StatusUnauthorized)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     a.cookie,
		Value:    a.sessionValue,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   r.TLS != nil,
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *auth) tokenMatches(s string) bool {
	return s != "" && subtle.ConstantTimeCompare([]byte(s), []byte(a.token)) == 1
}

func (a *auth) validBearer(r *http.Request) bool {
	h := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(h) <= len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return false
	}
	return a.tokenMatches(strings.TrimSpace(h[len(prefix):]))
}

func (a *auth) validCookie(r *http.Request) bool {
	c, err := r.Cookie(a.cookie)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(c.Value), []byte(a.sessionValue)) == 1
}

func setSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("X-Frame-Options", "DENY") // the approve button must not be clickjackable
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer") // keep /login?token=... out of Referer headers
	h.Set("Cache-Control", "no-store")
}

func isSafeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// sameOrigin reports whether a browser request came from the dashboard's own
// origin. Browsers send Origin on every POST; Sec-Fetch-Site is checked too
// where present. A request with neither header is not from a modern browser
// page and is allowed (it still needed a valid cookie or token).
func sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

func wantsHTML(r *http.Request) bool {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		return false
	}
	return r.Method == http.MethodGet && strings.Contains(r.Header.Get("Accept"), "text/html")
}

func isLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if host == "" {
		return false // ":8080" listens on every interface
	}
	return isLoopbackName(host)
}

func isLoopbackHost(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
	}
	return isLoopbackName(strings.Trim(host, "[]"))
}

func isLoopbackName(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
