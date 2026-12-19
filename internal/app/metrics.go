package app

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"strings"
)

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

// metricsAuth lets Prometheus scrape /metrics with a bearer token; without
// a valid token the request falls through to the normal panel session check.
func (a *App) metricsAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want := a.state.get().MetricsTokenHash
		if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok && want != "" {
			if subtle.ConstantTimeCompare([]byte(hashToken(strings.TrimSpace(tok))), []byte(want)) == 1 {
				a.hMetrics(w, r)
				return
			}
			jsonErr(w, http.StatusUnauthorized, "bad metrics token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *App) hMetricsTokenGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]bool{"set": a.state.get().MetricsTokenHash != ""})
}

// hMetricsTokenNew creates a new token and shows it once (only its hash is kept).
func (a *App) hMetricsTokenNew(w http.ResponseWriter, r *http.Request) {
	tok := randomToken(40)
	if err := a.state.update(func(s *State) { s.MetricsTokenHash = hashToken(tok) }); err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, map[string]any{"set": true, "token": tok})
}

func (a *App) hMetricsTokenDelete(w http.ResponseWriter, r *http.Request) {
	if err := a.state.update(func(s *State) { s.MetricsTokenHash = "" }); err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"set": false})
}
