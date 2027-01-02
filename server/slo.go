package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"

	oidc "github.com/coreos/go-oidc/v3/oidc"
	"github.com/mattermost/mattermost/server/public/model"
)

const (
	// KVUserSessionsPrefix stores active Mattermost session IDs for a user to support SLO.
	KVUserSessionsPrefix = "authentik_sessions_"

	// KVSIDPrefix maps an OIDC session ID (sid) to Mattermost session IDs.
	KVSIDPrefix = "authentik_sid_"

	backChannelLogoutEvent = "http://schemas.openid.net/event/backchannel-logout"
	maxTrackedSessions     = 20
	maxKVRetries           = 5
)

type trackedSession struct {
	SessionID string `json:"session_id"`
	SID       string `json:"sid,omitempty"`
	ExpiresAt int64  `json:"expires_at"`
}

// trackUserSession records a Mattermost session ID in the KV store for Single Logout revocation.
func (p *Plugin) trackUserSession(userID, sessionID, sid string, expiresAt int64) {
	if p.API == nil || userID == "" || sessionID == "" {
		return
	}

	now := model.GetMillis()
	kvKey := KVUserSessionsPrefix + userID

	var evictedSessions []trackedSession
	wroteUserSessions := false
	ttl := max((expiresAt-now)/1000, 60)

	for attempt := 0; attempt < maxKVRetries; attempt++ {
		prev, appErr := p.API.KVGet(kvKey)
		if appErr != nil {
			p.API.LogWarn("Failed to read tracked SSO sessions", "user_id", userID, "error", appErr.Error())
			break
		}
		if len(prev) == 0 {
			prev = nil
		}

		var sessions []trackedSession
		if prev != nil {
			_ = json.Unmarshal(prev, &sessions)
		}

		active := make([]trackedSession, 0, len(sessions)+1)
		for _, s := range sessions {
			if s.ExpiresAt > now && s.SessionID != sessionID {
				active = append(active, s)
			}
		}
		active = append(active, trackedSession{
			SessionID: sessionID,
			SID:       sid,
			ExpiresAt: expiresAt,
		})

		var evicted []trackedSession
		for len(active) > maxTrackedSessions {
			evicted = append(evicted, active[0])
			active = active[1:]
		}

		maxExpiresAt := expiresAt
		for _, s := range active {
			if s.ExpiresAt > maxExpiresAt {
				maxExpiresAt = s.ExpiresAt
			}
		}
		ttl = max((maxExpiresAt-now)/1000, 60)

		encoded, err := json.Marshal(active)
		if err != nil {
			break
		}

		ok, setErr := p.API.KVSetWithOptions(kvKey, encoded, model.PluginKVSetOptions{
			Atomic:          true,
			OldValue:        prev,
			ExpireInSeconds: ttl,
		})
		if setErr != nil {
			p.API.LogWarn("Failed to write tracked SSO sessions", "user_id", userID, "error", setErr.Error())
			break
		}
		if ok {
			evictedSessions = evicted
			wroteUserSessions = true
			break
		}
		if attempt == maxKVRetries-1 {
			p.API.LogWarn("Exhausted retries updating tracked SSO sessions", "user_id", userID)
		}
	}

	if wroteUserSessions {
		for _, evicted := range evictedSessions {
			if err := p.API.RevokeSession(evicted.SessionID); err != nil {
				p.API.LogWarn("Failed to revoke evicted oldest SSO session", "session_id", evicted.SessionID, "error", err.Error())
			}
			if evicted.SID != "" {
				p.removeSessionFromSID(evicted.SID, evicted.SessionID)
			}
		}
	}

	if sid != "" {
		sidKey := KVSIDPrefix + sid
		for attempt := 0; attempt < maxKVRetries; attempt++ {
			prev, appErr := p.API.KVGet(sidKey)
			if appErr != nil {
				p.API.LogWarn("Failed to read OIDC sid session mapping", "sid", sid, "error", appErr.Error())
				break
			}
			if len(prev) == 0 {
				prev = nil
			}

			var sidSessions []string
			if prev != nil {
				if json.Unmarshal(prev, &sidSessions) != nil {
					sidSessions = []string{string(prev)}
				}
			}
			found := false
			for _, id := range sidSessions {
				if id == sessionID {
					found = true
					break
				}
			}
			if found {
				break
			}
			sidSessions = append(sidSessions, sessionID)

			encoded, err := json.Marshal(sidSessions)
			if err != nil {
				break
			}
			ok, setErr := p.API.KVSetWithOptions(sidKey, encoded, model.PluginKVSetOptions{
				Atomic:          true,
				OldValue:        prev,
				ExpireInSeconds: ttl,
			})
			if setErr != nil {
				p.API.LogWarn("Failed to write OIDC sid session mapping", "sid", sid, "error", setErr.Error())
				break
			}
			if ok {
				break
			}
			if attempt == maxKVRetries-1 {
				p.API.LogWarn("Exhausted retries updating OIDC sid session mapping", "sid", sid)
			}
		}
	}
}

func (p *Plugin) sessionTTLSeconds() int64 {
	if p.API != nil {
		if cfg := p.API.GetConfig(); cfg != nil && cfg.ServiceSettings.SessionLengthWebInHours != nil && *cfg.ServiceSettings.SessionLengthWebInHours > 0 {
			return int64(*cfg.ServiceSettings.SessionLengthWebInHours) * 3600
		}
	}
	return 720 * 3600 // default 30 days matching Mattermost SessionLengthWebInHours
}

func (p *Plugin) tryRevokeSession(sessionID string) error {
	if err := p.API.RevokeSession(sessionID); err != nil {
		// If the session is already gone, treat it as revoked; otherwise return error so caller retains for retry.
		if _, getErr := p.API.GetSession(sessionID); getErr == nil {
			return err
		}
	}
	return nil
}

func (p *Plugin) revokeUserSessions(userID string) (int, error) {
	if p.API == nil || userID == "" {
		return 0, nil
	}

	kvKey := KVUserSessionsPrefix + userID
	now := model.GetMillis()
	revoked := 0
	revokedIDs := make(map[string]bool)
	failedIDs := make(map[string]bool)
	var firstErr error

	for attempt := 0; attempt < maxKVRetries; attempt++ {
		prev, appErr := p.API.KVGet(kvKey)
		if appErr != nil || len(prev) == 0 {
			return revoked, firstErr
		}

		var sessions []trackedSession
		if err := json.Unmarshal(prev, &sessions); err != nil {
			return revoked, firstErr
		}

		var remaining []trackedSession
		for _, s := range sessions {
			if s.ExpiresAt <= now || revokedIDs[s.SessionID] {
				continue
			}
			if failedIDs[s.SessionID] {
				remaining = append(remaining, s)
				continue
			}
			if err := p.tryRevokeSession(s.SessionID); err != nil {
				p.API.LogWarn("Failed to revoke Mattermost session during SLO", "session_id", s.SessionID, "error", err.Error())
				failedIDs[s.SessionID] = true
				remaining = append(remaining, s)
				if firstErr == nil {
					firstErr = fmt.Errorf("failed to revoke session %s: %s", s.SessionID, err.Error())
				}
				continue
			}
			revokedIDs[s.SessionID] = true
			revoked++
			if s.SID != "" {
				p.removeSessionFromSID(s.SID, s.SessionID)
			}
		}

		if len(remaining) > 0 {
			maxExpiresAt := now
			for _, s := range remaining {
				if s.ExpiresAt > maxExpiresAt {
					maxExpiresAt = s.ExpiresAt
				}
			}
			encoded, err := json.Marshal(remaining)
			if err != nil {
				return revoked, firstErr
			}
			ok, setErr := p.API.KVSetWithOptions(kvKey, encoded, model.PluginKVSetOptions{
				Atomic:          true,
				OldValue:        prev,
				ExpireInSeconds: max((maxExpiresAt-now)/1000, 60),
			})
			if setErr != nil {
				p.API.LogWarn("Failed to update remaining SSO sessions", "user_id", userID, "error", setErr.Error())
				return revoked, firstErr
			}
			if ok {
				return revoked, firstErr
			}
			if attempt == maxKVRetries-1 {
				p.API.LogWarn("Exhausted retries updating remaining SSO sessions", "user_id", userID)
			}
			continue
		}

		deleted, delErr := p.API.KVCompareAndDelete(kvKey, prev)
		if delErr != nil {
			p.API.LogWarn("Failed to delete empty SSO sessions key", "user_id", userID, "error", delErr.Error())
			return revoked, firstErr
		}
		if deleted {
			return revoked, firstErr
		}
		if attempt == maxKVRetries-1 {
			p.API.LogWarn("Exhausted retries deleting empty SSO sessions key", "user_id", userID)
		}
	}

	return revoked, firstErr
}

func (p *Plugin) removeSessionFromSID(sid, sessionID string) {
	if p.API == nil || sid == "" || sessionID == "" {
		return
	}
	sidKey := KVSIDPrefix + sid
	for attempt := 0; attempt < maxKVRetries; attempt++ {
		prev, appErr := p.API.KVGet(sidKey)
		if appErr != nil || len(prev) == 0 {
			return
		}
		var sessionIDs []string
		if err := json.Unmarshal(prev, &sessionIDs); err != nil {
			if string(prev) == sessionID {
				deleted, delErr := p.API.KVCompareAndDelete(sidKey, prev)
				if delErr != nil || deleted {
					return
				}
				continue
			}
			return
		}
		remaining := make([]string, 0, len(sessionIDs))
		for _, id := range sessionIDs {
			if id != "" && id != sessionID {
				remaining = append(remaining, id)
			}
		}
		if len(remaining) == 0 {
			deleted, delErr := p.API.KVCompareAndDelete(sidKey, prev)
			if delErr != nil || deleted {
				return
			}
			continue
		}
		if len(remaining) == len(sessionIDs) {
			return
		}
		encoded, err := json.Marshal(remaining)
		if err != nil {
			return
		}
		ok, setErr := p.API.KVSetWithOptions(sidKey, encoded, model.PluginKVSetOptions{
			Atomic:          true,
			OldValue:        prev,
			ExpireInSeconds: p.sessionTTLSeconds(),
		})
		if setErr != nil || ok {
			return
		}
	}
	p.API.LogWarn("Exhausted retries removing session from OIDC sid mapping", "sid", sid, "session_id", sessionID)
}

func (p *Plugin) revokeSessionBySID(sid string) (bool, error) {
	if p.API == nil || sid == "" {
		return false, nil
	}

	kvKey := KVSIDPrefix + sid
	found := false
	revokedIDs := make(map[string]bool)
	failedIDs := make(map[string]bool)
	var firstErr error

	for attempt := 0; attempt < maxKVRetries; attempt++ {
		prev, appErr := p.API.KVGet(kvKey)
		if appErr != nil || len(prev) == 0 {
			return found, firstErr
		}
		found = true

		var sessionIDs []string
		if err := json.Unmarshal(prev, &sessionIDs); err != nil {
			sessionIDs = []string{string(prev)}
		}

		var remaining []string
		for _, sessionID := range sessionIDs {
			if sessionID == "" || revokedIDs[sessionID] {
				continue
			}
			if failedIDs[sessionID] {
				remaining = append(remaining, sessionID)
				continue
			}
			if err := p.tryRevokeSession(sessionID); err != nil {
				p.API.LogWarn("Failed to revoke Mattermost session by OIDC sid", "sid", sid, "session_id", sessionID, "error", err.Error())
				failedIDs[sessionID] = true
				remaining = append(remaining, sessionID)
				if firstErr == nil {
					firstErr = fmt.Errorf("failed to revoke session %s: %s", sessionID, err.Error())
				}
				continue
			}
			revokedIDs[sessionID] = true
		}

		if len(remaining) > 0 {
			encoded, err := json.Marshal(remaining)
			if err != nil {
				return true, firstErr
			}
			ok, setErr := p.API.KVSetWithOptions(kvKey, encoded, model.PluginKVSetOptions{
				Atomic:          true,
				OldValue:        prev,
				ExpireInSeconds: p.sessionTTLSeconds(),
			})
			if setErr != nil {
				p.API.LogWarn("Failed to update remaining sessions for OIDC sid", "sid", sid, "error", setErr.Error())
				return true, firstErr
			}
			if ok {
				return true, firstErr
			}
			if attempt == maxKVRetries-1 {
				p.API.LogWarn("Exhausted retries updating remaining sessions for OIDC sid", "sid", sid)
			}
			continue
		}

		deleted, delErr := p.API.KVCompareAndDelete(kvKey, prev)
		if delErr != nil {
			p.API.LogWarn("Failed to delete empty OIDC sid mapping", "sid", sid, "error", delErr.Error())
			return true, firstErr
		}
		if deleted {
			return true, firstErr
		}
		if attempt == maxKVRetries-1 {
			p.API.LogWarn("Exhausted retries deleting empty OIDC sid mapping", "sid", sid)
		}
	}

	return found, firstErr
}

// safeRedirect guards http.Redirect against a nil Header map returned by
// Mattermost's plugin RPC ResponseWriter if the underlying stream drops.
func safeRedirect(w http.ResponseWriter, r *http.Request, target string, status int) {
	if w.Header() == nil {
		return
	}
	http.Redirect(w, r, target, status)
}

// handleOAuth2Logout handles RP-initiated Single Logout, revoking local tracked sessions
// and redirecting to Authentik's end_session_endpoint when EnableSLO is active.
func (p *Plugin) handleOAuth2Logout(w http.ResponseWriter, r *http.Request) {
	// Fetch the RPC header map before revoking the caller's session so the
	// Plugin.Header RPC completes while the request stream is still active.
	_ = w.Header()

	config := p.getConfiguration()
	siteURL := p.getSiteURL()
	fallbackRedirect := siteURL + "/login?no_sso=1"

	if userID := r.Header.Get("Mattermost-User-Id"); userID != "" {
		_, _ = p.revokeUserSessions(userID)
	}

	if !config.Enable || !config.EnableSLO {
		safeRedirect(w, r, fallbackRedirect, http.StatusFound)
		return
	}

	p.retryOIDCProvider()
	endSession := p.getEndSessionEndpoint()
	if endSession == "" {
		safeRedirect(w, r, fallbackRedirect, http.StatusFound)
		return
	}

	u, err := url.Parse(endSession)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		safeRedirect(w, r, fallbackRedirect, http.StatusFound)
		return
	}

	q := u.Query()
	if config.ClientID != "" {
		q.Set("client_id", config.ClientID)
	}
	if siteURL != "" {
		q.Set("post_logout_redirect_uri", fallbackRedirect)
	}
	u.RawQuery = q.Encode()

	safeRedirect(w, r, u.String(), http.StatusFound)
}

// handleBackChannelLogout implements OpenID Connect Back-Channel Logout 1.0 (POST /oauth2/backchannel-logout).
func (p *Plugin) handleBackChannelLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")

	config := p.getConfiguration()
	if !config.Enable || !config.EnableSLO {
		http.Error(w, "Single Logout is disabled", http.StatusBadRequest)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form payload", http.StatusBadRequest)
		return
	}

	rawLogoutToken := r.PostFormValue("logout_token")
	if rawLogoutToken == "" {
		http.Error(w, "Missing logout_token", http.StatusBadRequest)
		return
	}

	p.retryOIDCProvider()
	verifier := p.getOIDCVerifier()
	if verifier == nil {
		http.Error(w, "OIDC verifier not initialized", http.StatusServiceUnavailable)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	ctx = oidc.ClientContext(ctx, p.getHTTPClient(config))

	idToken, err := verifier.Verify(ctx, rawLogoutToken)
	if err != nil {
		p.API.LogWarn("Invalid back-channel logout_token", "error", err.Error())
		http.Error(w, "Invalid logout_token", http.StatusBadRequest)
		return
	}

	var claims struct {
		Subject string                 `json:"sub"`
		SID     string                 `json:"sid"`
		Nonce   string                 `json:"nonce"`
		Events  map[string]interface{} `json:"events"`
	}
	if err := idToken.Claims(&claims); err != nil {
		http.Error(w, "Failed to parse logout_token claims", http.StatusBadRequest)
		return
	}

	// OIDC Back-Channel Logout 1.0 Section 2.4: nonce MUST NOT be present; events MUST contain backchannel-logout.
	if claims.Nonce != "" {
		http.Error(w, "logout_token must not contain nonce", http.StatusBadRequest)
		return
	}
	if _, ok := claims.Events[backChannelLogoutEvent]; !ok {
		http.Error(w, "Missing backchannel-logout event claim", http.StatusBadRequest)
		return
	}
	if claims.Subject == "" && claims.SID == "" {
		http.Error(w, "logout_token must contain sub or sid", http.StatusBadRequest)
		return
	}

	var revokeErr error
	revokedBySID := false
	if claims.SID != "" {
		revokedBySID, revokeErr = p.revokeSessionBySID(claims.SID)
	}
	if !revokedBySID && claims.Subject != "" {
		if userIDBytes, appErr := p.API.KVGet(KVUserPrefix + claims.Subject); appErr == nil && len(userIDBytes) > 0 {
			_, revokeErr = p.revokeUserSessions(string(userIDBytes))
		}
	}
	if revokeErr != nil {
		http.Error(w, "Failed to revoke all sessions", http.StatusServiceUnavailable)
		return
	}

	p.API.LogInfo("Processed OIDC back-channel logout", "sub", claims.Subject, "sid", claims.SID)
	w.WriteHeader(http.StatusOK)
}
