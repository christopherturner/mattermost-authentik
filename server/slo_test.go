package main

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mattermost/mattermost/server/public/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestHandleOAuth2Logout(t *testing.T) {
	t.Run("redirects to end_session_endpoint and revokes tracked sessions when EnableSLO is true", func(t *testing.T) {
		p, api := setupTestPluginWithAPI()
		p.setConfiguration(&Configuration{
			Enable:    true,
			EnableSLO: true,
			ClientID:  "cid",
		})
		p.endSessionEndpoint = "https://auth.example.com/application/o/mattermost/end-session/"

		sessionsData, _ := json.Marshal([]trackedSession{
			{SessionID: "sess-1", SID: "sid-1", ExpiresAt: model.GetMillis() + 60000},
		})
		api.On("KVGet", KVUserSessionsPrefix+"user-1").Return(sessionsData, nil)
		api.On("RevokeSession", "sess-1").Return(nil)
		api.On("KVGet", KVSIDPrefix+"sid-1").Return([]byte(`["sess-1"]`), nil)
		api.On("KVCompareAndDelete", KVSIDPrefix+"sid-1", []byte(`["sess-1"]`)).Return(true, nil)
		api.On("KVCompareAndDelete", KVUserSessionsPrefix+"user-1", sessionsData).Return(true, nil)

		req := httptest.NewRequest(http.MethodGet, "/oauth2/logout", nil)
		req.Header.Set("Mattermost-User-Id", "user-1")
		w := httptest.NewRecorder()
		p.router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusFound, w.Code)
		loc, err := url.Parse(w.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "auth.example.com", loc.Host)
		assert.Equal(t, "cid", loc.Query().Get("client_id"))
		assert.Equal(t, "http://mattermost.example.com/login?no_sso=1", loc.Query().Get("post_logout_redirect_uri"))
		api.AssertCalled(t, "RevokeSession", "sess-1")
	})

	t.Run("falls back to login?no_sso=1 when EnableSLO is false", func(t *testing.T) {
		p, _ := setupTestPluginWithAPI()
		p.setConfiguration(&Configuration{
			Enable:    true,
			EnableSLO: false,
		})
		p.endSessionEndpoint = "https://auth.example.com/end-session/"

		req := httptest.NewRequest(http.MethodGet, "/oauth2/logout", nil)
		w := httptest.NewRecorder()
		p.router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusFound, w.Code)
		assert.Equal(t, "http://mattermost.example.com/login?no_sso=1", w.Header().Get("Location"))
	})

	t.Run("does not panic when ResponseWriter.Header returns nil", func(t *testing.T) {
		p, _ := setupTestPluginWithAPI()
		p.setConfiguration(&Configuration{
			Enable:    true,
			EnableSLO: true,
			ClientID:  "cid",
		})
		p.endSessionEndpoint = "https://auth.example.com/end-session/"

		req := httptest.NewRequest(http.MethodGet, "/oauth2/logout", nil)
		w := &nilHeaderResponseWriter{}
		assert.NotPanics(t, func() {
			p.router.ServeHTTP(w, req)
		})
		assert.False(t, w.wroteHeader)
	})
}

type nilHeaderResponseWriter struct {
	wroteHeader bool
}

func (w *nilHeaderResponseWriter) Header() http.Header        { return nil }
func (w *nilHeaderResponseWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w *nilHeaderResponseWriter) WriteHeader(int)             { w.wroteHeader = true }

func TestHandleBackChannelLogout(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	srv, _ := setupMockOIDCServer(t, priv, func(nonce string) map[string]interface{} { return nil })
	defer srv.Close()

	newConfiguredPlugin := func() (*Plugin, *mock.Mock) {
		p, api := setupTestPluginWithAPI()
		api.On("LogInfo", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Maybe()
		api.On("LogWarn", mock.Anything, mock.Anything, mock.Anything).Maybe()
		cfg := &Configuration{
			Enable:          true,
			EnableSLO:       true,
			AuthentikURL:    srv.URL,
			ApplicationSlug: "mattermost",
			ClientID:        "cid",
			ClientSecret:    "csec",
			Scope:           "openid profile email groups",
		}
		p.setConfiguration(cfg)
		require.NoError(t, p.initOIDCProvider(cfg))
		return p, &api.Mock
	}

	t.Run("rejects logout_token containing nonce", func(t *testing.T) {
		p, _ := newConfiguredPlugin()
		tok := signTestIDToken(t, priv, map[string]interface{}{
			"iss":    srv.URL + "/application/o/mattermost",
			"sub":    "sub-123",
			"aud":    "cid",
			"exp":    time.Now().Add(time.Hour).Unix(),
			"iat":    time.Now().Unix(),
			"nonce":  "forbidden-nonce",
			"events": map[string]interface{}{backChannelLogoutEvent: map[string]interface{}{}},
		})

		form := url.Values{"logout_token": {tok}}.Encode()
		req := httptest.NewRequest(http.MethodPost, "/oauth2/backchannel-logout", strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		p.router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.Contains(t, w.Body.String(), "nonce")
	})

	t.Run("rejects logout_token missing backchannel-logout event", func(t *testing.T) {
		p, _ := newConfiguredPlugin()
		tok := signTestIDToken(t, priv, map[string]interface{}{
			"iss": srv.URL + "/application/o/mattermost",
			"sub": "sub-123",
			"aud": "cid",
			"exp": time.Now().Add(time.Hour).Unix(),
			"iat": time.Now().Unix(),
		})

		form := url.Values{"logout_token": {tok}}.Encode()
		req := httptest.NewRequest(http.MethodPost, "/oauth2/backchannel-logout", strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		p.router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.Contains(t, w.Body.String(), "event")
	})

	t.Run("revokes all sessions by sid on valid logout_token", func(t *testing.T) {
		p, apiMock := newConfiguredPlugin()
		sidData, _ := json.Marshal([]string{"mm-sess-99", "mm-sess-100"})
		apiMock.On("KVGet", KVSIDPrefix+"sid-abc").Return(sidData, nil)
		apiMock.On("KVCompareAndDelete", KVSIDPrefix+"sid-abc", sidData).Return(true, nil)
		apiMock.On("RevokeSession", "mm-sess-99").Return(nil)
		apiMock.On("RevokeSession", "mm-sess-100").Return(nil)

		tok := signTestIDToken(t, priv, map[string]interface{}{
			"iss":    srv.URL + "/application/o/mattermost",
			"sub":    "sub-123",
			"sid":    "sid-abc",
			"aud":    "cid",
			"exp":    time.Now().Add(time.Hour).Unix(),
			"iat":    time.Now().Unix(),
			"events": map[string]interface{}{backChannelLogoutEvent: map[string]interface{}{}},
		})

		form := url.Values{"logout_token": {tok}}.Encode()
		req := httptest.NewRequest(http.MethodPost, "/oauth2/backchannel-logout", strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		p.router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
		apiMock.AssertCalled(t, "RevokeSession", "mm-sess-99")
		apiMock.AssertCalled(t, "RevokeSession", "mm-sess-100")
	})

	t.Run("revokes all tracked user sessions by sub when sid is absent", func(t *testing.T) {
		p, apiMock := newConfiguredPlugin()
		sessionsData, _ := json.Marshal([]trackedSession{
			{SessionID: "mm-sess-1", ExpiresAt: model.GetMillis() + 60000},
			{SessionID: "mm-sess-2", ExpiresAt: model.GetMillis() + 60000},
		})
		apiMock.On("KVGet", KVUserPrefix+"sub-123").Return([]byte("mm-user-123"), nil)
		apiMock.On("KVGet", KVUserSessionsPrefix+"mm-user-123").Return(sessionsData, nil)
		apiMock.On("RevokeSession", "mm-sess-1").Return(nil)
		apiMock.On("RevokeSession", "mm-sess-2").Return(nil)
		apiMock.On("KVCompareAndDelete", KVUserSessionsPrefix+"mm-user-123", sessionsData).Return(true, nil)

		tok := signTestIDToken(t, priv, map[string]interface{}{
			"iss":    srv.URL + "/application/o/mattermost",
			"sub":    "sub-123",
			"aud":    "cid",
			"exp":    time.Now().Add(time.Hour).Unix(),
			"iat":    time.Now().Unix(),
			"events": map[string]interface{}{backChannelLogoutEvent: map[string]interface{}{}},
		})

		form := url.Values{"logout_token": {tok}}.Encode()
		req := httptest.NewRequest(http.MethodPost, "/oauth2/backchannel-logout", strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		p.router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusOK, w.Code)
		apiMock.AssertCalled(t, "RevokeSession", "mm-sess-1")
		apiMock.AssertCalled(t, "RevokeSession", "mm-sess-2")
	})
}

func TestTrackUserSessionEvictionAndRevokeRetry(t *testing.T) {
	t.Run("evicts oldest session when exceeding maxTrackedSessions", func(t *testing.T) {
		p, api := setupTestPluginWithAPI()
		now := model.GetMillis()
		existing := make([]trackedSession, 0, maxTrackedSessions)
		for i := 0; i < maxTrackedSessions; i++ {
			sid := ""
			if i == 0 {
				sid = "sid-evicted"
			}
			existing = append(existing, trackedSession{
				SessionID: "sess-" + string(rune('a'+i)),
				SID:       sid,
				ExpiresAt: now + 60000,
			})
		}
		data, err := json.Marshal(existing)
		require.NoError(t, err)

		api.On("KVGet", KVUserSessionsPrefix+"u-evict").Return(data, nil)
		api.On("RevokeSession", "sess-a").Return(nil)
		api.On("KVSetWithOptions", KVUserSessionsPrefix+"u-evict", mock.MatchedBy(func(b []byte) bool {
			var got []trackedSession
			if err := json.Unmarshal(b, &got); err != nil {
				return false
			}
			return len(got) == maxTrackedSessions && got[0].SessionID == "sess-b" && got[len(got)-1].SessionID == "sess-new"
		}), mock.MatchedBy(func(opts model.PluginKVSetOptions) bool {
			return opts.Atomic && string(opts.OldValue) == string(data) && opts.ExpireInSeconds >= 60
		})).Return(true, nil)
		api.On("KVGet", KVSIDPrefix+"sid-evicted").Return([]byte(`["sess-a","sess-other"]`), nil)
		expectedTTL := int64(720 * 3600)
		api.On("KVSetWithOptions", KVSIDPrefix+"sid-evicted", []byte(`["sess-other"]`), model.PluginKVSetOptions{
			Atomic:          true,
			OldValue:        []byte(`["sess-a","sess-other"]`),
			ExpireInSeconds: expectedTTL,
		}).Return(true, nil)

		p.trackUserSession("u-evict", "sess-new", "", now+120000)
		api.AssertCalled(t, "RevokeSession", "sess-a")
		api.AssertCalled(t, "KVSetWithOptions", KVSIDPrefix+"sid-evicted", []byte(`["sess-other"]`), model.PluginKVSetOptions{
			Atomic:          true,
			OldValue:        []byte(`["sess-a","sess-other"]`),
			ExpireInSeconds: expectedTTL,
		})
	})

	t.Run("retries trackUserSession on CAS conflict and succeeds on second attempt", func(t *testing.T) {
		p, api := setupTestPluginWithAPI()
		now := model.GetMillis()
		firstRead, err := json.Marshal([]trackedSession{
			{SessionID: "sess-1", ExpiresAt: now + 60000},
		})
		require.NoError(t, err)
		secondRead, err := json.Marshal([]trackedSession{
			{SessionID: "sess-1", ExpiresAt: now + 60000},
			{SessionID: "sess-concurrent", ExpiresAt: now + 60000},
		})
		require.NoError(t, err)

		api.On("KVGet", KVUserSessionsPrefix+"u-cas").Return(firstRead, nil).Once()
		api.On("KVSetWithOptions", KVUserSessionsPrefix+"u-cas", mock.Anything, mock.MatchedBy(func(opts model.PluginKVSetOptions) bool {
			return opts.Atomic && string(opts.OldValue) == string(firstRead)
		})).Return(false, nil).Once()

		api.On("KVGet", KVUserSessionsPrefix+"u-cas").Return(secondRead, nil).Once()
		api.On("KVSetWithOptions", KVUserSessionsPrefix+"u-cas", mock.MatchedBy(func(b []byte) bool {
			var got []trackedSession
			if unmarshalErr := json.Unmarshal(b, &got); unmarshalErr != nil {
				return false
			}
			return len(got) == 3 && got[0].SessionID == "sess-1" && got[1].SessionID == "sess-concurrent" && got[2].SessionID == "sess-new"
		}), mock.MatchedBy(func(opts model.PluginKVSetOptions) bool {
			return opts.Atomic && string(opts.OldValue) == string(secondRead) && opts.ExpireInSeconds >= 60
		})).Return(true, nil).Once()

		p.trackUserSession("u-cas", "sess-new", "", now+120000)
		api.AssertNumberOfCalls(t, "KVGet", 2)
		api.AssertNumberOfCalls(t, "KVSetWithOptions", 2)
	})

	t.Run("does not revoke or remove evicted SID until CAS write succeeds", func(t *testing.T) {
		p, api := setupTestPluginWithAPI()
		now := model.GetMillis()
		first := make([]trackedSession, 0, maxTrackedSessions)
		for i := 0; i < maxTrackedSessions; i++ {
			sid := ""
			if i == 0 {
				sid = "sid-first"
			}
			first = append(first, trackedSession{
				SessionID: "sess-" + string(rune('a'+i)),
				SID:       sid,
				ExpiresAt: now + 60000,
			})
		}
		firstData, err := json.Marshal(first)
		require.NoError(t, err)
		secondData, err := json.Marshal(first[1:]) // concurrent logout removed sess-a
		require.NoError(t, err)

		api.On("KVGet", KVUserSessionsPrefix+"u-evict-cas").Return(firstData, nil).Once()
		api.On("KVSetWithOptions", KVUserSessionsPrefix+"u-evict-cas", mock.Anything, mock.MatchedBy(func(opts model.PluginKVSetOptions) bool {
			return opts.Atomic && string(opts.OldValue) == string(firstData)
		})).Return(false, nil).Once()

		api.On("KVGet", KVUserSessionsPrefix+"u-evict-cas").Return(secondData, nil).Once()
		api.On("KVSetWithOptions", KVUserSessionsPrefix+"u-evict-cas", mock.Anything, mock.MatchedBy(func(opts model.PluginKVSetOptions) bool {
			return opts.Atomic && string(opts.OldValue) == string(secondData)
		})).Return(true, nil).Once()

		p.trackUserSession("u-evict-cas", "sess-new", "", now+120000)
		api.AssertNotCalled(t, "RevokeSession", "sess-a")
		api.AssertNotCalled(t, "KVGet", KVSIDPrefix+"sid-first")
	})

	t.Run("retries revokeUserSessions on CAS conflict without re-revoking handled sessions", func(t *testing.T) {
		p, api := setupTestPluginWithAPI()
		now := model.GetMillis()
		firstRead, err := json.Marshal([]trackedSession{
			{SessionID: "sess-1", ExpiresAt: now + 60000},
		})
		require.NoError(t, err)
		secondRead, err := json.Marshal([]trackedSession{
			{SessionID: "sess-1", ExpiresAt: now + 60000},
			{SessionID: "sess-2", ExpiresAt: now + 60000},
		})
		require.NoError(t, err)

		api.On("KVGet", KVUserSessionsPrefix+"u-rev-cas").Return(firstRead, nil).Once()
		api.On("RevokeSession", "sess-1").Return(nil).Once()
		api.On("KVCompareAndDelete", KVUserSessionsPrefix+"u-rev-cas", firstRead).Return(false, nil).Once()

		api.On("KVGet", KVUserSessionsPrefix+"u-rev-cas").Return(secondRead, nil).Once()
		api.On("RevokeSession", "sess-2").Return(nil).Once()
		api.On("KVCompareAndDelete", KVUserSessionsPrefix+"u-rev-cas", secondRead).Return(true, nil).Once()

		revoked, revokeErr := p.revokeUserSessions("u-rev-cas")
		assert.Equal(t, 2, revoked)
		assert.NoError(t, revokeErr)
		api.AssertNumberOfCalls(t, "RevokeSession", 2)
		api.AssertCalled(t, "RevokeSession", "sess-1")
		api.AssertCalled(t, "RevokeSession", "sess-2")
	})

	t.Run("retries revokeSessionBySID on CAS conflict without re-revoking handled sessions", func(t *testing.T) {
		p, api := setupTestPluginWithAPI()
		firstRead := []byte(`["sess-1"]`)
		secondRead := []byte(`["sess-1","sess-2"]`)

		api.On("KVGet", KVSIDPrefix+"sid-cas").Return(firstRead, nil).Once()
		api.On("RevokeSession", "sess-1").Return(nil).Once()
		api.On("KVCompareAndDelete", KVSIDPrefix+"sid-cas", firstRead).Return(false, nil).Once()

		api.On("KVGet", KVSIDPrefix+"sid-cas").Return(secondRead, nil).Once()
		api.On("RevokeSession", "sess-2").Return(nil).Once()
		api.On("KVCompareAndDelete", KVSIDPrefix+"sid-cas", secondRead).Return(true, nil).Once()

		found, revokeErr := p.revokeSessionBySID("sid-cas")
		assert.True(t, found)
		assert.NoError(t, revokeErr)
		api.AssertNumberOfCalls(t, "RevokeSession", 2)
	})

	t.Run("retains active session in KV when RevokeSession fails", func(t *testing.T) {
		p, api := setupTestPluginWithAPI()
		api.On("LogWarn", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything).Maybe()
		now := model.GetMillis()
		sessionsData, err := json.Marshal([]trackedSession{
			{SessionID: "sess-stuck", ExpiresAt: now + 60000},
		})
		require.NoError(t, err)

		api.On("KVGet", KVUserSessionsPrefix+"u-retry").Return(sessionsData, nil)
		api.On("RevokeSession", "sess-stuck").Return(model.NewAppError("RevokeSession", "store_err", nil, "db down", http.StatusInternalServerError))
		api.On("GetSession", "sess-stuck").Return(&model.Session{Id: "sess-stuck"}, nil)
		api.On("KVSetWithOptions", KVUserSessionsPrefix+"u-retry", mock.MatchedBy(func(b []byte) bool {
			var got []trackedSession
			if err := json.Unmarshal(b, &got); err != nil {
				return false
			}
			return len(got) == 1 && got[0].SessionID == "sess-stuck"
		}), mock.MatchedBy(func(opts model.PluginKVSetOptions) bool {
			return opts.Atomic && string(opts.OldValue) == string(sessionsData) && opts.ExpireInSeconds >= 60
		})).Return(true, nil)

		revoked, revokeErr := p.revokeUserSessions("u-retry")
		assert.Equal(t, 0, revoked)
		assert.Error(t, revokeErr)
		api.AssertNotCalled(t, "KVCompareAndDelete", KVUserSessionsPrefix+"u-retry", mock.Anything)
	})

	t.Run("preserves other sessions sharing the same OIDC sid when revoking one user", func(t *testing.T) {
		p, api := setupTestPluginWithAPI()
		now := model.GetMillis()
		sessionsData, err := json.Marshal([]trackedSession{
			{SessionID: "sess-user-a", SID: "shared-sid", ExpiresAt: now + 60000},
		})
		require.NoError(t, err)

		api.On("KVGet", KVUserSessionsPrefix+"user-a").Return(sessionsData, nil)
		api.On("RevokeSession", "sess-user-a").Return(nil)
		api.On("KVGet", KVSIDPrefix+"shared-sid").Return([]byte(`["sess-user-a","sess-user-b"]`), nil)
		expectedTTL := int64(720 * 3600)
		api.On("KVSetWithOptions", KVSIDPrefix+"shared-sid", []byte(`["sess-user-b"]`), model.PluginKVSetOptions{
			Atomic:          true,
			OldValue:        []byte(`["sess-user-a","sess-user-b"]`),
			ExpireInSeconds: expectedTTL,
		}).Return(true, nil)
		api.On("KVCompareAndDelete", KVUserSessionsPrefix+"user-a", sessionsData).Return(true, nil)

		revoked, revokeErr := p.revokeUserSessions("user-a")
		assert.Equal(t, 1, revoked)
		assert.NoError(t, revokeErr)
		api.AssertNotCalled(t, "KVCompareAndDelete", KVSIDPrefix+"shared-sid", mock.Anything)
		api.AssertCalled(t, "KVSetWithOptions", KVSIDPrefix+"shared-sid", []byte(`["sess-user-b"]`), model.PluginKVSetOptions{
			Atomic:          true,
			OldValue:        []byte(`["sess-user-a","sess-user-b"]`),
			ExpireInSeconds: expectedTTL,
		})
	})
}
