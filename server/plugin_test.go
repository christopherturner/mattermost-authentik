package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mattermost/mattermost/server/public/model"
	"github.com/mattermost/mattermost/server/public/plugin/plugintest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestOnConfigurationChange(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	srv, _ := setupMockOIDCServer(t, priv, func(nonce string) map[string]interface{} { return nil })
	defer srv.Close()

	t.Run("enables and initializes OIDC provider on valid config", func(t *testing.T) {
		p, api := setupTestPluginWithAPI()
		api.On("LogInfo", mock.Anything).Maybe()
		api.On("LoadPluginConfiguration", mock.AnythingOfType("*main.Configuration")).Run(func(args mock.Arguments) {
			cfg := args.Get(0).(*Configuration)
			cfg.Enable = true
			cfg.AuthentikURL = srv.URL
			cfg.ApplicationSlug = "mattermost"
			cfg.ClientID = "cid"
			cfg.ClientSecret = "csec"
		}).Return(nil)

		err := p.OnConfigurationChange()
		require.NoError(t, err)
		assert.NotNil(t, p.getOIDCProvider())
		assert.NotNil(t, p.getOAuthConfig())
		assert.NotNil(t, p.getOIDCVerifier())
	})

	t.Run("clears provider state when disabled", func(t *testing.T) {
		p, api := setupTestPluginWithAPI()
		initCfg := &Configuration{
			Enable:          true,
			AuthentikURL:    srv.URL,
			ApplicationSlug: "mattermost",
			ClientID:        "cid",
			ClientSecret:    "csec",
			Scope:           "openid profile email groups",
		}
		require.NoError(t, p.initOIDCProvider(initCfg))
		p.endSessionEndpoint = "https://auth.example.com/end-session/"
		require.NotNil(t, p.getOIDCProvider())

		api.On("LoadPluginConfiguration", mock.AnythingOfType("*main.Configuration")).Run(func(args mock.Arguments) {
			cfg := args.Get(0).(*Configuration)
			cfg.Enable = false
		}).Return(nil)

		err := p.OnConfigurationChange()
		require.NoError(t, err)
		assert.Nil(t, p.getOIDCProvider())
		assert.Nil(t, p.getOAuthConfig())
		assert.Nil(t, p.getOIDCVerifier())
		assert.Empty(t, p.getEndSessionEndpoint())
	})
}

func TestServeHTTP(t *testing.T) {
	t.Run("returns 503 when router is nil", func(t *testing.T) {
		p := &Plugin{}
		req := httptest.NewRequest(http.MethodGet, "/config", nil)
		w := httptest.NewRecorder()

		p.ServeHTTP(nil, w, req)

		assert.Equal(t, http.StatusServiceUnavailable, w.Code)
		assert.Contains(t, w.Body.String(), "Plugin initializing")
	})

	t.Run("dispatches to router when configured", func(t *testing.T) {
		p, _ := setupTestPluginWithAPI()
		p.setConfiguration(&Configuration{
			Enable:     true,
			ButtonText: "SSO Login",
		})

		req := httptest.NewRequest(http.MethodGet, "/config", nil)
		w := httptest.NewRecorder()

		p.ServeHTTP(nil, w, req)

		assert.Equal(t, http.StatusOK, w.Code)
		assert.Contains(t, w.Body.String(), "SSO Login")
	})
}

func TestRenderMobileAuthComplete(t *testing.T) {
	p, _ := setupTestPluginWithAPI()

	t.Run("sets Cache-Control no-store and embeds MMAUTHTOKEN and MMCSRF", func(t *testing.T) {
		w := httptest.NewRecorder()
		p.renderMobileAuthComplete(w, "mmauth://callback", "tok-123", "csrf-456")

		assert.Equal(t, http.StatusOK, w.Code)
		assert.Contains(t, w.Header().Get("Cache-Control"), "no-store")
		assert.Contains(t, w.Header().Get("Content-Type"), "text/html")
		body := w.Body.String()
		assert.Contains(t, body, "MMAUTHTOKEN=tok-123")
		assert.Contains(t, body, "MMCSRF=csrf-456")
		assert.Contains(t, body, "mmauth://callback")
	})

	t.Run("renders error on invalid mobile redirect URL", func(t *testing.T) {
		w := httptest.NewRecorder()
		p.renderMobileAuthComplete(w, "://invalid", "tok-123", "csrf-456")

		assert.Equal(t, http.StatusUnauthorized, w.Code)
		assert.Contains(t, w.Body.String(), "Invalid mobile redirect URL")
	})
}

func TestGetHTTPClient(t *testing.T) {
	p, _ := setupTestPluginWithAPI()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test CA"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true,
		KeyUsage:     x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	client := p.getHTTPClient(&Configuration{
		CustomCert:    certPEM,
		SkipTLSVerify: true,
	})
	require.NotNil(t, client)
	transport, ok := client.Transport.(*http.Transport)
	require.True(t, ok)
	require.NotNil(t, transport.TLSClientConfig)
	assert.True(t, transport.TLSClientConfig.InsecureSkipVerify)
	assert.NotNil(t, transport.TLSClientConfig.RootCAs)
}

func TestGetEncryptionKey(t *testing.T) {
	api := &plugintest.API{}
	p := &Plugin{}
	p.SetAPI(api)

	api.On("KVGet", KVEncryptionKey).Return([]byte("persisted-kv-key"), nil).Once()

	assert.Equal(t, "persisted-kv-key", p.getEncryptionKey())
	// Second call must return cached key without hitting KV again.
	assert.Equal(t, "persisted-kv-key", p.getEncryptionKey())
	api.AssertNumberOfCalls(t, "KVGet", 1)
}

func TestGetCookieDomain(t *testing.T) {
	t.Run("returns empty string when AllowCookiesForSubdomains is disabled", func(t *testing.T) {
		api := &plugintest.API{}
		p := &Plugin{}
		p.SetAPI(api)
		api.On("GetConfig").Return(&model.Config{
			ServiceSettings: model.ServiceSettings{
				SiteURL:                   model.NewPointer("https://chat.example.com"),
				AllowCookiesForSubdomains: model.NewPointer(false),
			},
		})

		assert.Equal(t, "", p.getCookieDomain())
	})

	t.Run("returns hostname when AllowCookiesForSubdomains is enabled", func(t *testing.T) {
		api := &plugintest.API{}
		p := &Plugin{}
		p.SetAPI(api)
		api.On("GetConfig").Return(&model.Config{
			ServiceSettings: model.ServiceSettings{
				SiteURL:                   model.NewPointer("https://chat.example.com:8065/mattermost"),
				AllowCookiesForSubdomains: model.NewPointer(true),
			},
		})

		assert.Equal(t, "chat.example.com", p.getCookieDomain())
	})
}
