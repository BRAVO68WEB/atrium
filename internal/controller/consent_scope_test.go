package controller

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/golang-jwt/jwt/v5"

	root "github.com/bravo68web/atrium"
	"github.com/bravo68web/atrium/internal/config"
	"github.com/bravo68web/atrium/internal/database"
	"github.com/bravo68web/atrium/internal/handlers/oauth"
	"github.com/bravo68web/atrium/internal/models"
	"github.com/bravo68web/atrium/internal/oidc"
	"github.com/bravo68web/atrium/internal/queue"
	"github.com/bravo68web/atrium/internal/repository"
	"github.com/bravo68web/atrium/internal/service"
	"github.com/bravo68web/atrium/pkg/passhash"
)

const consentRedirect = "http://localhost/cb"

func TestConsentScopeSelection(t *testing.T) {
	env := newConsentEnv(t)

	page := env.get(t, "/consent?"+consentQuery("cli-checked", "s-checked"))
	if !strings.Contains(page.body, "Provide agent access to Token Vault") || !uncheckedOptional(page.body) {
		t.Fatalf("checkbox %s", page.body)
	}
	if !strings.Contains(page.body, "Sign you in") || strings.Contains(page.body, `name="optional_scope" value="openid"`) {
		t.Fatalf("baseline rendered as a choice %s", page.body)
	}

	checked := env.approve(t, "cli-checked", "s-checked", []string{"token_vault"})
	assertScope(t, checked, true, true)
	env.refreshKeepsClaim(t, "cli-checked", checked.refresh)

	smaller := env.authorize(t, "cli-checked", "openid", "s-smaller")
	assertScope(t, smaller, false, false)

	unchecked := env.approve(t, "cli-open", "s-open", nil)
	assertScope(t, unchecked, false, true)
	if !scopeHas(unchecked.scope, "openid") {
		t.Fatalf("baseline missing %q", unchecked.scope)
	}
	env.refreshKeepsClaim(t, "cli-open", unchecked.refresh)

	tampered := env.approve(t, "cli-tamper", "s-tamper", []string{"admin", "token_vault"})
	assertScope(t, tampered, true, true)
	if scopeHas(tampered.scope, "admin") || claimHas(t, tampered.access, "admin") {
		t.Fatalf("tampered scope issued %q", tampered.scope)
	}
	saved, err := env.consents.Get(env.userID, "cli-tamper")
	if err != nil || scopeListHas(saved.Scopes, "admin") || !scopeListHas(saved.Scopes, service.ScopeConsentClaim) {
		t.Fatalf("stored grant %v err=%v", saved, err)
	}

	denied := env.postConsent(t, "cli-deny", "s-deny", "deny", nil)
	if denied.code != http.StatusFound || !strings.Contains(denied.location, "error=access_denied") {
		t.Fatalf("deny %d %s", denied.code, denied.location)
	}
	if _, err := env.consents.Get(env.userID, "cli-deny"); err == nil {
		t.Fatal("deny stored a grant")
	}

	devicePage := env.get(t, "/device?user_code=OPEN-CODE")
	if !uncheckedOptional(devicePage.body) {
		t.Fatalf("device checkbox %s", devicePage.body)
	}
	deviceOff := env.device(t, "OPEN-CODE", "dev-open", nil)
	assertScope(t, deviceOff, false, true)
	deviceOn := env.device(t, "VAULT-CODE", "dev-on", []string{"token_vault"})
	assertScope(t, deviceOn, true, true)

	deviceDeny := env.postDevice(t, "DENY-CODE", "deny", nil)
	if deviceDeny.code != http.StatusOK || !strings.Contains(deviceDeny.body, "Request denied") {
		t.Fatalf("device deny %d %s", deviceDeny.code, deviceDeny.body)
	}
	rejected := env.token(t, url.Values{
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code": {"dev-deny"},
		"client_id":   {"cli-device"},
	})
	if rejected.code != http.StatusBadRequest || !strings.Contains(rejected.body, "access_denied") {
		t.Fatalf("denied device token %d %s", rejected.code, rejected.body)
	}
}

type issuedToken struct {
	access  string
	refresh string
	scope   string
}

type consentEnv struct {
	ts       *httptest.Server
	client   *http.Client
	consents *repository.ConsentRepository
	devices  *repository.DeviceCodeRepository
	userID   string
}

func newConsentEnv(t *testing.T) *consentEnv {
	t.Helper()
	db, err := database.New(filepath.Join(t.TempDir(), "consent.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Security.AccessTokenFormat = "jwt"
	cfg.Security.Issuer = "https://issuer.example"
	cfg.Security.MFA.Required = false
	userRepo := repository.NewUserRepository(db)
	totpSvc := service.NewTOTPService(userRepo, &cfg.Security.MFA)
	users := service.NewUserService(userRepo, totpSvc, &cfg.Security, passhash.Bcrypt(0))
	sessions := service.NewSessionService(repository.NewSessionRepository(db), cfg.Security.SessionLifetime)
	clients := repository.NewClientRepository(db)
	consents := repository.NewConsentRepository(db)
	devices := repository.NewDeviceCodeRepository(db)
	tokens := repository.NewTokenRepository(db)
	oidcH, err := oidc.NewHandler(db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	oauthH := oauth.NewHandler(clients, userRepo, tokens, repository.NewAuthCodeRepository(db), devices, nil, nil, consents, nil, nil, nil, cfg, queue.NewMemoryQueue(16), oidcH, users, sessions, nil, nil)
	oauthH.SetAccess(service.NewAccessService(repository.NewRoleRepository(db), nil, nil, nil))
	web, err := NewWebController(users, totpSvc, nil, cfg, root.TemplateFS, oauthH)
	if err != nil {
		t.Fatal(err)
	}
	oauthH.SetTemplates(web.Templates())
	user, err := users.CreateUser("ada", "Correct-horse-1", "ada@example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, id := range []string{"cli-checked", "cli-open", "cli-tamper", "cli-deny", "cli-device"} {
		grants := []string{"authorization_code", "refresh_token"}
		if id == "cli-device" {
			grants = append(grants, "urn:ietf:params:oauth:grant-type:device_code")
		}
		if err := clients.Create(&models.Client{
			ID: id, Name: "Agent", RedirectURIs: []string{consentRedirect},
			GrantTypes: grants, Scopes: []string{"openid", "token_vault"},
			TokenEndpointAuthMethod: "none", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, dc := range []*models.DeviceCode{
		{DeviceCode: "dev-open", UserCode: "OPEN-CODE", ClientID: "cli-device", Scopes: []string{"openid", "token_vault"}, Status: "pending", ExpiresAt: now.Add(time.Hour), Interval: 5},
		{DeviceCode: "dev-on", UserCode: "VAULT-CODE", ClientID: "cli-device", Scopes: []string{"openid", "token_vault"}, Status: "pending", ExpiresAt: now.Add(time.Hour), Interval: 5},
		{DeviceCode: "dev-deny", UserCode: "DENY-CODE", ClientID: "cli-device", Scopes: []string{"openid", "token_vault"}, Status: "pending", ExpiresAt: now.Add(time.Hour), Interval: 5},
	} {
		if err := devices.Save(dc); err != nil {
			t.Fatal(err)
		}
	}

	mux := chi.NewRouter()
	mux.Get("/consent", web.HandleConsentPage)
	mux.Post("/consent", web.HandleConsent)
	mux.Get("/oauth/authorize", oauthH.HandleAuthorize)
	mux.Post("/oauth/token", oauthH.HandleToken)
	mux.Get("/device", oauthH.HandleDeviceVerification)
	mux.Post("/device", oauthH.HandleDeviceVerification)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	httpClient := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	sign := httptest.NewRecorder()
	oauthH.SetSessionRequest(sign, httptest.NewRequest(http.MethodGet, ts.URL+"/", nil), user.ID, user.Username, true)
	base, _ := url.Parse(ts.URL)
	jar.SetCookies(base, sign.Result().Cookies())
	return &consentEnv{ts: ts, client: httpClient, consents: consents, devices: devices, userID: user.ID}
}

func (e *consentEnv) approve(t *testing.T, clientID, state string, optional []string) issuedToken {
	t.Helper()
	resp := e.postConsent(t, clientID, state, "approve", optional)
	if resp.code != http.StatusFound {
		t.Fatalf("approve %s %d %s", clientID, resp.code, resp.body)
	}
	return e.followCode(t, clientID, resp.location)
}

func (e *consentEnv) authorize(t *testing.T, clientID, scope, state string) issuedToken {
	t.Helper()
	q := url.Values{
		"client_id": {clientID}, "redirect_uri": {consentRedirect},
		"response_type": {"code"}, "scope": {scope}, "state": {state},
	}
	resp := e.get(t, "/oauth/authorize?"+q.Encode())
	if resp.code != http.StatusFound {
		t.Fatalf("authorize %d %s", resp.code, resp.body)
	}
	return e.followCode(t, clientID, resp.location)
}

func (e *consentEnv) followCode(t *testing.T, clientID, location string) issuedToken {
	t.Helper()
	if strings.HasPrefix(location, "/") {
		next := e.get(t, location)
		if next.code != http.StatusFound {
			t.Fatalf("authorize %d %s", next.code, next.body)
		}
		location = next.location
	}
	parsed, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	code := parsed.Query().Get("code")
	if code == "" {
		t.Fatalf("missing code %s", location)
	}
	tok := e.token(t, url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {consentRedirect},
		"client_id":    {clientID},
	})
	return decodeIssued(t, tok)
}

func (e *consentEnv) device(t *testing.T, userCode, deviceCode string, optional []string) issuedToken {
	t.Helper()
	resp := e.postDevice(t, userCode, "approve", optional)
	if resp.code != http.StatusOK || !strings.Contains(resp.body, "Device authorized") {
		t.Fatalf("device approve %d %s", resp.code, resp.body)
	}
	tok := e.token(t, url.Values{
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code": {deviceCode},
		"client_id":   {"cli-device"},
	})
	return decodeIssued(t, tok)
}

func (e *consentEnv) refreshKeepsClaim(t *testing.T, clientID, refresh string) {
	t.Helper()
	tok := decodeIssued(t, e.token(t, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refresh},
		"client_id":     {clientID},
	}))
	before := claimString(t, tok.access, service.ScopeConsentClaim)
	if before != service.ScopeConsentValue {
		t.Fatalf("refresh claim %q", before)
	}
}

func (e *consentEnv) postConsent(t *testing.T, clientID, state, action string, optional []string) pageResult {
	t.Helper()
	page := e.get(t, "/consent?"+consentQuery(clientID, state))
	form := url.Values{
		"csrf_token":    {csrfToken(t, page.body)},
		"client_id":     {clientID},
		"redirect_uri":  {consentRedirect},
		"response_type": {"code"},
		"scope":         {"openid token_vault"},
		"state":         {state},
		"action":        {action},
	}
	for _, scope := range optional {
		form.Add("optional_scope", scope)
	}
	return e.post(t, "/consent", form)
}

func (e *consentEnv) postDevice(t *testing.T, userCode, action string, optional []string) pageResult {
	t.Helper()
	page := e.get(t, "/device?user_code="+url.QueryEscape(userCode))
	form := url.Values{
		"csrf_token": {csrfToken(t, page.body)},
		"user_code":  {userCode},
		"action":     {action},
	}
	for _, scope := range optional {
		form.Add("optional_scope", scope)
	}
	return e.post(t, "/device", form)
}

func (e *consentEnv) token(t *testing.T, form url.Values) pageResult {
	t.Helper()
	return e.post(t, "/oauth/token", form)
}

func (e *consentEnv) get(t *testing.T, raw string) pageResult {
	t.Helper()
	resp, err := e.client.Get(e.ts.URL + raw)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return pageResult{code: resp.StatusCode, body: string(body), location: resp.Header.Get("Location")}
}

func (e *consentEnv) post(t *testing.T, raw string, form url.Values) pageResult {
	t.Helper()
	resp, err := e.client.PostForm(e.ts.URL+raw, form)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return pageResult{code: resp.StatusCode, body: string(body), location: resp.Header.Get("Location")}
}

type pageResult struct {
	code     int
	body     string
	location string
}

func consentQuery(clientID, state string) string {
	q := url.Values{
		"client_id": {clientID}, "redirect_uri": {consentRedirect},
		"response_type": {"code"}, "scope": {"openid token_vault"}, "state": {state},
	}
	return q.Encode()
}

func decodeIssued(t *testing.T, resp pageResult) issuedToken {
	t.Helper()
	if resp.code != http.StatusOK {
		t.Fatalf("token %d %s", resp.code, resp.body)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(resp.body), &payload); err != nil {
		t.Fatal(err)
	}
	access, _ := payload["access_token"].(string)
	refresh, _ := payload["refresh_token"].(string)
	scope, _ := payload["scope"].(string)
	if access == "" {
		t.Fatalf("no access token %s", resp.body)
	}
	return issuedToken{access: access, refresh: refresh, scope: scope}
}

func assertScope(t *testing.T, tok issuedToken, vault bool, consented bool) {
	t.Helper()
	if scopeHas(tok.scope, service.ScopeConsentClaim) {
		t.Fatalf("public scope includes marker %q", tok.scope)
	}
	if scopeHas(tok.scope, service.TokenVaultScope) != vault || claimHas(t, tok.access, service.TokenVaultScope) != vault {
		t.Fatalf("token_vault present=%v scope %q claim %q", vault, tok.scope, claimString(t, tok.access, "scope"))
	}
	got := claimString(t, tok.access, service.ScopeConsentClaim)
	if consented && got != service.ScopeConsentValue {
		t.Fatalf("consent claim %q", got)
	}
	if !consented && got != "" {
		t.Fatalf("unexpected consent claim %q", got)
	}
}

func claimHas(t *testing.T, access, scope string) bool {
	t.Helper()
	return scopeHas(claimString(t, access, "scope"), scope)
}

func claimString(t *testing.T, access, name string) string {
	t.Helper()
	parser := jwt.NewParser(jwt.WithoutClaimsValidation())
	parsed, _, err := parser.ParseUnverified(access, jwt.MapClaims{})
	if err != nil {
		t.Fatal(err)
	}
	claims := parsed.Claims.(jwt.MapClaims)
	value, _ := claims[name].(string)
	return value
}

func uncheckedOptional(body string) bool {
	return strings.Contains(body, `name="optional_scope" value="token_vault">`)
}

func scopeHas(scope, want string) bool {
	for _, part := range strings.Fields(scope) {
		if part == want {
			return true
		}
	}
	return false
}

func scopeListHas(scopes []string, want string) bool {
	for _, scope := range scopes {
		if scope == want {
			return true
		}
	}
	return false
}
