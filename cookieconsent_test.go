package cookieconsent_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/kitze/laravel-go-cookie-consent"
)

func newTestApp(t testing.TB, envVars map[string]string, opts laravel.Options) *laravel.App {
	t.Helper()
	vars := map[string]string{
		"APP_ENV":              "testing",
		"APP_DEBUG":            "true",
		"APP_KEY":              crypt.GenerateKey(crypt.AES256CBC),
		"APP_URL":              "http://localhost",
		"CACHE_STORE":          "memory",
		"SESSION_DRIVER":       "memory",
		"QUEUE_CONNECTION":     "sync",
		"OTEL_SDK_DISABLED":    "true",
		"BROADCAST_CONNECTION": "discard",
		"FEATURE_STORE":        "memory",
		"MAIL_MAILER":          "log",
	}
	for k, v := range envVars {
		vars[k] = v
	}
	env := config.NewEnv(vars)
	opts.Env = env
	opts.Config = config.FromEnv(env)
	app, err := laravel.New(opts)
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })
	return app
}

func TestSignedConsentCookieRoundTripAndTamperRejection(t *testing.T) {
	t.Parallel()

	payload := cookieconsent.StoredConsent{V: "2026-01", A: true, M: false, P: true, TS: 1_750_000_000}
	signed, err := cookieconsent.EncodeCookie(payload, "my-secret")
	if err != nil {
		t.Fatalf("EncodeCookie: %v", err)
	}
	decoded, ok := cookieconsent.DecodeCookie(signed, "my-secret")
	if !ok || decoded != payload {
		t.Fatalf("DecodeCookie got (%+v, %v), want %+v", decoded, ok, payload)
	}
	if _, ok := cookieconsent.DecodeCookie(signed+"a", "my-secret"); ok {
		t.Fatal("tampered signature must fail")
	}
	if _, ok := cookieconsent.DecodeCookie(signed, "wrong-secret"); ok {
		t.Fatal("wrong secret must fail")
	}
}

func TestGeoModeFailClosedAndGPCHonoring(t *testing.T) {
	t.Parallel()

	cfg := cookieconsent.DefaultConfig()
	cfg.GeoMode = string(cookieconsent.GeoEUOnly)
	svc, err := cookieconsent.NewService(cfg)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// Missing CF-IPCountry fails closed -> banner required, necessary only.
	rMissing := web.NewRequest(httptest.NewRequest(http.MethodGet, "/", nil))
	st := svc.Evaluate(rMissing)
	if !st.BannerRequired || st.AllowsAnalytics() || st.AllowsMarketing() || !st.Allows(cookieconsent.CategoryNecessary) {
		t.Fatalf("missing country header must fail closed: %+v", st)
	}

	// Tor/Unknown "XX"/"T1" fails closed.
	httpTor := httptest.NewRequest(http.MethodGet, "/", nil)
	httpTor.Header.Set("CF-IPCountry", "T1")
	if st := svc.Evaluate(web.NewRequest(httpTor)); !st.BannerRequired || st.AllowsAnalytics() {
		t.Fatalf("T1 country must fail closed: %+v", st)
	}

	// EU visitor ("DE") requires explicit opt-in.
	httpDE := httptest.NewRequest(http.MethodGet, "/", nil)
	httpDE.Header.Set("CF-IPCountry", "de")
	if st := svc.Evaluate(web.NewRequest(httpDE)); !st.BannerRequired || st.AllowsAnalytics() || st.Country != "DE" {
		t.Fatalf("DE visitor must require opt-in: %+v", st)
	}

	// Non-EU visitor ("US") has no banner and defaults to allowed...
	httpUS := httptest.NewRequest(http.MethodGet, "/", nil)
	httpUS.Header.Set("CF-IPCountry", "US")
	if st := svc.Evaluate(web.NewRequest(httpUS)); st.BannerRequired || !st.AllowsAnalytics() || !st.AllowsMarketing() {
		t.Fatalf("US visitor in eu_only should allow: %+v", st)
	}

	// ...UNLESS Sec-GPC: 1 is set, which denies tracking even outside EU!
	httpUSGPC := httptest.NewRequest(http.MethodGet, "/", nil)
	httpUSGPC.Header.Set("CF-IPCountry", "US")
	httpUSGPC.Header.Set("Sec-GPC", "1")
	if st := svc.Evaluate(web.NewRequest(httpUSGPC)); !st.GPCActive || st.AllowsAnalytics() || st.AllowsMarketing() {
		t.Fatalf("Sec-GPC: 1 must deny analytics/marketing in non-EU: %+v", st)
	}
}

func TestLaravelConsentLifecycleMiddlewareEventsAndVersionBump(t *testing.T) {
	t.Parallel()

	var eventsMu sync.Mutex
	var events []cookieconsent.ConsentUpdated

	now := time.Unix(1_760_000_000, 0)
	pkg := cookieconsent.New(func(cfg *cookieconsent.Config) {
		cfg.Now = func() time.Time { return now }
	})

	app := newTestApp(t, map[string]string{
		"COOKIE_CONSENT_POLICY_VERSION": "2026-01",
	}, laravel.Options{
		Packages: []laravel.Package{pkg},
		Listeners: []laravel.Listener{
			laravel.Listen(func(_ context.Context, ev cookieconsent.ConsentUpdated) error {
				eventsMu.Lock()
				events = append(events, ev)
				eventsMu.Unlock()
				return nil
			}),
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Get("/check", func(r *web.Request) *web.Response {
					consent := cookieconsent.ConsentFromContext(r)
					return web.JSON(map[string]any{
						"decided":        consent.Decided,
						"bannerRequired": consent.BannerRequired,
						"analytics":      consent.AllowsAnalytics(),
						"marketing":      consent.AllowsMarketing(),
						"necessary":      consent.Allows(cookieconsent.CategoryNecessary),
					})
				})
			},
		},
	})

	srv := httptest.NewServer(app)
	defer srv.Close()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{
		Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. Undecided visitor: cookieless-until-opt-in (no cookie_consent set!), analytics/marketing false.
	resp1, err := client.Get(srv.URL + "/check")
	if err != nil {
		t.Fatalf("GET /check: %v", err)
	}
	var st1 map[string]any
	_ = json.NewDecoder(resp1.Body).Decode(&st1)
	resp1.Body.Close()

	for _, c := range resp1.Cookies() {
		if c.Name == cookieconsent.DefaultCookieName {
			t.Fatalf("undecided GET must NOT set consent cookie: %+v", c)
		}
	}
	if st1["decided"] != false || st1["bannerRequired"] != true || st1["analytics"] != false || st1["marketing"] != false || st1["necessary"] != true {
		t.Fatalf("unexpected undecided state: %v", st1)
	}

	// 2. POST /consent with invalid preset returns 422.
	badReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/consent", bytes.NewBufferString(`{"preset":"bogus"}`))
	badReq.Header.Set("Content-Type", "application/json")
	badReq.Header.Set("Accept", "application/json")
	badReq.Header.Set("Sec-Fetch-Site", "same-origin")
	badResp, err := client.Do(badReq)
	if err != nil {
		t.Fatalf("POST invalid preset: %v", err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("invalid preset status=%d, want 422", badResp.StatusCode)
	}

	// 3. POST /consent opting into analytics only (marketing false) sets signed+encrypted cookie and dispatches event.
	optReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/consent", bytes.NewBufferString(`{"analytics":true,"marketing":false,"preferences":true}`))
	optReq.Header.Set("Content-Type", "application/json")
	optReq.Header.Set("Accept", "application/json")
	optReq.Header.Set("Sec-Fetch-Site", "same-origin")
	optResp, err := client.Do(optReq)
	if err != nil {
		t.Fatalf("POST /consent: %v", err)
	}
	var saved cookieconsent.ConsentState
	_ = json.NewDecoder(optResp.Body).Decode(&saved)
	optResp.Body.Close()

	if optResp.StatusCode != http.StatusOK || !saved.Decided || saved.BannerRequired || !saved.AllowsAnalytics() || saved.AllowsMarketing() || !saved.AllowsPreferences() {
		t.Fatalf("unexpected POST /consent response: status=%d state=%+v", optResp.StatusCode, saved)
	}

	// 4. Subsequent GET /check sees decided=true, analytics=true, marketing=false in Context!
	resp2, err := client.Get(srv.URL + "/check")
	if err != nil {
		t.Fatalf("GET /check after opt-in: %v", err)
	}
	var st2 map[string]any
	_ = json.NewDecoder(resp2.Body).Decode(&st2)
	resp2.Body.Close()
	if st2["decided"] != true || st2["bannerRequired"] != false || st2["analytics"] != true || st2["marketing"] != false {
		t.Fatalf("middleware did not reflect saved consent: %v", st2)
	}

	// 5. GET /consent returns current resolved ConsentState.
	showResp, err := client.Get(srv.URL + "/consent")
	if err != nil {
		t.Fatalf("GET /consent: %v", err)
	}
	var shown cookieconsent.ConsentState
	_ = json.NewDecoder(showResp.Body).Decode(&shown)
	showResp.Body.Close()
	if !shown.Decided || !shown.AllowsAnalytics() || shown.DecidedAt == nil || *shown.DecidedAt != now.Unix() {
		t.Fatalf("unexpected GET /consent state: %+v", shown)
	}

	// 6. DELETE /consent clears cookie and reverts to undecided.
	delReq, _ := http.NewRequest(http.MethodDelete, srv.URL+"/consent", nil)
	delReq.Header.Set("Accept", "application/json")
	delReq.Header.Set("Sec-Fetch-Site", "same-origin")
	delResp, err := client.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE /consent: %v", err)
	}
	delResp.Body.Close()
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE /consent status=%d, want 200", delResp.StatusCode)
	}

	resp3, err := client.Get(srv.URL + "/check")
	if err != nil {
		t.Fatalf("GET /check after DELETE: %v", err)
	}
	var st3 map[string]any
	_ = json.NewDecoder(resp3.Body).Decode(&st3)
	resp3.Body.Close()
	if st3["decided"] != false || st3["bannerRequired"] != true || st3["analytics"] != false {
		t.Fatalf("consent should reset after DELETE: %v", st3)
	}

	eventsMu.Lock()
	defer eventsMu.Unlock()
	if len(events) != 2 || !events[0].Decided || !events[0].Categories.Analytics || events[1].Decided {
		t.Fatalf("expected 2 ConsentUpdated events (save + clear), got %+v", events)
	}
}

func TestSecurityAuditRegressions(t *testing.T) {
	t.Parallel()

	// 1. GeoNever honors explicit opt-out cookie instead of silently reverting to defaults.
	cfgNever := cookieconsent.DefaultConfig()
	cfgNever.GeoMode = string(cookieconsent.GeoNever)
	cfgNever.DefaultAnalytics = true
	cfgNever.DefaultMarketing = true
	cfgNever.SigningSecret = "test-secret"
	svcNever, err := cookieconsent.NewService(cfgNever)
	if err != nil {
		t.Fatalf("NewService(GeoNever): %v", err)
	}
	// Undecided visitor gets configured defaults without banner.
	stUndecided := svcNever.Evaluate(web.NewRequest(httptest.NewRequest(http.MethodGet, "/", nil)))
	if stUndecided.Decided || stUndecided.BannerRequired || !stUndecided.AllowsMarketing() {
		t.Fatalf("GeoNever undecided state = %+v, want defaults allowed", stUndecided)
	}
	// Explicit reject_all cookie is honored on subsequent Evaluate.
	rejectCookie, err := svcNever.BuildCookie(nil, cookieconsent.NecessaryOnly(), 1_760_000_000)
	if err != nil {
		t.Fatalf("BuildCookie: %v", err)
	}
	reqRejected := httptest.NewRequest(http.MethodGet, "/", nil)
	reqRejected.AddCookie(rejectCookie)
	stRejected := svcNever.Evaluate(web.NewRequest(reqRejected))
	if !stRejected.Decided || stRejected.AllowsAnalytics() || stRejected.AllowsMarketing() {
		t.Fatalf("GeoNever explicit rejection must be honored: %+v", stRejected)
	}

	// 2. RemovalCookie preserves Secure/HttpOnly/SameSite including __Secure- and __Host- prefixes.
	cfgPrefixed := cookieconsent.DefaultConfig()
	cfgPrefixed.CookieName = "__Secure-consent"
	svcPrefixed, err := cookieconsent.NewService(cfgPrefixed)
	if err != nil {
		t.Fatalf("NewService(prefixed): %v", err)
	}
	rem := svcPrefixed.RemovalCookie()
	if !rem.Secure || !rem.HttpOnly || rem.SameSite != http.SameSiteLaxMode || rem.Path != "/" {
		t.Fatalf("prefixed RemovalCookie missing security flags: %+v", rem)
	}
	secTrue := true
	cfgSec := cookieconsent.DefaultConfig()
	cfgSec.CookieSecure = &secTrue
	svcSec, err := cookieconsent.NewService(cfgSec)
	if err != nil {
		t.Fatalf("NewService(CookieSecure): %v", err)
	}
	if !svcSec.RemovalCookie().Secure {
		t.Fatalf("RemovalCookie must honor CookieSecure=true")
	}

	// 3. Oversized payload rejected before allocating large decoded buffer.
	if _, ok := cookieconsent.DecodeCookie(strings.Repeat("A", 100_000), ""); ok {
		t.Fatalf("oversized unsigned cookie must be rejected")
	}
	if _, ok := cookieconsent.DecodeCookie(strings.Repeat("A", 100_000)+".sig", "secret"); ok {
		t.Fatalf("oversized signed cookie must be rejected")
	}

	// 4. Nil request / nil body guards do not panic.
	_ = svcNever.Evaluate(nil)
	nilBodyReq := httptest.NewRequest(http.MethodPost, "/consent", nil)
	nilBodyReq.Body = nil
	if resp := svcNever.Update(web.NewRequest(nilBodyReq)); resp.Status != http.StatusUnprocessableEntity {
		t.Fatalf("nil-body Update status = %d, want 422", resp.Status)
	}

	// 5. GeoEUOnly fails closed on unknown/reserved 2-letter codes (ZZ, EU, UK, QQ).
	cfgEU := cookieconsent.DefaultConfig()
	cfgEU.GeoMode = string(cookieconsent.GeoEUOnly)
	svcEU, err := cookieconsent.NewService(cfgEU)
	if err != nil {
		t.Fatalf("NewService(eu_only): %v", err)
	}
	for _, code := range []string{"ZZ", "EU", "UK", "QQ", "XX", "T1"} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("CF-IPCountry", code)
		st := svcEU.Evaluate(web.NewRequest(req))
		if !st.BannerRequired || st.AllowsAnalytics() || st.AllowsMarketing() {
			t.Fatalf("country code %q must fail closed in eu_only mode: %+v", code, st)
		}
	}
	// Assigned non-EU country codes still pass without banner.
	for _, code := range []string{"US", "JP", "XK"} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("CF-IPCountry", code)
		st := svcEU.Evaluate(web.NewRequest(req))
		if st.BannerRequired || !st.AllowsAnalytics() {
			t.Fatalf("assigned non-EU country %q should allow in eu_only mode: %+v", code, st)
		}
	}
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func TestUpdateValidationBodyLimitAndEventErrors(t *testing.T) {
	t.Parallel()

	var listenerErr atomic.Value
	var dispatched atomic.Int32

	app := newTestApp(t, map[string]string{
		"COOKIE_CONSENT_POLICY_VERSION": "2026-01",
	}, laravel.Options{
		Packages: []laravel.Package{cookieconsent.New()},
		Listeners: []laravel.Listener{
			laravel.Listen(func(_ context.Context, _ cookieconsent.ConsentUpdated) error {
				dispatched.Add(1)
				if v := listenerErr.Load(); v != nil {
					if err, ok := v.(error); ok && err != nil {
						return err
					}
				}
				return nil
			}),
		},
	})

	srv := httptest.NewServer(app)
	defer srv.Close()

	postJSON := func(body string) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/consent", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST /consent: %v", err)
		}
		return resp
	}

	// 1. Missing consent choices (null, {}, unrecognized fields) must return 422 with no event or cookie.
	for _, body := range []string{`null`, `{}`, `{"unknown":true}`} {
		resp := postJSON(body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("body %s: status=%d, want 422", body, resp.StatusCode)
		}
		for _, c := range resp.Cookies() {
			if c.Name == cookieconsent.DefaultCookieName {
				t.Fatalf("body %s must not set consent cookie", body)
			}
		}
	}
	if dispatched.Load() != 0 {
		t.Fatalf("expected 0 events for rejected payloads, got %d", dispatched.Load())
	}

	// 2. Explicit {"analytics":false} is accepted as a valid decision.
	respFalse := postJSON(`{"analytics":false}`)
	var stateFalse cookieconsent.ConsentState
	_ = json.NewDecoder(respFalse.Body).Decode(&stateFalse)
	respFalse.Body.Close()
	if respFalse.StatusCode != http.StatusOK || !stateFalse.Decided || stateFalse.AllowsAnalytics() || !stateFalse.Allows(cookieconsent.CategoryNecessary) {
		t.Fatalf("explicit false failed: status=%d state=%+v", respFalse.StatusCode, stateFalse)
	}
	if dispatched.Load() != 1 {
		t.Fatalf("expected 1 event after explicit false, got %d", dispatched.Load())
	}

	// 3. Body size boundary: exact 8192 bytes succeeds, 8193 bytes returns 413 without event or cookie.
	prefix := `{"analytics":true}`
	exact8192 := prefix + strings.Repeat(" ", 8192-len(prefix))
	resp8192 := postJSON(exact8192)
	resp8192.Body.Close()
	if resp8192.StatusCode != http.StatusOK {
		t.Fatalf("exact 8192 bytes: status=%d, want 200", resp8192.StatusCode)
	}

	over8193 := prefix + strings.Repeat(" ", 8193-len(prefix))
	resp8193 := postJSON(over8193)
	resp8193.Body.Close()
	if resp8193.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("8193 bytes: status=%d, want 413", resp8193.StatusCode)
	}
	for _, c := range resp8193.Cookies() {
		if c.Name == cookieconsent.DefaultCookieName {
			t.Fatalf("oversized body must not set consent cookie")
		}
	}

	// Non-EOF read error returns 422 cleanly.
	svc, err := cookieconsent.NewService(cookieconsent.DefaultConfig())
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	errReq := httptest.NewRequest(http.MethodPost, "/consent", io.NopCloser(errReader{err: errors.New("boom")}))
	if resp := svc.Update(web.NewRequest(errReq)); resp.Status != http.StatusUnprocessableEntity {
		t.Fatalf("read error status=%d, want 422", resp.Status)
	}

	// 4. Listener errors propagate on both POST and DELETE without setting/clearing cookie.
	sentinel := errors.New("audit store unavailable")
	listenerErr.Store(sentinel)

	failPost := postJSON(`{"preset":"accept_all"}`)
	failPost.Body.Close()
	if failPost.StatusCode != http.StatusInternalServerError {
		t.Fatalf("POST with failing listener status=%d, want 500", failPost.StatusCode)
	}
	for _, c := range failPost.Cookies() {
		if c.Name == cookieconsent.DefaultCookieName {
			t.Fatalf("failed POST must not set consent cookie")
		}
	}

	delReq, _ := http.NewRequest(http.MethodDelete, srv.URL+"/consent", nil)
	delReq.Header.Set("Accept", "application/json")
	delReq.Header.Set("Sec-Fetch-Site", "same-origin")
	failDel, err := http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE /consent: %v", err)
	}
	failDel.Body.Close()
	if failDel.StatusCode != http.StatusInternalServerError {
		t.Fatalf("DELETE with failing listener status=%d, want 500", failDel.StatusCode)
	}
	for _, c := range failDel.Cookies() {
		if c.Name == cookieconsent.DefaultCookieName {
			t.Fatalf("failed DELETE must not emit removal cookie")
		}
	}
}

func TestConfigPointerIsolationDisabledEndpointsContextFallbackAndPolicyVersionBump(t *testing.T) {
	t.Parallel()

	// 1. Config.CookieSecure pointer isolation across init, Config(), and concurrent goroutines.
	sec := true
	cfg := cookieconsent.DefaultConfig()
	cfg.CookieSecure = &sec
	svc, err := cookieconsent.NewService(cfg)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	sec = false // Mutating caller's original bool must not affect service.
	if snap := svc.Config(); snap.CookieSecure == nil || !*snap.CookieSecure {
		t.Fatalf("caller mutation leaked into Service config: %+v", snap.CookieSecure)
	}
	snap1 := svc.Config()
	*snap1.CookieSecure = false // Mutating returned snapshot must not affect service.
	if snap2 := svc.Config(); snap2.CookieSecure == nil || !*snap2.CookieSecure {
		t.Fatalf("snapshot mutation leaked into Service config: %+v", snap2.CookieSecure)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				s := svc.Config()
				if s.CookieSecure == nil || !*s.CookieSecure {
					t.Errorf("unexpected CookieSecure in concurrent read")
				}
				*s.CookieSecure = false
				_, _ = svc.BuildCookie(nil, cookieconsent.NecessaryOnly(), 1_760_000_000)
			}
		}()
	}
	wg.Wait()

	// 2. Disabled service returns 404 on GET, POST, and DELETE /consent.
	var disabledEvents atomic.Int32
	disabledApp := newTestApp(t, map[string]string{
		"COOKIE_CONSENT_ENABLED": "false",
	}, laravel.Options{
		Packages: []laravel.Package{cookieconsent.New()},
		Listeners: []laravel.Listener{
			laravel.Listen(func(_ context.Context, _ cookieconsent.ConsentUpdated) error {
				disabledEvents.Add(1)
				return nil
			}),
		},
	})
	disabledSrv := httptest.NewServer(disabledApp)
	defer disabledSrv.Close()

	for _, tc := range []struct {
		method string
		body   string
	}{
		{http.MethodGet, ""},
		{http.MethodPost, `{"preset":"accept_all"}`},
		{http.MethodDelete, ""},
	} {
		req, _ := http.NewRequest(tc.method, disabledSrv.URL+"/consent", strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s /consent: %v", tc.method, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("disabled %s /consent status=%d, want 404", tc.method, resp.StatusCode)
		}
	}
	if disabledEvents.Load() != 0 {
		t.Fatalf("disabled service dispatched %d events", disabledEvents.Load())
	}

	// 3. StateFromContext returns consistent fail-closed fallback when absent.
	st, ok := cookieconsent.StateFromContext(context.Background())
	if ok || st.Decided || !st.BannerRequired || st.Categories != cookieconsent.NecessaryOnly() || !st.Allows(cookieconsent.CategoryNecessary) || st.AllowsAnalytics() {
		t.Fatalf("unexpected StateFromContext fallback: (%+v, %v)", st, ok)
	}

	// 4. Policy version bump invalidates prior consent cookie while original service still accepts it.
	cfgV1 := cookieconsent.DefaultConfig()
	cfgV1.PolicyVersion = "2026-01"
	cfgV1.SigningSecret = "shared-secret"
	svcV1, err := cookieconsent.NewService(cfgV1)
	if err != nil {
		t.Fatalf("NewService v1: %v", err)
	}

	cfgV2 := cfgV1
	cfgV2.PolicyVersion = "2026-06"
	svcV2, err := cookieconsent.NewService(cfgV2)
	if err != nil {
		t.Fatalf("NewService v2: %v", err)
	}

	cV1, err := svcV1.BuildCookie(nil, cookieconsent.AcceptAll(), 1_760_000_000)
	if err != nil {
		t.Fatalf("BuildCookie v1: %v", err)
	}

	reqV1 := httptest.NewRequest(http.MethodGet, "/", nil)
	reqV1.AddCookie(cV1)
	evalV1 := svcV1.Evaluate(web.NewRequest(reqV1))
	if !evalV1.Decided || evalV1.BannerRequired || !evalV1.AllowsAnalytics() || evalV1.PolicyVersion != "2026-01" {
		t.Fatalf("v1 should recognize its own cookie: %+v", evalV1)
	}

	reqV2 := httptest.NewRequest(http.MethodGet, "/", nil)
	reqV2.AddCookie(cV1)
	evalV2 := svcV2.Evaluate(web.NewRequest(reqV2))
	if evalV2.Decided || !evalV2.BannerRequired || evalV2.DecidedAt != nil || evalV2.Categories != cookieconsent.NecessaryOnly() || evalV2.PolicyVersion != "2026-06" {
		t.Fatalf("v2 should invalidate v1 cookie: %+v", evalV2)
	}
}
