package cookieconsent_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"sync"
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
