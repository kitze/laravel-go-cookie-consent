// Package cookieconsent implements a GDPR/ePrivacy cookieless-until-opt-in middleware,
// HMAC-signed and validated consent cookie reader/writer, and GET/POST/DELETE /consent endpoints
// as a reusable Laravel for Go package.
package cookieconsent

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/cookie"
	"go.laravel.com/event"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

const maxDecodedCookieBytes = 1024

type consentCtxKey struct{}

// WithConsent attaches a resolved ConsentState to ctx.
func WithConsent(ctx context.Context, state ConsentState) context.Context {
	return context.WithValue(ctx, consentCtxKey{}, state)
}

// StateFromContext returns the ConsentState attached to ctx by Middleware, or NecessaryOnly if absent.
func StateFromContext(ctx context.Context) (ConsentState, bool) {
	state, ok := ctx.Value(consentCtxKey{}).(ConsentState)
	if !ok {
		return ConsentState{
			Decided:        false,
			BannerRequired: true,
			Categories:     NecessaryOnly(),
		}, false
	}
	return state, true
}

// ConsentFromContext returns the resolved Consent attached to ctx, defaulting fail-closed to NecessaryOnly.
func ConsentFromContext(ctx context.Context) ConsentState {
	state, _ := StateFromContext(ctx)
	return state
}

// EncodeCookie serializes payload as compact URL-safe base64 JSON and, when signingSecret is non-empty,
// appends a "." + HMAC-SHA256 signature.
func EncodeCookie(payload StoredConsent, signingSecret string) (string, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	if len(raw) > maxDecodedCookieBytes {
		return "", fmt.Errorf("encoded consent payload exceeds %d bytes", maxDecodedCookieBytes)
	}
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	secret := strings.TrimSpace(signingSecret)
	if secret == "" {
		return encoded, nil
	}
	return encoded + "." + signPayload(encoded, secret), nil
}

// DecodeCookie validates the optional HMAC-SHA256 signature (in constant time) and decodes StoredConsent.
// Returns (StoredConsent{}, false) on any tamper, size violation, or malformed payload.
func DecodeCookie(raw, signingSecret string) (StoredConsent, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return StoredConsent{}, false
	}

	secret := strings.TrimSpace(signingSecret)
	encoded := trimmed
	maxEncoded := base64.RawURLEncoding.EncodedLen(maxDecodedCookieBytes)
	maxSigLen := base64.RawURLEncoding.EncodedLen(sha256.Size)
	if secret != "" {
		var sig string
		var ok bool
		encoded, sig, ok = strings.Cut(trimmed, ".")
		if !ok || encoded == "" || sig == "" || strings.Contains(sig, ".") || len(encoded) > maxEncoded || len(sig) > maxSigLen {
			return StoredConsent{}, false
		}
		expected := signPayload(encoded, secret)
		if subtle.ConstantTimeCompare([]byte(sig), []byte(expected)) != 1 {
			return StoredConsent{}, false
		}
	} else {
		if strings.Contains(trimmed, ".") || len(encoded) > maxEncoded {
			return StoredConsent{}, false
		}
	}

	decoded, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(decoded) == 0 || len(decoded) > maxDecodedCookieBytes {
		return StoredConsent{}, false
	}
	var payload StoredConsent
	if err := json.Unmarshal(decoded, &payload); err != nil {
		return StoredConsent{}, false
	}
	if strings.TrimSpace(payload.V) == "" {
		return StoredConsent{}, false
	}
	return payload, true
}

func signPayload(encoded, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte("cookieconsent:v1:"))
	_, _ = mac.Write([]byte(encoded))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// Service is the Laravel package & service evaluating cookie consent and handling /consent routes.
type Service struct {
	configure []func(*Config)

	mu    sync.RWMutex
	cfg   Config
	nowFn func() time.Time
}

// New creates a new cookieconsent Laravel package.
func New(configure ...func(*Config)) *Service {
	return &Service{configure: configure}
}

// NewService constructs a standalone cookieconsent Service without booting a Laravel application.
func NewService(cfg Config) (*Service, error) {
	s := &Service{}
	if err := s.init(cfg); err != nil {
		return nil, err
	}
	return s, nil
}

// Register installs cookieconsent into a Laravel application:
// registers *Service, appends Middleware to the web group (unless disabled), and mounts
// GET/POST/DELETE /consent in the web group (encrypted cookies + CSRF protection).
func (s *Service) Register(app *laravel.Registrar) error {
	env := app.Env()
	appCfg := app.Config()

	cfg := DefaultConfig()
	cfg.Enabled = env.Bool("COOKIE_CONSENT_ENABLED", true)
	cfg.CookieName = env.String("COOKIE_CONSENT_COOKIE_NAME", DefaultCookieName)
	cfg.PolicyVersion = env.String("COOKIE_CONSENT_POLICY_VERSION", DefaultPolicyVersion)
	cfg.MaxAgeDays = int64(env.Int("COOKIE_CONSENT_MAX_AGE_DAYS", int(DefaultMaxAgeDays)))
	cfg.GeoMode = env.String("COOKIE_CONSENT_GEO_MODE", string(GeoAlways))
	cfg.CountryHeader = env.String("COOKIE_CONSENT_COUNTRY_HEADER", DefaultCountryHeader)
	cfg.Path = env.String("COOKIE_CONSENT_PATH", DefaultConsentPath)
	cfg.HonorGPC = env.Bool("COOKIE_CONSENT_HONOR_GPC", true)
	cfg.PrivacyURL = env.String("COOKIE_CONSENT_PRIVACY_URL", DefaultPrivacyURL)
	cfg.DefaultAnalytics = env.Bool("COOKIE_CONSENT_DEFAULT_ANALYTICS", false)
	cfg.DefaultMarketing = env.Bool("COOKIE_CONSENT_DEFAULT_MARKETING", false)
	cfg.DefaultPreferences = env.Bool("COOKIE_CONSENT_DEFAULT_PREFERENCES", false)
	cfg.SigningSecret = env.String("COOKIE_CONSENT_SIGNING_SECRET", "")
	cfg.AppURL = appCfg.App.URL

	for _, fn := range s.configure {
		if fn != nil {
			fn(&cfg)
		}
	}

	if strings.TrimSpace(cfg.SigningSecret) == "" {
		cfg.SigningSecret = appCfg.App.Key
	}

	if err := s.init(cfg); err != nil {
		return err
	}

	app.Services(s)

	if cfg.RegisterMiddleware {
		app.Middleware(func(m *laravel.Middleware) {
			m.Web.Append(Middleware{Service: s})
		})
	}

	if cfg.MountRoutes {
		path, err := cfg.NormalizedPath()
		if err != nil {
			return err
		}
		app.Web(func(route *routing.Router, _ *config.Config) {
			route.Get(path, s.Show).Name("cookieconsent.show")
			route.Post(path, s.Update).Name("cookieconsent.update")
			route.Delete(path, s.Destroy).Name("cookieconsent.destroy")
		})
	}

	return nil
}

// From returns the cookieconsent Service installed in ctx's Laravel application.
func From(ctx context.Context) *Service {
	return laravel.ServicesOf[*Service](ctx)
}

func cloneConfig(cfg Config) Config {
	if cfg.CookieSecure != nil {
		v := *cfg.CookieSecure
		cfg.CookieSecure = &v
	}
	return cfg
}

func (s *Service) init(cfg Config) error {
	if _, err := cfg.NormalizedPath(); err != nil {
		return err
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	s.mu.Lock()
	s.cfg = cloneConfig(cfg)
	s.nowFn = nowFn
	s.mu.Unlock()
	return nil
}

// Config returns a copy of the active configuration.
func (s *Service) Config() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneConfig(s.cfg)
}

// Evaluate resolves the effective ConsentState for an incoming request:
//  1. Existing signed/validated consent cookie matching PolicyVersion.
//  2. Sec-GPC: 1 Global Privacy Control signal (when HonorGPC=true).
//  3. Geo targeting mode (always, eu_only fail-closed on missing/XX/T1, or never).
//
// Strictly read-only: never writes or sets cookies on undecided visits.
func (s *Service) Evaluate(r *web.Request) ConsentState {
	cfg := s.Config()
	policyVersion := cfg.NormalizedPolicyVersion()
	endpoint, err := cfg.NormalizedPath()
	if err != nil {
		endpoint = DefaultConsentPath
	}
	privacyURL := cfg.NormalizedPrivacyURL()
	gpcActive := cfg.HonorGPC && hasGPCSignal(r)
	country := extractCountry(r, cfg.NormalizedCountryHeader())

	if !cfg.Enabled {
		cats := NecessaryOnly()
		if !gpcActive {
			cats = Categories{
				Necessary:   true,
				Analytics:   cfg.DefaultAnalytics,
				Marketing:   cfg.DefaultMarketing,
				Preferences: cfg.DefaultPreferences,
			}
		}
		return ConsentState{
			Decided:        false,
			BannerRequired: false,
			GPCActive:      gpcActive,
			PolicyVersion:  policyVersion,
			Categories:     cats,
			Endpoint:       endpoint,
			PrivacyURL:     privacyURL,
			Country:        country,
		}
	}

	if r != nil {
		if rawCookie := r.CookieValue(cfg.NormalizedCookieName()); rawCookie != "" {
			if stored, ok := DecodeCookie(rawCookie, cfg.SigningSecret); ok && stored.V == policyVersion {
				ts := stored.TS
				return ConsentState{
					Decided:        true,
					BannerRequired: false,
					GPCActive:      gpcActive,
					PolicyVersion:  policyVersion,
					Categories: Categories{
						Necessary:   true,
						Analytics:   stored.A,
						Marketing:   stored.M,
						Preferences: stored.P,
					},
					DecidedAt:  &ts,
					Endpoint:   endpoint,
					PrivacyURL: privacyURL,
					Country:    country,
				}
			}
		}
	}

	if cfg.GeoModeParsed() == GeoNever {
		cats := NecessaryOnly()
		if !gpcActive {
			cats = Categories{
				Necessary:   true,
				Analytics:   cfg.DefaultAnalytics,
				Marketing:   cfg.DefaultMarketing,
				Preferences: cfg.DefaultPreferences,
			}
		}
		return ConsentState{
			Decided:        false,
			BannerRequired: false,
			GPCActive:      gpcActive,
			PolicyVersion:  policyVersion,
			Categories:     cats,
			Endpoint:       endpoint,
			PrivacyURL:     privacyURL,
			Country:        country,
		}
	}

	requiresOptIn := true
	switch cfg.GeoModeParsed() {
	case GeoAlways:
		requiresOptIn = true
	case GeoEUOnly:
		if country == "" {
			// Missing or unknown country header fails closed to requiring opt-in.
			requiresOptIn = true
		} else {
			requiresOptIn = IsEUEEACountry(country)
		}
	case GeoNever:
		requiresOptIn = false
	}

	if requiresOptIn {
		return ConsentState{
			Decided:        false,
			BannerRequired: true,
			GPCActive:      gpcActive,
			PolicyVersion:  policyVersion,
			Categories:     NecessaryOnly(),
			Endpoint:       endpoint,
			PrivacyURL:     privacyURL,
			Country:        country,
		}
	}

	cats := AcceptAll()
	if gpcActive {
		cats = NecessaryOnly()
	}
	return ConsentState{
		Decided:        false,
		BannerRequired: false,
		GPCActive:      gpcActive,
		PolicyVersion:  policyVersion,
		Categories:     cats,
		Endpoint:       endpoint,
		PrivacyURL:     privacyURL,
		Country:        country,
	}
}

// BuildCookie constructs the signed HttpOnly SameSite=Lax consent cookie.
func (s *Service) BuildCookie(r *web.Request, categories Categories, decidedAt int64) (*http.Cookie, error) {
	cfg := s.Config()
	payload := StoredConsent{
		V:  cfg.NormalizedPolicyVersion(),
		A:  categories.Analytics,
		M:  categories.Marketing,
		P:  categories.Preferences,
		TS: decidedAt,
	}
	encoded, err := EncodeCookie(payload, cfg.SigningSecret)
	if err != nil {
		return nil, err
	}
	lifetime := time.Duration(cfg.ClampedMaxAgeDays()) * 24 * time.Hour
	name := cfg.NormalizedCookieName()
	c := cookie.New(name, encoded, lifetime)
	c.Path = "/"
	c.HttpOnly = true
	c.SameSite = http.SameSiteLaxMode
	c.Secure = s.isSecure(r, cfg) || hasSecureCookiePrefix(name)
	return c, nil
}

// RemovalCookie constructs an expired cookie that clears the visitor's consent choice.
func (s *Service) RemovalCookie() *http.Cookie {
	return s.removalCookieFor(nil)
}

func (s *Service) removalCookieFor(r *web.Request) *http.Cookie {
	cfg := s.Config()
	name := cfg.NormalizedCookieName()
	c := cookie.Forget(name)
	c.Path = "/"
	c.HttpOnly = true
	c.SameSite = http.SameSiteLaxMode
	c.Secure = s.isSecure(r, cfg) || hasSecureCookiePrefix(name)
	return c
}

func hasSecureCookiePrefix(name string) bool {
	return strings.HasPrefix(name, "__Secure-") || strings.HasPrefix(name, "__Host-")
}

func (s *Service) isSecure(r *web.Request, cfg Config) bool {
	if cfg.CookieSecure != nil {
		return *cfg.CookieSecure
	}
	if r != nil && r.IsSecure() {
		return true
	}
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(cfg.AppURL)), "https://")
}

func (s *Service) nowUnix() int64 {
	s.mu.RLock()
	fn := s.nowFn
	s.mu.RUnlock()
	return fn().Unix()
}

// Middleware is the GDPR cookieless-until-opt-in web.Middleware.
// It resolves ConsentState from the incoming request and stores it in r.Context() via WithConsent
// without writing any consent cookie until the user explicitly opts in via POST /consent.
type Middleware struct {
	Service *Service
}

// Handle implements web.Middleware.
func (m Middleware) Handle(r *web.Request, next web.Next) *web.Response {
	svc := m.Service
	if svc == nil {
		svc = From(r)
	}
	state := svc.Evaluate(r)
	return next(r.WithContext(WithConsent(r.Context(), state)))
}

// UpdateInput is the JSON payload accepted by POST /consent.
type UpdateInput struct {
	Preset      string `json:"preset"`
	Analytics   bool   `json:"analytics"`
	Marketing   bool   `json:"marketing"`
	Preferences bool   `json:"preferences"`
}

// Show handles GET /consent, returning the visitor's resolved ConsentState as JSON.
func (s *Service) Show(r *web.Request) *web.Response {
	if !s.Config().Enabled {
		return web.Abort(http.StatusNotFound)
	}
	state := s.Evaluate(r)
	return web.JSON(state).WithHeader("Cache-Control", "private, no-store")
}

const maxConsentBodyBytes = 8192

// Update handles POST /consent, validating input, writing the signed consent cookie,
// dispatching ConsentUpdated, and responding with JSON or an Inertia redirect back.
func (s *Service) Update(r *web.Request) *web.Response {
	if !s.Config().Enabled {
		return web.Abort(http.StatusNotFound)
	}
	if r.Body == nil {
		return web.Invalid("preset", "Missing consent payload.")
	}
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxConsentBodyBytes+1))
	if err != nil {
		return web.Invalid("preset", "Unable to read consent payload.")
	}
	if len(rawBody) > maxConsentBodyBytes {
		return web.Abort(http.StatusRequestEntityTooLarge)
	}
	if len(strings.TrimSpace(string(rawBody))) == 0 {
		return web.Invalid("preset", "Missing consent payload.")
	}
	var input struct {
		Preset      string `json:"preset"`
		Analytics   *bool  `json:"analytics"`
		Marketing   *bool  `json:"marketing"`
		Preferences *bool  `json:"preferences"`
	}
	if err := json.Unmarshal(rawBody, &input); err != nil {
		return web.Invalid("preset", "Invalid JSON consent payload.")
	}

	var categories Categories
	switch strings.ToLower(strings.TrimSpace(input.Preset)) {
	case "":
		if input.Analytics == nil && input.Marketing == nil && input.Preferences == nil {
			return web.Invalid("preset", "A consent choice is required.")
		}
		categories = Categories{
			Necessary:   true,
			Analytics:   input.Analytics != nil && *input.Analytics,
			Marketing:   input.Marketing != nil && *input.Marketing,
			Preferences: input.Preferences != nil && *input.Preferences,
		}
	case "accept_all", "accept":
		categories = AcceptAll()
	case "reject_all", "reject", "necessary_only":
		categories = NecessaryOnly()
	default:
		return web.Invalid("preset", "Preset must be 'accept_all' or 'reject_all'.")
	}

	now := s.nowUnix()
	prior := s.Evaluate(r)
	c, err := s.BuildCookie(r, categories, now)
	if err != nil {
		return web.Fail(err)
	}

	if err := event.Dispatch(r, ConsentUpdated{
		PolicyVersion: prior.PolicyVersion,
		Categories:    categories,
		Decided:       true,
		GPCActive:     prior.GPCActive,
		Country:       prior.Country,
		UpdatedAt:     now,
	}); err != nil {
		return web.Fail(err)
	}

	nextState := ConsentState{
		Decided:        true,
		BannerRequired: false,
		GPCActive:      prior.GPCActive,
		PolicyVersion:  prior.PolicyVersion,
		Categories:     categories,
		DecidedAt:      &now,
		Endpoint:       prior.Endpoint,
		PrivacyURL:     prior.PrivacyURL,
		Country:        prior.Country,
	}

	if r.Header.Get("X-Inertia") != "" {
		return web.Back().
			WithCookie(c).
			WithHeader("Cache-Control", "private, no-store")
	}
	return web.JSON(nextState).
		WithCookie(c).
		WithHeader("Cache-Control", "private, no-store")
}

// Destroy handles DELETE /consent, clearing the consent cookie and dispatching ConsentUpdated.
func (s *Service) Destroy(r *web.Request) *web.Response {
	if !s.Config().Enabled {
		return web.Abort(http.StatusNotFound)
	}
	now := s.nowUnix()
	prior := s.Evaluate(r)

	if err := event.Dispatch(r, ConsentUpdated{
		PolicyVersion: prior.PolicyVersion,
		Categories:    NecessaryOnly(),
		Decided:       false,
		GPCActive:     prior.GPCActive,
		Country:       prior.Country,
		UpdatedAt:     now,
	}); err != nil {
		return web.Fail(err)
	}

	removal := s.removalCookieFor(r)
	if r.Header.Get("X-Inertia") != "" {
		return web.Back().
			WithCookie(removal).
			WithHeader("Cache-Control", "private, no-store")
	}
	return web.JSON(map[string]any{"cleared": true}).
		WithCookie(removal).
		WithHeader("Cache-Control", "private, no-store")
}

func hasGPCSignal(r *web.Request) bool {
	if r == nil {
		return false
	}
	val := strings.TrimSpace(r.Header.Get("Sec-GPC"))
	return val == "1" || strings.EqualFold(val, "true")
}

// assignedISO3166Alpha2 lists officially assigned ISO 3166-1 alpha-2 country codes plus XK (Kosovo).
// Unknown, reserved, and user-assigned codes (e.g. XX, T1, ZZ, EU, UK) are intentionally excluded so
// GeoEUOnly fails closed to requiring explicit opt-in.
var assignedISO3166Alpha2 = map[string]struct{}{
	"AD": {}, "AE": {}, "AF": {}, "AG": {}, "AI": {}, "AL": {}, "AM": {}, "AO": {}, "AQ": {}, "AR": {}, "AS": {}, "AT": {}, "AU": {}, "AW": {}, "AX": {}, "AZ": {},
	"BA": {}, "BB": {}, "BD": {}, "BE": {}, "BF": {}, "BG": {}, "BH": {}, "BI": {}, "BJ": {}, "BL": {}, "BM": {}, "BN": {}, "BO": {}, "BQ": {}, "BR": {}, "BS": {}, "BT": {}, "BV": {}, "BW": {}, "BY": {}, "BZ": {},
	"CA": {}, "CC": {}, "CD": {}, "CF": {}, "CG": {}, "CH": {}, "CI": {}, "CK": {}, "CL": {}, "CM": {}, "CN": {}, "CO": {}, "CR": {}, "CU": {}, "CV": {}, "CW": {}, "CX": {}, "CY": {}, "CZ": {},
	"DE": {}, "DJ": {}, "DK": {}, "DM": {}, "DO": {}, "DZ": {},
	"EC": {}, "EE": {}, "EG": {}, "EH": {}, "ER": {}, "ES": {}, "ET": {},
	"FI": {}, "FJ": {}, "FK": {}, "FM": {}, "FO": {}, "FR": {},
	"GA": {}, "GB": {}, "GD": {}, "GE": {}, "GF": {}, "GG": {}, "GH": {}, "GI": {}, "GL": {}, "GM": {}, "GN": {}, "GP": {}, "GQ": {}, "GR": {}, "GS": {}, "GT": {}, "GU": {}, "GW": {}, "GY": {},
	"HK": {}, "HM": {}, "HN": {}, "HR": {}, "HT": {}, "HU": {},
	"ID": {}, "IE": {}, "IL": {}, "IM": {}, "IN": {}, "IO": {}, "IQ": {}, "IR": {}, "IS": {}, "IT": {},
	"JE": {}, "JM": {}, "JO": {}, "JP": {},
	"KE": {}, "KG": {}, "KH": {}, "KI": {}, "KM": {}, "KN": {}, "KP": {}, "KR": {}, "KW": {}, "KY": {}, "KZ": {},
	"LA": {}, "LB": {}, "LC": {}, "LI": {}, "LK": {}, "LR": {}, "LS": {}, "LT": {}, "LU": {}, "LV": {}, "LY": {},
	"MA": {}, "MC": {}, "MD": {}, "ME": {}, "MF": {}, "MG": {}, "MH": {}, "MK": {}, "ML": {}, "MM": {}, "MN": {}, "MO": {}, "MP": {}, "MQ": {}, "MR": {}, "MS": {}, "MT": {}, "MU": {}, "MV": {}, "MW": {}, "MX": {}, "MY": {}, "MZ": {},
	"NA": {}, "NC": {}, "NE": {}, "NF": {}, "NG": {}, "NI": {}, "NL": {}, "NO": {}, "NP": {}, "NR": {}, "NU": {}, "NZ": {},
	"OM": {},
	"PA": {}, "PE": {}, "PF": {}, "PG": {}, "PH": {}, "PK": {}, "PL": {}, "PM": {}, "PN": {}, "PR": {}, "PS": {}, "PT": {}, "PW": {}, "PY": {},
	"QA": {},
	"RE": {}, "RO": {}, "RS": {}, "RU": {}, "RW": {},
	"SA": {}, "SB": {}, "SC": {}, "SD": {}, "SE": {}, "SG": {}, "SH": {}, "SI": {}, "SJ": {}, "SK": {}, "SL": {}, "SM": {}, "SN": {}, "SO": {}, "SR": {}, "SS": {}, "ST": {}, "SV": {}, "SX": {}, "SY": {}, "SZ": {},
	"TC": {}, "TD": {}, "TF": {}, "TG": {}, "TH": {}, "TJ": {}, "TK": {}, "TL": {}, "TM": {}, "TN": {}, "TO": {}, "TR": {}, "TT": {}, "TV": {}, "TW": {}, "TZ": {},
	"UA": {}, "UG": {}, "UM": {}, "US": {}, "UY": {}, "UZ": {},
	"VA": {}, "VC": {}, "VE": {}, "VG": {}, "VI": {}, "VN": {}, "VU": {},
	"WF": {}, "WS": {},
	"XK": {},
	"YE": {}, "YT": {},
	"ZA": {}, "ZM": {}, "ZW": {},
}

func extractCountry(r *web.Request, headerName string) string {
	if r == nil {
		return ""
	}
	raw := strings.ToUpper(strings.TrimSpace(r.Header.Get(headerName)))
	if len(raw) != 2 {
		return ""
	}
	if _, ok := assignedISO3166Alpha2[raw]; !ok {
		return ""
	}
	return raw
}
