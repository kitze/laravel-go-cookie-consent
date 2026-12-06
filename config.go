package cookieconsent

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	DefaultCookieName          = "cookie_consent"
	DefaultPolicyVersion       = "2026-01"
	DefaultConsentPath         = "/consent"
	DefaultCountryHeader       = "cf-ipcountry"
	DefaultPrivacyURL          = "/privacy"
	DefaultMaxAgeDays    int64 = 365
	MinMaxAgeDays        int64 = 1
	MaxMaxAgeDays        int64 = 730
)

// GeoMode controls which visitors are required to explicitly opt in via the consent banner.
type GeoMode string

const (
	// GeoAlways requires explicit opt-in from all visitors (strictest global GDPR stance).
	GeoAlways GeoMode = "always"
	// GeoEUOnly requires explicit opt-in from EU/EEA/UK/CH visitors (detected via CountryHeader),
	// failing closed when the country header is absent or unknown ("XX"/"T1").
	GeoEUOnly GeoMode = "eu_only"
	// GeoNever disables the consent banner completely (categories fall back to defaults).
	GeoNever GeoMode = "never"
)

// ParseGeoMode parses a GeoMode string, failing closed to GeoAlways for unknown inputs.
func ParseGeoMode(raw string) GeoMode {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "eu_only", "eu", "eea":
		return GeoEUOnly
	case "never", "off", "disabled":
		return GeoNever
	default:
		return GeoAlways
	}
}

// EUEEAUKCHCountries lists all 32 ISO-3166 alpha-2 country codes in EU/EEA/UK/CH GDPR scope.
var EUEEAUKCHCountries = []string{
	"AT", "BE", "BG", "CH", "CY", "CZ", "DE", "DK", "EE", "ES", "FI", "FR", "GB", "GR", "HR",
	"HU", "IE", "IS", "IT", "LI", "LT", "LU", "LV", "MT", "NL", "NO", "PL", "PT", "RO", "SE",
	"SI", "SK",
}

// IsEUEEACountry reports whether the 2-letter ISO country code falls within EU/EEA/UK/CH GDPR scope.
func IsEUEEACountry(code string) bool {
	norm := strings.ToUpper(strings.TrimSpace(code))
	return slices.Contains(EUEEAUKCHCountries, norm)
}

// Config configures the cookieconsent GDPR/ePrivacy engine.
type Config struct {
	// Enabled is the master switch for consent evaluation and /consent endpoints (default true).
	Enabled bool

	// CookieName is the consent cookie name (default "cookie_consent").
	CookieName string

	// PolicyVersion identifies the active consent policy (default "2026-01").
	// Bumping this automatically invalidates stale consent cookies and re-prompts visitors.
	PolicyVersion string

	// MaxAgeDays is the consent cookie lifetime in days (clamped 1..=730, default 365).
	MaxAgeDays int64

	// GeoMode controls targeting: "always" (default), "eu_only", or "never".
	GeoMode string

	// CountryHeader is the proxy country header inspected in eu_only mode (default "cf-ipcountry").
	CountryHeader string

	// Path is the mounted web route path for GET/POST/DELETE consent endpoints (default "/consent").
	Path string

	// HonorGPC honors Sec-GPC: 1 by denying undecided analytics/marketing even in non-EU regions (default true).
	HonorGPC bool

	// PrivacyURL is exposed to frontend banners via ConsentState (default "/privacy").
	PrivacyURL string

	// DefaultAnalytics, DefaultMarketing, DefaultPreferences apply when Enabled=false or GeoMode=never.
	DefaultAnalytics   bool
	DefaultMarketing   bool
	DefaultPreferences bool

	// SigningSecret HMAC-SHA256 signs and validates the consent cookie payload.
	// When empty inside Laravel Register, defaults to APP_KEY.
	SigningSecret string

	// RegisterMiddleware attaches Middleware to the Laravel web middleware group (default true).
	RegisterMiddleware bool

	// MountRoutes mounts GET/POST/DELETE Path in the Laravel web route group (default true).
	MountRoutes bool

	// CookieSecure overrides the Secure cookie flag. When nil, inferred from AppURL / request TLS.
	CookieSecure *bool

	// AppURL is used to infer CookieSecure when CookieSecure is nil.
	AppURL string

	// Now overrides the clock for deterministic testing.
	Now func() time.Time
}

// DefaultConfig returns strict GDPR defaults matching laravel-rust-cookie-consent.
func DefaultConfig() Config {
	return Config{
		Enabled:            true,
		CookieName:         DefaultCookieName,
		PolicyVersion:      DefaultPolicyVersion,
		MaxAgeDays:         DefaultMaxAgeDays,
		GeoMode:            string(GeoAlways),
		CountryHeader:      DefaultCountryHeader,
		Path:               DefaultConsentPath,
		HonorGPC:           true,
		PrivacyURL:         DefaultPrivacyURL,
		RegisterMiddleware: true,
		MountRoutes:        true,
	}
}

// String redacts SigningSecret.
func (c Config) String() string {
	secret := ""
	if strings.TrimSpace(c.SigningSecret) != "" {
		secret = "[REDACTED]"
	}
	return fmt.Sprintf(
		"Config{Enabled:%v, CookieName:%q, PolicyVersion:%q, GeoMode:%q, Path:%q, SigningSecret:%q}",
		c.Enabled, c.NormalizedCookieName(), c.NormalizedPolicyVersion(), c.GeoModeParsed(), c.Path, secret,
	)
}

// GeoModeParsed parses Config.GeoMode.
func (c *Config) GeoModeParsed() GeoMode {
	return ParseGeoMode(c.GeoMode)
}

// NormalizedCookieName returns a safe cookie name or DefaultCookieName.
func (c *Config) NormalizedCookieName() string {
	trimmed := strings.TrimSpace(c.CookieName)
	if trimmed == "" || len(trimmed) > 64 {
		return DefaultCookieName
	}
	for i := 0; i < len(trimmed); i++ {
		b := trimmed[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-') {
			return DefaultCookieName
		}
	}
	return trimmed
}

// NormalizedPolicyVersion returns a safe non-empty policy version string.
func (c *Config) NormalizedPolicyVersion() string {
	trimmed := strings.TrimSpace(c.PolicyVersion)
	if trimmed == "" || len(trimmed) > 32 {
		return DefaultPolicyVersion
	}
	return trimmed
}

// ClampedMaxAgeDays clamps MaxAgeDays into [1, 730].
func (c *Config) ClampedMaxAgeDays() int64 {
	if c.MaxAgeDays < MinMaxAgeDays {
		return MinMaxAgeDays
	}
	if c.MaxAgeDays > MaxMaxAgeDays {
		return MaxMaxAgeDays
	}
	return c.MaxAgeDays
}

// NormalizedPath validates and normalizes the consent route path.
func (c *Config) NormalizedPath() (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(c.Path), "/")
	if !strings.HasPrefix(trimmed, "/") || len(trimmed) < 2 || strings.Contains(trimmed, "//") || strings.Contains(trimmed, "..") {
		return "", fmt.Errorf("invalid COOKIE_CONSENT_PATH %q; must start with '/'", trimmed)
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] <= 0x20 || trimmed[i] == 0x7f {
			return "", fmt.Errorf("invalid COOKIE_CONSENT_PATH %q; must not contain whitespace or control chars", trimmed)
		}
	}
	return trimmed, nil
}

// NormalizedCountryHeader returns the configured geo-IP header name or DefaultCountryHeader.
func (c *Config) NormalizedCountryHeader() string {
	trimmed := strings.TrimSpace(c.CountryHeader)
	if trimmed == "" {
		return DefaultCountryHeader
	}
	return trimmed
}

// NormalizedPrivacyURL returns a safe root-relative or https:// privacy URL.
func (c *Config) NormalizedPrivacyURL() string {
	trimmed := strings.TrimSpace(c.PrivacyURL)
	if (strings.HasPrefix(trimmed, "/") && !strings.HasPrefix(trimmed, "//")) || strings.HasPrefix(trimmed, "https://") {
		return trimmed
	}
	return DefaultPrivacyURL
}
