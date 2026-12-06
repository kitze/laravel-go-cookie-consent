package cookieconsent

// Category identifies a standardized GDPR/ePrivacy consent category.
type Category string

const (
	CategoryNecessary   Category = "necessary"
	CategoryAnalytics   Category = "analytics"
	CategoryMarketing   Category = "marketing"
	CategoryPreferences Category = "preferences"
)

// Categories holds per-category consent permissions (Necessary is always true).
type Categories struct {
	Necessary   bool `json:"necessary"`
	Analytics   bool `json:"analytics"`
	Marketing   bool `json:"marketing"`
	Preferences bool `json:"preferences"`
}

// NecessaryOnly returns strict cookieless-until-opt-in categories (only Necessary allowed).
func NecessaryOnly() Categories {
	return Categories{
		Necessary:   true,
		Analytics:   false,
		Marketing:   false,
		Preferences: false,
	}
}

// AcceptAll returns categories with all optional permissions granted.
func AcceptAll() Categories {
	return Categories{
		Necessary:   true,
		Analytics:   true,
		Marketing:   true,
		Preferences: true,
	}
}

// Allows reports whether cat is permitted. Necessary is always permitted.
func (c Categories) Allows(cat Category) bool {
	switch cat {
	case CategoryNecessary:
		return true
	case CategoryAnalytics:
		return c.Analytics
	case CategoryMarketing:
		return c.Marketing
	case CategoryPreferences:
		return c.Preferences
	default:
		return false
	}
}

// StoredConsent is the compact JSON payload stored inside the signed consent cookie.
type StoredConsent struct {
	V  string `json:"v"`
	A  bool   `json:"a"`
	M  bool   `json:"m"`
	P  bool   `json:"p"`
	TS int64  `json:"ts"`
}

// ConsentState (also aliased as Consent) is the resolved consent state for the current HTTP request,
// stored in request Context by Middleware and returned by GET/POST /consent.
type ConsentState struct {
	Decided        bool       `json:"decided"`
	BannerRequired bool       `json:"bannerRequired"`
	GPCActive      bool       `json:"gpcActive"`
	PolicyVersion  string     `json:"policyVersion"`
	Categories     Categories `json:"categories"`
	DecidedAt      *int64     `json:"decidedAt"`
	Endpoint       string     `json:"endpoint"`
	PrivacyURL     string     `json:"privacyUrl"`
	Country        string     `json:"country,omitempty"`
}

// Consent is an ergonomic alias for ConsentState.
type Consent = ConsentState

func (s ConsentState) Allows(cat Category) bool  { return s.Categories.Allows(cat) }
func (s ConsentState) AllowsAnalytics() bool     { return s.Categories.Analytics }
func (s ConsentState) AllowsMarketing() bool     { return s.Categories.Marketing }
func (s ConsentState) AllowsPreferences() bool   { return s.Categories.Preferences }

// ConsentUpdated is dispatched via go.laravel.com/event whenever a visitor updates or clears consent.
type ConsentUpdated struct {
	PolicyVersion string
	Categories    Categories
	Decided       bool
	GPCActive     bool
	Country       string
	UpdatedAt     int64
}
