# laravel-go-cookie-consent

[![Go Reference](https://pkg.go.dev/badge/github.com/kitze/laravel-go-cookie-consent.svg)](https://pkg.go.dev/github.com/kitze/laravel-go-cookie-consent)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

GDPR and ePrivacy cookie consent engine for Laravel for Go: cookieless-until-opt-in middleware, Sec-GPC support, HMAC-signed cookies, and consent endpoints.

Built for [Laravel for Go (`go.laravel.com`)](https://go.laravel.com).

## Installation

```bash
go get github.com/kitze/laravel-go-cookie-consent
```

## Key Features

- GDPR / ePrivacy cookieless-until-opt-in evaluation with policy versioning and EU/EEA geo detection.
- Automatic `Sec-GPC: 1` Global Privacy Control signal enforcement.
- HMAC-signed consent cookie codec preventing client tampering.
- Ready-to-mount `GET`, `POST`, and `DELETE /consent` endpoints plus typed `ConsentUpdated` events.

## Quick Start

Register the package in your Laravel for Go `bootstrap/app.go`:

```go
package bootstrap

import (
	"github.com/kitze/laravel-go-cookie-consent"
	laravel "go.laravel.com"
)

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			cookieconsent.New(),
		},
	}
}

// Retrieve inside any handler:
// state := cookieconsent.From(r).Evaluate(r)
```

## Verification

```bash
go vet ./...
go test -race -count=1 ./...
```

## License

MIT — see [LICENSE](LICENSE).
