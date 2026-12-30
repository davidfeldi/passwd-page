package server

import (
	"io/fs"
	"net/http"
)

func contentSecurityPolicy(frontend fs.FS) func(*http.Request) string {
	return func(*http.Request) string {
		return "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; " +
			"img-src 'self' data:; connect-src 'self'; font-src 'self'; " +
			"base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
	}
}
