package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"strings"
)

const (
	cspStart = "default-src 'none'; script-src 'self'"
	cspEnd   = "; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; " +
		"base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)

// Only the two inline forms emitted by our static build are allowed. Extract
// hashes at startup from the immutable embedded pages, never a live response.
var inlineScript = regexp.MustCompile(`(?s)<script(?: type="application/ld\+json")?>(.*?)</script>`)

func pagePolicy(html []byte) string {
	// HTML parsers normalize CR and CRLF before matching an inline script.
	html = bytes.ReplaceAll(html, []byte("\r\n"), []byte("\n"))
	html = bytes.ReplaceAll(html, []byte("\r"), []byte("\n"))
	var policy strings.Builder
	policy.WriteString(cspStart)
	for _, script := range inlineScript.FindAllSubmatch(html, -1) {
		digest := sha256.Sum256(script[1])
		policy.WriteString(" 'sha256-" + base64.StdEncoding.EncodeToString(digest[:]) + "'")
	}
	policy.WriteString(cspEnd)
	return policy.String()
}

func contentSecurityPolicy(frontend fs.FS) func(*http.Request) string {
	policies := map[string]string{}
	if frontend != nil {
		for _, file := range []string{"index.html", "share.html", "200.html"} {
			if html, err := fs.ReadFile(frontend, file); err == nil {
				policies["/"+file] = pagePolicy(html)
			}
		}
	}
	// Mirror the prerendered routes and fallback in spaHandler.
	policies["/"] = policies["/index.html"]
	policies["/share"] = policies["/share.html"]
	fallback := policies["/200.html"]
	if fallback == "" {
		fallback = policies["/"]
	}
	return func(r *http.Request) string {
		p := path.Clean(r.URL.Path)
		if policy := policies[p]; policy != "" {
			return policy
		}
		if fallback != "" && !strings.HasPrefix(p, "/api/") && !strings.HasPrefix(p, "/_app/") {
			return fallback
		}
		return cspStart + cspEnd
	}
}
