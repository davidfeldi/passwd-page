package client

import (
	"errors"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
)

var ErrInvalidOrigin = errors.New("server must be an HTTPS origin (HTTP allowed on loopback only)")

// ResolveServer applies the CLI/MCP server precedence and returns one canonical
// origin. A configured URL cannot carry a path, query, credentials or fragment.
func ResolveServer(server string) (string, error) {
	if server == "" {
		server = os.Getenv("PASSWD_SERVER")
	}
	if server == "" {
		server = defaultServerURL
	}
	u, err := url.Parse(server)
	if err != nil || u.User != nil || u.Hostname() == "" || strings.ContainsAny(server, "?#") ||
		strings.Trim(u.EscapedPath(), "/") != "" || strings.HasSuffix(u.Host, ":") {
		return "", ErrInvalidOrigin
	}
	host := strings.ToLower(u.Hostname())
	ip, ipErr := netip.ParseAddr(host)
	if ipErr == nil {
		if ip.Zone() != "" {
			return "", ErrInvalidOrigin
		}
		host = ip.String()
		if ip.Is6() {
			host = "[" + host + "]"
		}
	} else if strings.ContainsAny(u.Host, "[]") || strings.Contains(host, ":") {
		return "", ErrInvalidOrigin
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && (host == "localhost" || ip.IsLoopback())) {
		return "", ErrInvalidOrigin
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return "", ErrInvalidOrigin
		}
		if !(u.Scheme == "https" && n == 443 || u.Scheme == "http" && n == 80) {
			host += ":" + strconv.Itoa(int(n))
		}
	}
	return u.Scheme + "://" + host, nil
}
