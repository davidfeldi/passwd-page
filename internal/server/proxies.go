package server

import (
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
)

type trustedProxies []netip.Prefix

func parseTrustedProxies(config string) trustedProxies {
	if strings.TrimSpace(config) == "" {
		return nil
	}
	var trusted trustedProxies
	for _, entry := range strings.Split(config, ",") {
		entry = strings.TrimSpace(entry)
		if addr, err := netip.ParseAddr(entry); err == nil && addr.Zone() == "" {
			addr = addr.Unmap()
			trusted = append(trusted, netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}
		prefix, err := netip.ParsePrefix(entry)
		if err != nil {
			slog.Warn("invalid PASSWD_TRUSTED_PROXIES, ignoring all proxy headers")
			return nil
		}
		trusted = append(trusted, prefix.Masked())
	}
	return trusted
}

func (trusted trustedProxies) contains(addr netip.Addr) bool {
	for _, prefix := range trusted {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// Walk from the socket toward the client. Entries reported by an untrusted
// hop are never consulted. A malformed trusted portion falls back to the peer.
func (trusted trustedProxies) clientIP(r *http.Request) string {
	remote, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	peer := remote.Addr().Unmap()
	if !trusted.contains(peer) {
		return peer.String()
	}
	fields := r.Header.Values("X-Forwarded-For")
	for i := len(fields) - 1; i >= 0; i-- {
		hops := strings.Split(fields[i], ",")
		for j := len(hops) - 1; j >= 0; j-- {
			addr, err := netip.ParseAddr(strings.TrimSpace(hops[j]))
			if err != nil || addr.Zone() != "" {
				return peer.String()
			}
			addr = addr.Unmap()
			if !trusted.contains(addr) {
				return addr.String()
			}
		}
	}
	return peer.String()
}
