// Package proxy reads the *_proxy / no_proxy environment (with curl's matching
// rules), decides whether a proxy applies to the target, and probes the proxy's
// reachability (spec §3). Proxy credentials are redacted at the boundary: the
// raw userinfo is never stored in the Report, only a redacted display string and
// the bare host:port used for the TCP reachability probe.
package proxy

import "regexp"

// userinfoRe matches the "user:pass@" userinfo of a URL, anchored to the start
// of the string or to the "//" after a scheme. The greedy [^/\s]* spans up to
// the LAST '@' in the authority, so a password that itself contains '@' (legal
// when unencoded) is still fully redacted, while an '@' in a later path segment
// (after the first '/') is left untouched.
var userinfoRe = regexp.MustCompile(`(^|//)[^/\s]*@`)

// RedactProxyURL returns raw with any credentials replaced by "<redacted>".
// It is the single redaction point reused by the collector and (later) by the
// snapshot writer, so credentials never reach text, JSON, or a snapshot file.
func RedactProxyURL(raw string) string {
	return userinfoRe.ReplaceAllString(raw, "${1}<redacted>@")
}

// hasCredentials reports whether raw carries userinfo (used only for tests and
// internal assertions; never emitted).
func hasCredentials(raw string) bool {
	return userinfoRe.MatchString(raw)
}
