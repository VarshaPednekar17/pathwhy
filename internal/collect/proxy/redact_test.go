package proxy

import (
	"strings"
	"testing"
)

// The password strings used across proxy tests. Any appearance of these in
// rendered output or a redacted URL is a credential leak.
const (
	secretPass = "sup3rs3cr3tP@ss"
	secretUser = "svc-account-key"
)

func TestRedactProxyURL(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"http://user:" + secretPass + "@proxy.corp:8080", "http://<redacted>@proxy.corp:8080"},
		{"https://" + secretUser + ":" + secretPass + "@10.0.0.1:3128", "https://<redacted>@10.0.0.1:3128"},
		{"http://user:" + secretPass + "@proxy", "http://<redacted>@proxy"},
		{secretUser + ":" + secretPass + "@1.2.3.4:8080", "<redacted>@1.2.3.4:8080"}, // no scheme
		{"http://proxy.corp:8080", "http://proxy.corp:8080"},                         // no creds, unchanged
		{"10.0.0.1:3128", "10.0.0.1:3128"},                                           // no creds, unchanged
	}
	for _, c := range cases {
		got := RedactProxyURL(c.in)
		if got != c.want {
			t.Errorf("RedactProxyURL(%q) = %q, want %q", c.in, got, c.want)
		}
		if strings.Contains(got, secretPass) {
			t.Errorf("LEAK: password survived redaction of %q -> %q", c.in, got)
		}
		if strings.Contains(c.in, secretUser) && strings.Contains(got, secretUser) {
			t.Errorf("LEAK: username survived redaction of %q -> %q", c.in, got)
		}
	}
}
