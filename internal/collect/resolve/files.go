package resolve

import (
	"context"
	"os"
	"strings"
)

// FileConfig loads DNS configuration from the standard files. Inside
// `ip netns exec`, /etc is bind-mounted from /etc/netns/<ns>, so these paths
// reflect the namespace's configuration.
type FileConfig struct {
	NsswitchPath string // default /etc/nsswitch.conf
	HostsPath    string // default /etc/hosts
	ResolvPath   string // default /etc/resolv.conf
}

func (f FileConfig) path(p, def string) string {
	if p != "" {
		return p
	}
	return def
}

func (f FileConfig) Load(_ context.Context) (DNSConfig, error) {
	cfg := DNSConfig{Hosts: map[string][]string{}, FilesFirst: true}

	if b, err := os.ReadFile(f.path(f.NsswitchPath, "/etc/nsswitch.conf")); err == nil {
		cfg.FilesFirst = nsswitchFilesFirst(string(b))
	}
	if b, err := os.ReadFile(f.path(f.HostsPath, "/etc/hosts")); err == nil {
		cfg.Hosts = parseHosts(string(b))
	}
	if b, err := os.ReadFile(f.path(f.ResolvPath, "/etc/resolv.conf")); err == nil {
		cfg.Servers, cfg.Search = parseResolvConf(string(b))
	}
	return cfg, nil
}

// nsswitchFilesFirst reports whether the hosts line lists "files" before "dns".
// Defaults to true when there is no hosts line (glibc's effective default).
func nsswitchFilesFirst(content string) bool {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(stripComment(line, '#'))
		if !strings.HasPrefix(line, "hosts:") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, "hosts:"))
		for _, f := range fields {
			switch f {
			case "files":
				return true
			case "dns", "resolve", "myhostname", "mymachines":
				return false
			}
		}
	}
	return true
}

// parseHosts maps each name/alias (lowercased) to its addresses.
func parseHosts(content string) map[string][]string {
	m := map[string][]string{}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(stripComment(line, '#'))
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		addr := fields[0]
		for _, name := range fields[1:] {
			name = strings.ToLower(strings.TrimSuffix(name, "."))
			m[name] = append(m[name], addr)
		}
	}
	return m
}

// parseResolvConf returns nameservers and search domains.
func parseResolvConf(content string) (servers, search []string) {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(stripComment(line, '#'))
		line = strings.TrimSpace(stripComment(line, ';'))
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "nameserver":
			servers = append(servers, fields[1])
		case "search", "domain":
			search = append(search, fields[1:]...)
		}
	}
	return servers, search
}

func stripComment(line string, c byte) string {
	if i := strings.IndexByte(line, c); i >= 0 {
		return line[:i]
	}
	return line
}
