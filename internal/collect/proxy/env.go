package proxy

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/VarshaPednekar17/pathwhy/internal/graph"
)

// ProcReader reads process identity and environment from /proc, behind an
// interface so env sourcing is testable with a synthetic process tree.
type ProcReader interface {
	// Environ returns pid's environment as a map.
	Environ(pid int) (map[string]string, error)
	// Ident returns pid's real UID and parent PID (from /proc/<pid>/status).
	Ident(pid int) (uid int, ppid int, err error)
	// Self returns the current process's PID.
	Self() int
}

// ResolveEnv decides which environment to read proxy variables from, per spec §3
// "Probe context": --pid wins; otherwise under sudo, walk up to the nearest
// ancestor owned by SUDO_UID (where the user's proxy config lives, since sudo
// strips *_proxy); otherwise the current environment. The returned label is
// reported so users can see where the proxy config was read from.
func ResolveEnv(pr ProcReader, pidFlag *int, sudoUID string, currentEnv map[string]string) (env map[string]string, source string, warnings []graph.Warning) {
	if pidFlag != nil {
		e, err := pr.Environ(*pidFlag)
		if err != nil {
			warnings = append(warnings, graph.Warning{
				Stage: graph.StageProxy, Code: "PROXY_ENV_PID_UNREADABLE",
				Summary: fmt.Sprintf("cannot read env of pid %d: %v; using current environment", *pidFlag, err),
			})
			return currentEnv, "current environment", warnings
		}
		return e, fmt.Sprintf("pid %d", *pidFlag), warnings
	}

	if sudoUID != "" {
		if want, err := strconv.Atoi(sudoUID); err == nil {
			if apid, ok := nearestAncestorOwnedBy(pr, want); ok {
				if e, err := pr.Environ(apid); err == nil {
					return e, fmt.Sprintf("ancestor pid %d (SUDO_UID %d)", apid, want), warnings
				}
			}
			warnings = append(warnings, graph.Warning{
				Stage: graph.StageProxy, Code: "PROXY_ENV_NO_ANCESTOR",
				Summary: fmt.Sprintf("no readable ancestor owned by SUDO_UID %d; using current environment (sudo may have stripped *_proxy)", want),
			})
		}
	}

	return currentEnv, "current environment", warnings
}

// nearestAncestorOwnedBy walks up the parent chain from Self() and returns the
// first PID whose real UID is uid. Bounded to avoid loops on a malformed tree.
func nearestAncestorOwnedBy(pr ProcReader, uid int) (int, bool) {
	pid := pr.Self()
	for i := 0; i < 64 && pid > 1; i++ {
		u, ppid, err := pr.Ident(pid)
		if err != nil {
			return 0, false
		}
		if u == uid {
			return pid, true
		}
		if ppid == pid {
			break
		}
		pid = ppid
	}
	return 0, false
}

// --- real /proc implementation ----------------------------------------------

// OSProc reads the live /proc filesystem.
type OSProc struct{}

func (OSProc) Self() int { return os.Getpid() }

func (OSProc) Environ(pid int) (map[string]string, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	for _, kv := range strings.Split(string(data), "\x00") {
		if kv == "" {
			continue
		}
		if k, v, ok := strings.Cut(kv, "="); ok {
			m[k] = v
		}
	}
	return m, nil
}

func (OSProc) Ident(pid int) (uid int, ppid int, err error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, 0, err
	}
	uid, ppid = -1, -1
	for _, line := range strings.Split(string(data), "\n") {
		switch {
		case strings.HasPrefix(line, "Uid:"):
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				uid, _ = strconv.Atoi(fields[1]) // real uid
			}
		case strings.HasPrefix(line, "PPid:"):
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				ppid, _ = strconv.Atoi(fields[1])
			}
		}
	}
	if uid < 0 || ppid < 0 {
		return 0, 0, fmt.Errorf("could not parse /proc/%d/status", pid)
	}
	return uid, ppid, nil
}

// EnvMap converts an os.Environ()-style slice to a map.
func EnvMap(environ []string) map[string]string {
	m := make(map[string]string, len(environ))
	for _, kv := range environ {
		if k, v, ok := strings.Cut(kv, "="); ok {
			m[k] = v
		}
	}
	return m
}
