package proxy

import "testing"

// fakeProc is a synthetic process tree: pid -> (uid, ppid, environ).
type fakeProc struct {
	self    int
	uid     map[int]int
	ppid    map[int]int
	environ map[int]map[string]string
}

func (f *fakeProc) Self() int { return f.self }
func (f *fakeProc) Ident(pid int) (int, int, error) {
	return f.uid[pid], f.ppid[pid], nil
}
func (f *fakeProc) Environ(pid int) (map[string]string, error) {
	return f.environ[pid], nil
}

func TestResolveEnvPidWins(t *testing.T) {
	pr := &fakeProc{self: 100, environ: map[int]map[string]string{
		500: {"https_proxy": "http://from-pid:8080"},
	}}
	pid := 500
	env, src, _ := ResolveEnv(pr, &pid, "", nil)
	if env["https_proxy"] != "http://from-pid:8080" || src != "pid 500" {
		t.Errorf("env=%v src=%q", env, src)
	}
}

func TestResolveEnvAncestorUnderSudo(t *testing.T) {
	// self(100, root) -> sudo(99, root) -> shell(98, uid 1000 owns proxy env)
	pr := &fakeProc{
		self: 100,
		uid:  map[int]int{100: 0, 99: 0, 98: 1000},
		ppid: map[int]int{100: 99, 99: 98, 98: 1},
		environ: map[int]map[string]string{
			98: {"https_proxy": "http://user-shell:8080"},
		},
	}
	// current env (root, sudo-stripped) has no proxy vars.
	env, src, _ := ResolveEnv(pr, nil, "1000", map[string]string{})
	if env["https_proxy"] != "http://user-shell:8080" {
		t.Errorf("should read the SUDO_UID ancestor's env, got %v (src %q)", env, src)
	}
	if src != "ancestor pid 98 (SUDO_UID 1000)" {
		t.Errorf("source label = %q", src)
	}
}

func TestResolveEnvNoAncestorFallsBackWithWarning(t *testing.T) {
	pr := &fakeProc{
		self: 100,
		uid:  map[int]int{100: 0, 99: 0},
		ppid: map[int]int{100: 99, 99: 1},
	}
	cur := map[string]string{"http_proxy": "http://current:8080"}
	env, src, warns := ResolveEnv(pr, nil, "1000", cur)
	if env["http_proxy"] != "http://current:8080" || src != "current environment" {
		t.Errorf("env=%v src=%q", env, src)
	}
	if len(warns) == 0 || warns[0].Code != "PROXY_ENV_NO_ANCESTOR" {
		t.Errorf("expected PROXY_ENV_NO_ANCESTOR warning, got %+v", warns)
	}
}

func TestResolveEnvPlainDefault(t *testing.T) {
	pr := &fakeProc{self: 100}
	cur := map[string]string{"all_proxy": "http://x:1"}
	env, src, warns := ResolveEnv(pr, nil, "", cur)
	if env["all_proxy"] != "http://x:1" || src != "current environment" || len(warns) != 0 {
		t.Errorf("env=%v src=%q warns=%v", env, src, warns)
	}
}
