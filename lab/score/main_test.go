package main

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return p
}

const expected = `
schema_version: 1
C01.kind: control
C01.verdict: ok
C01.stage: ""
C01.code: ""
F05.kind: fault
F05.verdict: broken
F05.stage: route
F05.code: ROUTE_BLACKHOLE
`

func TestLoadExpected(t *testing.T) {
	dir := t.TempDir()
	p := write(t, dir, "expected.yaml", expected)
	m, err := loadExpected(p)
	if err != nil {
		t.Fatalf("loadExpected: %v", err)
	}
	if m["C01.verdict"] != "ok" {
		t.Errorf("C01.verdict = %q, want ok", m["C01.verdict"])
	}
	if m["C01.stage"] != "" {
		t.Errorf("C01.stage = %q, want empty", m["C01.stage"])
	}
	if m["F05.code"] != "ROUTE_BLACKHOLE" {
		t.Errorf("F05.code = %q", m["F05.code"])
	}
}

func TestJudgeControl(t *testing.T) {
	want := map[string]string{"kind": "control", "verdict": "ok"}
	var ok result
	ok.Verdict = "ok"
	if pass, _ := judge(want, ok); !pass {
		t.Error("control with verdict ok should pass")
	}
	var broken result
	broken.Verdict = "broken"
	broken.RootCause.Stage = "route"
	if pass, _ := judge(want, broken); pass {
		t.Error("control with verdict broken must fail")
	}
}

func TestJudgeFault(t *testing.T) {
	want := map[string]string{
		"kind": "fault", "verdict": "broken", "stage": "route", "code": "ROUTE_BLACKHOLE",
	}
	mk := func(v, s, c, conf string) result {
		var r result
		r.Verdict, r.RootCause.Stage, r.RootCause.Code, r.RootCause.Confidence = v, s, c, conf
		return r
	}
	if pass, _ := judge(want, mk("broken", "route", "ROUTE_BLACKHOLE", "confirmed")); !pass {
		t.Error("exact match with confirmed should pass")
	}
	if pass, _ := judge(want, mk("broken", "route", "ROUTE_BLACKHOLE", "likely")); !pass {
		t.Error("likely confidence should pass")
	}
	if pass, _ := judge(want, mk("broken", "route", "ROUTE_BLACKHOLE", "suspected")); pass {
		t.Error("suspected confidence must fail")
	}
	if pass, _ := judge(want, mk("broken", "wireguard", "ROUTE_BLACKHOLE", "confirmed")); pass {
		t.Error("wrong stage must fail")
	}
	if pass, _ := judge(want, mk("broken", "route", "ROUTE_NONE", "confirmed")); pass {
		t.Error("wrong code must fail")
	}
}

func TestLoadResultInvalid(t *testing.T) {
	dir := t.TempDir()
	if _, err := loadResult(""); err == nil {
		t.Error("empty path should error")
	}
	empty := write(t, dir, "empty.json", "   ")
	if _, err := loadResult(empty); err == nil {
		t.Error("empty file should error")
	}
	bad := write(t, dir, "bad.json", "not json")
	if _, err := loadResult(bad); err == nil {
		t.Error("invalid json should error")
	}
	noVerdict := write(t, dir, "nov.json", `{"target":{}}`)
	if _, err := loadResult(noVerdict); err == nil {
		t.Error("missing verdict should error")
	}
	good := write(t, dir, "good.json", `{"verdict":"ok"}`)
	if _, err := loadResult(good); err != nil {
		t.Errorf("valid result errored: %v", err)
	}
}
