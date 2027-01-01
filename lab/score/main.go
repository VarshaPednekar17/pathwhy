// Command score compares one `pathwhy check --json` result against the lab's
// expected.yaml oracle and reports PASS/FAIL for a single case.
//
// It is a lab helper, never shipped in the pathwhy binary. Kept in Go (not jq)
// so the result structs it decodes stay in step with what the engine emits.
//
// Usage:
//
//	score -expected lab/expected.yaml -case C01 -result out.json -exit 0
//
// Exit: 0 when the case scores correct, 1 when it does not, 2 on usage/IO error.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
)

// result is the subset of pathwhy's check JSON the scorer needs.
type result struct {
	Verdict   string `json:"verdict"`
	RootCause struct {
		Stage      string `json:"stage"`
		Code       string `json:"code"`
		Confidence string `json:"confidence"`
	} `json:"root_cause"`
}

// scoreOut is the machine-readable line the scorer prints on stdout.
type scoreOut struct {
	Case     string            `json:"case"`
	Pass     bool              `json:"pass"`
	Reason   string            `json:"reason"`
	Expected map[string]string `json:"expected"`
	Got      map[string]string `json:"got"`
	ExitCode int               `json:"pathwhy_exit"`
}

func main() {
	os.Exit(realMain())
}

func realMain() int {
	expectedPath := flag.String("expected", "lab/expected.yaml", "path to expected.yaml oracle")
	caseID := flag.String("case", "", "scenario id, e.g. C01")
	resultPath := flag.String("result", "", "path to `pathwhy check --json` output (may be missing/empty)")
	pathwhyExit := flag.Int("exit", -1, "exit code pathwhy returned (informational)")
	flag.Parse()

	if *caseID == "" {
		fmt.Fprintln(os.Stderr, "score: -case is required")
		return 2
	}

	exp, err := loadExpected(*expectedPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "score: %v\n", err)
		return 2
	}

	kind := exp[*caseID+".kind"]
	if kind == "" {
		fmt.Fprintf(os.Stderr, "score: case %q not found in %s\n", *caseID, *expectedPath)
		return 2
	}
	want := map[string]string{
		"kind":    kind,
		"verdict": exp[*caseID+".verdict"],
		"stage":   exp[*caseID+".stage"],
		"code":    exp[*caseID+".code"],
	}

	out := scoreOut{Case: *caseID, Expected: want, ExitCode: *pathwhyExit, Got: map[string]string{}}

	res, readErr := loadResult(*resultPath)
	if readErr != nil {
		// No usable verdict yet (e.g. engine stub). Not correct, but the lab
		// harness itself is fine — report clearly rather than crash.
		out.Pass = false
		out.Reason = "no valid JSON result: " + readErr.Error()
		emit(out)
		return 1
	}
	out.Got["verdict"] = res.Verdict
	out.Got["stage"] = res.RootCause.Stage
	out.Got["code"] = res.RootCause.Code
	out.Got["confidence"] = res.RootCause.Confidence

	pass, reason := judge(want, res)
	out.Pass = pass
	out.Reason = reason
	emit(out)
	if pass {
		return 0
	}
	return 1
}

// judge applies the spec's scoring rule (§4 scoring).
func judge(want map[string]string, res result) (bool, string) {
	if want["kind"] == "control" {
		if res.Verdict == "ok" {
			return true, "control returned ok"
		}
		return false, fmt.Sprintf("control expected ok, got verdict=%q stage=%q code=%q",
			res.Verdict, res.RootCause.Stage, res.RootCause.Code)
	}
	// fault
	if res.Verdict != want["verdict"] {
		return false, fmt.Sprintf("verdict %q != expected %q", res.Verdict, want["verdict"])
	}
	if res.RootCause.Stage != want["stage"] {
		return false, fmt.Sprintf("stage %q != expected %q", res.RootCause.Stage, want["stage"])
	}
	if res.RootCause.Code != want["code"] {
		return false, fmt.Sprintf("code %q != expected %q", res.RootCause.Code, want["code"])
	}
	if c := res.RootCause.Confidence; c != "confirmed" && c != "likely" {
		return false, fmt.Sprintf("confidence %q is not confirmed/likely", c)
	}
	return true, "verdict, stage, code and confidence all match"
}

func emit(o scoreOut) {
	b, _ := json.Marshal(o)
	fmt.Println(string(b))
	status := "FAIL"
	if o.Pass {
		status = "PASS"
	}
	fmt.Fprintf(os.Stderr, "[score] %-4s %s: %s\n", status, o.Case, o.Reason)
}

func loadResult(path string) (result, error) {
	var r result
	if path == "" {
		return r, fmt.Errorf("no result path given")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return r, err
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return r, fmt.Errorf("result file is empty")
	}
	if err := json.Unmarshal(data, &r); err != nil {
		return r, fmt.Errorf("invalid JSON: %w", err)
	}
	if r.Verdict == "" {
		return r, fmt.Errorf("result has no verdict field")
	}
	return r, nil
}

// loadExpected parses the flat dotted-key subset of YAML used by expected.yaml:
// blank lines, "# comment" lines, and "key: value" lines. Values may be quoted.
func loadExpected(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		// strip trailing inline comment (none of our values contain '#')
		if i := strings.Index(v, " #"); i >= 0 {
			v = strings.TrimSpace(v[:i])
		}
		v = strings.Trim(v, `"'`)
		m[k] = v
	}
	return m, nil
}
