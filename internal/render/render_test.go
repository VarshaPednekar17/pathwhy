package render_test

import (
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/VarshaPednekar17/pathwhy/internal/graph"
	"github.com/VarshaPednekar17/pathwhy/internal/render"
)

// Run `go test ./internal/render -update` to regenerate the golden files.
var update = flag.Bool("update", false, "update golden files")

type fixture struct {
	name   string
	report func() *graph.Report
}

var fixtures = []fixture{
	{"broken_wireguard", brokenWireGuard},
	{"ok_clean", okClean},
	{"inconclusive_nft", inconclusiveUnknownNFT},
}

func goldenPath(name, ext string) string {
	return filepath.Join("testdata", name+"."+ext)
}

func checkGolden(t *testing.T, path string, got []byte) {
	t.Helper()
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatalf("write golden %s: %v", path, err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s: %v (run with -update to create)", path, err)
	}
	if string(got) != string(want) {
		t.Errorf("%s mismatch:\n--- got ---\n%s\n--- want ---\n%s", path, got, want)
	}
}

func TestTextGolden(t *testing.T) {
	for _, f := range fixtures {
		t.Run(f.name, func(t *testing.T) {
			out := render.Text(f.report(), render.Options{})
			checkGolden(t, goldenPath(f.name, "txt"), []byte(out))
		})
	}
}

func TestTextVerboseGolden(t *testing.T) {
	out := render.Text(brokenWireGuard(), render.Options{Verbose: true})
	checkGolden(t, goldenPath("broken_wireguard_verbose", "txt"), []byte(out))
}

func TestJSONGolden(t *testing.T) {
	for _, f := range fixtures {
		t.Run(f.name, func(t *testing.T) {
			out, err := render.JSON(f.report())
			if err != nil {
				t.Fatalf("JSON: %v", err)
			}
			checkGolden(t, goldenPath(f.name, "json"), out)
		})
	}
}

func TestJSONEmptySlicesNotNull(t *testing.T) {
	// A bare report must still emit [] for the array fields, never null.
	r := &graph.Report{
		SchemaVersion: graph.SchemaVersion,
		Target:        graph.Target{Host: "h", Port: 1},
		Verdict:       graph.VerdictOK,
	}
	out, err := render.JSON(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"stages": []`, `"evidence": []`, `"secondary": []`, `"warnings": []`, `"root_cause": null`} {
		if !contains(string(out), field) {
			t.Errorf("JSON missing %q in:\n%s", field, out)
		}
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (stringIndex(s, sub) >= 0)
}

func stringIndex(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
