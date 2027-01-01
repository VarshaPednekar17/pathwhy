package engine_test

import (
	"bytes"
	"os"
	"syscall"
	"testing"

	"github.com/VarshaPednekar17/pathwhy/internal/collect/socket"
	"github.com/VarshaPednekar17/pathwhy/internal/render"
	"github.com/VarshaPednekar17/pathwhy/internal/sys"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

const schemaPath = "../../schema/check.schema.json"

// TestEngineOutputValidatesAgainstSchema renders real engine reports (including
// one with a populated secondary[] and one inconclusive with last_ok_stage) and
// checks them against the published JSON schema.
func TestEngineOutputValidatesAgainstSchema(t *testing.T) {
	raw, err := os.ReadFile(schemaPath)
	if err != nil {
		t.Fatalf("read schema: %v", err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("parse schema: %v", err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource(schemaPath, doc); err != nil {
		t.Fatal(err)
	}
	sch, err := c.Compile(schemaPath)
	if err != nil {
		t.Fatalf("compile schema: %v", err)
	}

	okRoute := sys.Result{Stdout: []byte(`[{"dst":"10.8.0.20","dev":"wg0","prefsrc":"10.8.0.2"}]`)}
	cases := map[string]struct {
		route sys.Result
		dial  socket.Outcome
	}{
		"f05_blackhole_with_secondary": {
			sys.Result{Stdout: []byte(`[{"type":"blackhole","dst":"10.8.0.20","dev":"lo","table":"100"}]`)},
			socket.Outcome{Errno: syscall.ENETUNREACH},
		},
		"f10_refused":  {okRoute, socket.Outcome{Errno: syscall.ECONNREFUSED}},
		"c05_ok":       {okRoute, socket.Outcome{OK: true, DurationMs: 12}},
		"inconclusive": {okRoute, socket.Outcome{Timeout: true, DurationMs: 5000}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			rep := runEngine(t, tc.route, tc.dial)
			out, err := render.JSON(rep)
			if err != nil {
				t.Fatal(err)
			}
			inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(out))
			if err != nil {
				t.Fatal(err)
			}
			if err := sch.Validate(inst); err != nil {
				t.Errorf("engine output failed schema:\n%v\n--- doc ---\n%s", err, out)
			}
		})
	}
}
