package render_test

import (
	"bytes"
	"os"
	"testing"

	"github.com/VarshaPednekar17/pathwhy/internal/render"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

const schemaPath = "../../schema/check.schema.json"

func loadSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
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
		t.Fatalf("add schema resource: %v", err)
	}
	sch, err := c.Compile(schemaPath)
	if err != nil {
		t.Fatalf("compile schema: %v", err)
	}
	return sch
}

func instance(t *testing.T, b []byte) any {
	t.Helper()
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("parse instance: %v", err)
	}
	return v
}

func TestRenderedJSONValidatesAgainstSchema(t *testing.T) {
	sch := loadSchema(t)
	for _, f := range fixtures {
		t.Run(f.name, func(t *testing.T) {
			out, err := render.JSON(f.report())
			if err != nil {
				t.Fatalf("JSON: %v", err)
			}
			if err := sch.Validate(instance(t, out)); err != nil {
				t.Errorf("rendered JSON failed schema:\n%v\n--- doc ---\n%s", err, out)
			}
		})
	}
}

func TestSchemaRejectsBadDocuments(t *testing.T) {
	sch := loadSchema(t)
	bad := map[string]string{
		"wrong schema_version": `{"schema_version":2,"target":{"host":"h","port":1},"context":{"uid":0,"pid":null,"privileged":false,"trace":false},"verdict":"ok","root_cause":null,"stages":[],"evidence":[],"secondary":[],"warnings":[],"duration_ms":0}`,
		"bad verdict":          `{"schema_version":1,"target":{"host":"h","port":1},"context":{"uid":0,"pid":null,"privileged":false,"trace":false},"verdict":"maybe","root_cause":null,"stages":[],"evidence":[],"secondary":[],"warnings":[],"duration_ms":0}`,
		"unknown stage id":     `{"schema_version":1,"target":{"host":"h","port":1},"context":{"uid":0,"pid":null,"privileged":false,"trace":false},"verdict":"ok","root_cause":null,"stages":[{"id":"banana","status":"ok"}],"evidence":[],"secondary":[],"warnings":[],"duration_ms":0}`,
		"missing duration_ms":  `{"schema_version":1,"target":{"host":"h","port":1},"context":{"uid":0,"pid":null,"privileged":false,"trace":false},"verdict":"ok","root_cause":null,"stages":[],"evidence":[],"secondary":[],"warnings":[]}`,
		"extra property":       `{"schema_version":1,"target":{"host":"h","port":1},"context":{"uid":0,"pid":null,"privileged":false,"trace":false},"verdict":"ok","root_cause":null,"stages":[],"evidence":[],"secondary":[],"warnings":[],"duration_ms":0,"surprise":true}`,
		"port out of range":    `{"schema_version":1,"target":{"host":"h","port":99999},"context":{"uid":0,"pid":null,"privileged":false,"trace":false},"verdict":"ok","root_cause":null,"stages":[],"evidence":[],"secondary":[],"warnings":[],"duration_ms":0}`,
	}
	for name, doc := range bad {
		t.Run(name, func(t *testing.T) {
			if err := sch.Validate(instance(t, []byte(doc))); err == nil {
				t.Errorf("expected schema to reject %q, but it passed", name)
			}
		})
	}
}
