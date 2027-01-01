// Package render turns a graph.Report into the text and JSON output of
// `pathwhy check`. Both renderers are pure functions of the report.
package render

import (
	"bytes"
	"encoding/json"

	"github.com/VarshaPednekar17/pathwhy/internal/graph"
)

// JSON renders the report as the canonical indented JSON document, terminated
// by a newline. It normalizes empty slices to [] first. Output is
// deterministic: field order follows the struct, and no map iteration is used.
func JSON(r *graph.Report) ([]byte, error) {
	r.Normalize()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
