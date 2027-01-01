package snapshot

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
)

// Marshal renders the snapshot as indented JSON (the file format). HTML escaping
// is disabled so redacted markers like "<redacted>" and characters in addresses
// stay readable rather than becoming \u003c escapes.
func Marshal(s *Snapshot) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(s); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// MarshalDiff renders a diff result as JSON, without HTML escaping.
func MarshalDiff(d DiffResult) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(d); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Write saves the snapshot to path with mode 0600 (it may carry redacted proxy
// settings and network topology). A 0600 create-or-truncate keeps it private.
func Write(path string, s *Snapshot) error {
	b, err := Marshal(s)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(b); err != nil {
		return err
	}
	// Enforce 0600 even if the file pre-existed with looser permissions.
	return os.Chmod(path, 0o600)
}

// Load reads and parses a snapshot file.
func Load(path string) (*Snapshot, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s Snapshot
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("parse snapshot %s: %w", path, err)
	}
	if s.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("snapshot %s has schema_version %d, want %d", path, s.SchemaVersion, SchemaVersion)
	}
	return &s, nil
}
