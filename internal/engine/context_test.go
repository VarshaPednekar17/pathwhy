package engine

import (
	"testing"

	"github.com/VarshaPednekar17/pathwhy/internal/graph"
)

func TestResolveContext(t *testing.T) {
	ptr := func(i int) *int { return &i }

	t.Run("default to current uid", func(t *testing.T) {
		c, probe, w := ResolveContext(ContextInput{RealUID: 1000, EUID: 1000})
		if c.UID != 1000 || *probe != 1000 || len(w) != 0 {
			t.Errorf("uid=%d probe=%d warns=%d", c.UID, *probe, len(w))
		}
		if c.Privileged {
			t.Error("euid 1000 is not privileged")
		}
	})

	t.Run("SUDO_UID wins over current", func(t *testing.T) {
		c, _, _ := ResolveContext(ContextInput{SudoUID: "1000", RealUID: 0, EUID: 0})
		if c.UID != 1000 || !c.Privileged {
			t.Errorf("uid=%d privileged=%v, want 1000/true", c.UID, c.Privileged)
		}
	})

	t.Run("--uid wins over SUDO_UID", func(t *testing.T) {
		c, probe, _ := ResolveContext(ContextInput{UIDFlag: ptr(1500), SudoUID: "1000", RealUID: 0, EUID: 0})
		if c.UID != 1500 || *probe != 1500 {
			t.Errorf("uid=%d probe=%d, want 1500", c.UID, *probe)
		}
	})

	t.Run("malformed SUDO_UID warns and falls back", func(t *testing.T) {
		c, _, w := ResolveContext(ContextInput{SudoUID: "notanum", RealUID: 1000, EUID: 1000})
		if c.UID != 1000 {
			t.Errorf("uid=%d, want fallback 1000", c.UID)
		}
		if !hasWarn(w, "CTX_BAD_SUDO_UID") {
			t.Errorf("expected CTX_BAD_SUDO_UID warning, got %+v", w)
		}
	})

	t.Run("unprivileged --uid cannot be dropped -> warn", func(t *testing.T) {
		_, _, w := ResolveContext(ContextInput{UIDFlag: ptr(1500), RealUID: 1000, EUID: 1000})
		if !hasWarn(w, "CTX_UID_NOT_DROPPED") {
			t.Errorf("expected CTX_UID_NOT_DROPPED warning, got %+v", w)
		}
	})
}

func hasWarn(ws []graph.Warning, code string) bool {
	for _, w := range ws {
		if w.Code == code {
			return true
		}
	}
	return false
}
