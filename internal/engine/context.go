package engine

import (
	"fmt"
	"strconv"

	"github.com/VarshaPednekar17/pathwhy/internal/graph"
)

// ContextInput is everything needed to decide the probe context, injected so it
// is testable without real process/env state.
type ContextInput struct {
	UIDFlag *int   // --uid, if given
	PIDFlag *int   // --pid, if given
	Trace   bool   // --trace
	SudoUID string // $SUDO_UID, "" if unset
	RealUID int    // getuid()
	EUID    int    // geteuid()
}

// ResolveContext decides which UID to probe as and records the privilege limits
// that apply, per spec §3 "Probe context". It returns the reported context, the
// effective probe UID (passed to `ip route get uid N`), and any warnings.
//
// UID precedence: --uid  >  $SUDO_UID  >  the current real UID.
//
// Limits (surfaced as warnings, not failures):
//   - Without privilege (euid != 0) we cannot drop to a different --uid for the
//     socket connect, so that probe runs as the current user; only the route
//     lookup honors the requested UID (via the uid argument). A per-uid nftables
//     skuid rule therefore may not be reproduced — relevant from Task 8 on.
//   - --pid here only sets the reported pid; taking proxy env / UID from that
//     process is Task 5.
func ResolveContext(in ContextInput) (graph.Context, *int, []graph.Warning) {
	var warnings []graph.Warning
	uid := in.RealUID

	if in.SudoUID != "" {
		if n, err := strconv.Atoi(in.SudoUID); err == nil {
			uid = n
		} else {
			warnings = append(warnings, graph.Warning{
				Stage: graph.StageContext, Code: "CTX_BAD_SUDO_UID",
				Summary: fmt.Sprintf("SUDO_UID=%q is not a number; using current uid %d", in.SudoUID, in.RealUID),
			})
		}
	}
	if in.UIDFlag != nil {
		uid = *in.UIDFlag
	}

	privileged := in.EUID == 0

	if in.UIDFlag != nil && !privileged && *in.UIDFlag != in.RealUID {
		warnings = append(warnings, graph.Warning{
			Stage: graph.StageContext, Code: "CTX_UID_NOT_DROPPED",
			Summary: fmt.Sprintf("not privileged: socket probe runs as uid %d, route lookups use uid %d", in.RealUID, uid),
		})
	}

	probeUID := uid
	return graph.Context{
		UID:        uid,
		PID:        in.PIDFlag,
		Privileged: privileged,
		Trace:      in.Trace,
	}, &probeUID, warnings
}
