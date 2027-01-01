// Package graph holds the data model for a pathwhy run: the path stages, the
// evidence collected, and the verdict. It is pure data plus small helpers; it
// imports nothing from the CLI or collectors so tests and renderers can build
// reports directly.
package graph

// SchemaVersion is the current version of the check-result JSON shape. It is
// emitted as "schema_version" and pinned by schema/check.schema.json.
const SchemaVersion = 1

// Stage names one step on the path from a process to a TCP service.
type Stage string

const (
	StageContext   Stage = "context"
	StageProxy     Stage = "proxy"
	StageDNS       Stage = "dns"
	StageRoute     Stage = "route"
	StageWireGuard Stage = "wireguard"
	StageNFTables  Stage = "nftables"
	StageMTU       Stage = "mtu"
	StageTCP       Stage = "tcp"
)

// CanonicalStages is the fixed order in which path stages are evaluated and
// displayed. `context` is tracked separately and is not one of these.
var CanonicalStages = []Stage{
	StageProxy, StageDNS, StageRoute, StageWireGuard, StageNFTables, StageMTU, StageTCP,
}

// Status is the state of a single stage.
type Status string

const (
	StatusOK       Status = "ok"
	StatusBroken   Status = "broken"
	StatusDegraded Status = "degraded"
	StatusUnknown  Status = "unknown"
	StatusSkipped  Status = "skipped"
)

// Verdict is the overall result of a check.
type Verdict string

const (
	VerdictOK           Verdict = "ok"
	VerdictBroken       Verdict = "broken"
	VerdictInconclusive Verdict = "inconclusive"
)

// Confidence grades how sure the engine is about a finding (spec §3).
type Confidence string

const (
	ConfidenceConfirmed Confidence = "confirmed"
	ConfidenceLikely    Confidence = "likely"
	ConfidenceSuspected Confidence = "suspected"
)

// EvidenceKind distinguishes observed state from an active probe result.
type EvidenceKind string

const (
	EvidenceState EvidenceKind = "state"
	EvidenceProbe EvidenceKind = "probe"
)

// Target is the host:port being checked.
type Target struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

// Context captures who the probe ran as and what it was allowed to do.
type Context struct {
	UID        int  `json:"uid"`
	PID        *int `json:"pid"` // null unless --pid was given
	Privileged bool `json:"privileged"`
	Trace      bool `json:"trace"`
}

// Evidence is one piece of collected state or one probe result.
type Evidence struct {
	ID     string       `json:"id"`
	Kind   EvidenceKind `json:"kind"`
	Source string       `json:"source"`
	Detail string       `json:"detail"`
}

// EvItem is an id-less evidence item a collector hands back to the engine, which
// assigns the id. Collectors share this shape so the engine absorbs them all the
// same way.
type EvItem struct {
	Kind   EvidenceKind
	Source string
	Detail string
}

// StageResult is a stage's status in the output, with an optional one-line
// human summary used by the text renderer.
type StageResult struct {
	ID      Stage  `json:"id"`
	Status  Status `json:"status"`
	Summary string `json:"summary,omitempty"`
}

// Finding is a diagnosis attached to a stage. The root cause and each entry in
// secondary are Findings. Evidence lists the ids of the evidence it cites.
type Finding struct {
	Stage      Stage      `json:"stage"`
	Code       string     `json:"code"`
	Confidence Confidence `json:"confidence"`
	Summary    string     `json:"summary"`
	Evidence   []string   `json:"evidence"`
	Suggestion string     `json:"suggestion"`
}

// Warning is a non-fatal issue: suspected state, or a failure on a non-primary
// resolved address (spec §3).
type Warning struct {
	Stage   Stage  `json:"stage"`
	Code    string `json:"code"`
	Summary string `json:"summary"`
}

// Report is the complete result of `pathwhy check`, and the thing the JSON and
// text renderers consume. Its JSON form is pinned by schema/check.schema.json.
type Report struct {
	SchemaVersion int           `json:"schema_version"`
	Target        Target        `json:"target"`
	Context       Context       `json:"context"`
	Verdict       Verdict       `json:"verdict"`
	RootCause     *Finding      `json:"root_cause"`              // null when ok/inconclusive
	LastOKStage   *Stage        `json:"last_ok_stage,omitempty"` // set only for inconclusive
	Stages        []StageResult `json:"stages"`
	Evidence      []Evidence    `json:"evidence"`
	Secondary     []Finding     `json:"secondary"`
	Warnings      []Warning     `json:"warnings"`
	DurationMs    int64         `json:"duration_ms"`
}

// Normalize makes empty slices non-nil so they marshal as [] not null, matching
// the schema and the spec's sample output. Call before rendering.
func (r *Report) Normalize() {
	if r.Stages == nil {
		r.Stages = []StageResult{}
	}
	if r.Evidence == nil {
		r.Evidence = []Evidence{}
	}
	if r.Secondary == nil {
		r.Secondary = []Finding{}
	}
	if r.Warnings == nil {
		r.Warnings = []Warning{}
	}
}

// EvidenceByID returns a lookup from evidence id to evidence, for renderers
// that resolve the ids a finding cites.
func (r *Report) EvidenceByID() map[string]Evidence {
	m := make(map[string]Evidence, len(r.Evidence))
	for _, e := range r.Evidence {
		m[e.ID] = e
	}
	return m
}
