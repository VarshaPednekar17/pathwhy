package snapshot

import (
	"fmt"
	"sort"
	"strings"
)

// Op is the kind of change to one object.
type Op string

const (
	OpAdd    Op = "add"
	OpRemove Op = "remove"
	OpModify Op = "modify"
)

// Change is one difference between two snapshots. Related marks a change that
// touches an object on the target's path; it is a relevance hint, not proof of
// cause.
type Change struct {
	Stage   string `json:"stage"`
	Op      Op     `json:"op"`
	Path    string `json:"path"`
	Before  string `json:"before,omitempty"`
	After   string `json:"after,omitempty"`
	Related bool   `json:"related"`
}

// DiffResult is the full comparison.
type DiffResult struct {
	SchemaVersion int      `json:"schema_version"`
	Target        string   `json:"target,omitempty"`
	Changes       []Change `json:"changes"`
	Incomplete    []string `json:"incomplete"`
}

// entry is one flattened object: a stage, a stable path, and a comparable value.
type entry struct {
	stage string
	value string
}

// Diff compares before and after. target (optional "host:port") drives related
// marking: a change is related when it references the target's address or the
// device that routes to it. incomplete names any AFTER collector that was
// unavailable, so a missing source is reported, never guessed as "no change".
func Diff(before, after *Snapshot, target string, incomplete []string) DiffResult {
	res := DiffResult{SchemaVersion: SchemaVersion, Target: target, Changes: []Change{}, Incomplete: incomplete}
	if res.Incomplete == nil {
		res.Incomplete = []string{}
	}
	b := flatten(before)
	a := flatten(after)
	tokens := relatedTokens(after, target)

	// Stable path set across both snapshots.
	paths := map[string]bool{}
	for p := range b {
		paths[p] = true
	}
	for p := range a {
		paths[p] = true
	}
	ordered := make([]string, 0, len(paths))
	for p := range paths {
		ordered = append(ordered, p)
	}
	sort.Strings(ordered)

	for _, p := range ordered {
		be, inB := b[p]
		ae, inA := a[p]
		switch {
		case inB && inA && be.value != ae.value:
			res.Changes = append(res.Changes, Change{Stage: ae.stage, Op: OpModify, Path: p, Before: be.value, After: ae.value, Related: related(p, be.value, ae.value, tokens)})
		case inA && !inB:
			res.Changes = append(res.Changes, Change{Stage: ae.stage, Op: OpAdd, Path: p, After: ae.value, Related: related(p, "", ae.value, tokens)})
		case inB && !inA:
			res.Changes = append(res.Changes, Change{Stage: be.stage, Op: OpRemove, Path: p, Before: be.value, Related: related(p, be.value, "", tokens)})
		}
	}
	return res
}

// Changed reports whether the diff found any change (the exit-code signal).
func (d DiffResult) Changed() bool { return len(d.Changes) > 0 }

// flatten renders a snapshot's state as a path->entry map. Paths are stable so
// the same object lines up across snapshots.
func flatten(s *Snapshot) map[string]entry {
	m := map[string]entry{}
	if s == nil {
		return m
	}
	st := s.State
	for _, l := range st.Links {
		m["link/"+l.Name] = entry{"link", fmt.Sprintf("mtu=%d", l.MTU)}
	}
	for _, r := range st.Rules {
		m[fmt.Sprintf("rule/%05d/%s", r.Priority, r.Dst)] = entry{"route", ruleValue(r)}
	}
	for _, r := range st.Routes {
		m[fmt.Sprintf("route/%s/%s", nonEmpty(r.Dst, "-"), nonEmpty(r.Table, "main"))] = entry{"route", routeValue(r)}
	}
	for _, d := range st.DNS {
		m["dns/"+d.Link] = entry{"dns", "servers=" + strings.Join(d.Servers, ",") + " domains=" + strings.Join(d.Domains, ",")}
	}
	for _, p := range st.NM {
		m["nm/"+p.Name] = entry{"nm", fmt.Sprintf("device=%s ignore_auto_dns=%t never_default=%t mtu=%d", p.Device, p.IgnoreAutoDNS, p.NeverDefault, p.MTU)}
	}
	for _, dev := range st.WireGuard {
		for _, pr := range dev.Peers {
			base := "wireguard/" + dev.Name + "/peer/" + pr.PubFingerprint
			m[base+"/allowed_ips"] = entry{"wireguard", strings.Join(pr.AllowedIPs, ",")}
			if pr.Endpoint != "" {
				m[base+"/endpoint"] = entry{"wireguard", pr.Endpoint}
			}
		}
	}
	for _, r := range st.NFT {
		m[fmt.Sprintf("nft/%s/%s/%s/%s", r.Family, r.Table, r.Chain, r.Expr)] = entry{"nftables", r.Expr}
	}
	for k, v := range st.Proxy {
		m["proxy/"+k] = entry{"proxy", v}
	}
	return m
}

func ruleValue(r Rule) string {
	return fmt.Sprintf("src=%s dst=%s table=%s action=%s", nonEmpty(r.Src, "all"), nonEmpty(r.Dst, "-"), nonEmpty(r.Table, "-"), nonEmpty(r.Action, "-"))
}

func routeValue(r Route) string {
	return fmt.Sprintf("dev=%s via=%s type=%s prefsrc=%s", nonEmpty(r.Dev, "-"), nonEmpty(r.Gateway, "-"), nonEmpty(r.Type, "unicast"), nonEmpty(r.PrefSrc, "-"))
}

// relatedTokens are the strings that mark a change as touching the target's
// path: the target address and the device that routes to it (from AFTER).
func relatedTokens(after *Snapshot, target string) []string {
	if target == "" || after == nil {
		return nil
	}
	host := target
	if i := strings.LastIndex(target, ":"); i > 0 {
		host = strings.Trim(target[:i], "[]")
	}
	toks := []string{host}
	// Find the egress device for a route to this address.
	for _, r := range after.State.Routes {
		if r.Dst == host && r.Dev != "" {
			toks = append(toks, r.Dev)
		}
	}
	// Fall back to the default route's device.
	if len(toks) == 1 {
		for _, r := range after.State.Routes {
			if (r.Dst == "default" || r.Dst == "") && r.Dev != "" {
				toks = append(toks, r.Dev)
			}
		}
	}
	return toks
}

func related(path, before, after string, tokens []string) bool {
	hay := path + " " + before + " " + after
	for _, t := range tokens {
		if t != "" && strings.Contains(hay, t) {
			return true
		}
	}
	return false
}

func nonEmpty(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// RenderText renders a diff the way the spec shows it: RELATED first, then OTHER,
// then a short target line.
func RenderText(d DiffResult) string {
	var b strings.Builder
	var rel, other []Change
	for _, c := range d.Changes {
		if c.Related {
			rel = append(rel, c)
		} else {
			other = append(other, c)
		}
	}
	if d.Target != "" {
		fmt.Fprintf(&b, "RELATED to %s\n", d.Target)
	} else {
		b.WriteString("RELATED\n")
	}
	writeChanges(&b, rel)
	b.WriteString("OTHER\n")
	writeChanges(&b, other)
	if len(d.Incomplete) > 0 {
		fmt.Fprintf(&b, "\nincomplete: %s (not compared)\n", strings.Join(d.Incomplete, ", "))
	}
	if !d.Changed() {
		b.WriteString("\nno meaningful change\n")
	}
	return b.String()
}

func writeChanges(b *strings.Builder, cs []Change) {
	sign := map[Op]string{OpAdd: "+", OpRemove: "-", OpModify: "~"}
	for _, c := range cs {
		switch c.Op {
		case OpModify:
			fmt.Fprintf(b, "  %s %s %s  %s -> %s\n", sign[c.Op], c.Stage, c.Path, c.Before, c.After)
		case OpAdd:
			fmt.Fprintf(b, "  %s %s %s  %s\n", sign[c.Op], c.Stage, c.Path, c.After)
		case OpRemove:
			fmt.Fprintf(b, "  %s %s %s  %s\n", sign[c.Op], c.Stage, c.Path, c.Before)
		}
	}
}
