// Package roe implements a machine-readable Rules-of-Engagement (RoE) scope
// gate with a fail-closed guarantee.
//
// Design ported (not copied) from BitterSecurity/Decepticon's
// decepticon_core.types.roe.MachineEnforcement (Apache License 2.0,
// https://github.com/BitterSecurity/Decepticon). The Python original is a set
// of dataclasses + evaluators; this is an independent Go reimplementation of
// the same rules and the same fail-closed invariant. No source was copied.
//
// Fail-closed invariant: absent state is never read as configured state. A
// zero-value Enforcement, or one parsed from nil/empty/malformed input, is
// Unconfigured, and every evaluator refuses it. EvaluateTarget additionally
// requires a non-empty InScope allowlist: an empty allowlist is a missing
// authorization, never an allow-all default.
//
// Evaluation order for a target: explicit out-of-scope denials and forbidden
// destinations are checked before the in-scope allowlist, so a denial can
// never be overridden by a broad allow rule.
package roe

import (
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"
)

// DefaultForbiddenDestinations are high-risk endpoints denied by default unless
// AllowCloudMetadata is explicitly set. Reaching a cloud-metadata service from
// an engagement is almost always an accident that exfiltrates credentials.
var DefaultForbiddenDestinations = []string{
	"169.254.169.254", // AWS/GCP/Azure IMDS (IPv4 link-local)
	"fd00:ec2::254",   // AWS IMDS (IPv6)
	"metadata.google.internal",
	"metadata.azure.com",
	"100.100.100.200", // Alibaba Cloud metadata
}

// DefaultSensitiveTLDs are categorical high-collateral TLDs denied by default
// unless AllowSensitiveTLDs is explicitly set. A typo or an over-broad glob that
// wanders onto a government/military/education host turns an authorized
// engagement into a law-enforcement incident, so the operator must opt in.
var DefaultSensitiveTLDs = []string{".gov", ".mil", ".edu", ".int"}

// Decision is the result of an evaluation. Allowed is only ever true when the
// ruleset is configured and the subject passed every check.
type Decision struct {
	Allowed bool
	Reason  string
}

func allow() Decision             { return Decision{Allowed: true, Reason: "in scope"} }
func deny(reason string) Decision { return Decision{Allowed: false, Reason: reason} }

// ScopeRule is one in-scope or out-of-scope entry.
type ScopeRule struct {
	Pattern string `json:"pattern"`
	Kind    string `json:"kind,omitempty"` // "auto" (default) | host | ip | cidr | domain-glob
}

// UnmarshalJSON accepts either the object form {"pattern":"…","kind":"…"} or the
// bare-string shorthand "…" (Decepticon's roe.json writes in_scope/out_of_scope
// as plain strings). Without this, a string entry fails to decode into the struct
// and FromJSON fails the WHOLE document closed — silently dropping a scope the
// operator did configure.
func (r *ScopeRule) UnmarshalJSON(data []byte) error {
	if s := strings.TrimSpace(string(data)); s != "" && s[0] == '"' {
		var pat string
		if err := json.Unmarshal(data, &pat); err != nil {
			return err
		}
		r.Pattern, r.Kind = pat, ""
		return nil
	}
	type alias ScopeRule // avoid recursing into this method
	var a alias
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	*r = ScopeRule(a)
	return nil
}

// ResolvedKind classifies an "auto" rule into ip, cidr, domain-glob, or host.
func (r ScopeRule) ResolvedKind() string {
	if r.Kind != "" && r.Kind != "auto" {
		return r.Kind
	}
	p := strings.TrimSpace(r.Pattern)
	if _, _, err := net.ParseCIDR(p); err == nil {
		return "cidr"
	}
	if net.ParseIP(p) != nil {
		return "ip"
	}
	if strings.ContainsAny(p, "*?") {
		return "domain-glob"
	}
	return "host"
}

// Enforcement is the runtime-enforceable RoE ruleset.
type Enforcement struct {
	// configured is true only when a real ruleset was supplied. The zero value
	// is Unconfigured, so a missing/malformed RoE is fail-closed.
	configured bool

	InScope                  []ScopeRule
	OutOfScope               []ScopeRule
	ForbiddenDestinations    []string
	ForbiddenCommandPatterns []string
	AllowCloudMetadata       bool
	AllowSensitiveTLDs       bool
	AuthorizedWindows        []TimeWindow
	BlackoutWindows          []TimeWindow

	cmdRE []*regexp.Regexp // compiled ForbiddenCommandPatterns
}

// TimeWindow is a closed [Start, End] interval.
type TimeWindow struct {
	Start time.Time
	End   time.Time
}

// Configured reports whether a real ruleset was supplied. An unconfigured
// ruleset refuses every gated subject.
func (e *Enforcement) Configured() bool { return e != nil && e.configured }

// document is the JSON shape of plan/roe.json's machine_enforcement block.
type document struct {
	MachineEnforcement *machineBlock `json:"machine_enforcement"`
}

type machineBlock struct {
	InScope                  []ScopeRule `json:"in_scope"`
	OutOfScope               []ScopeRule `json:"out_of_scope"`
	ForbiddenDestinations    []string    `json:"forbidden_destinations"`
	ForbiddenCommandPatterns []string    `json:"forbidden_command_patterns"`
	AllowCloudMetadata       bool        `json:"allow_cloud_metadata"`
	AllowSensitiveTLDs       bool        `json:"allow_sensitive_tlds"`
	AuthorizedWindows        [][2]string `json:"authorized_windows"`
	BlackoutWindows          [][2]string `json:"blackout_windows"`
}

// FromJSON parses a whole plan/roe.json document. Missing, empty, or malformed
// input returns an Unconfigured ruleset (never an error): bad operator input is
// fail-closed, not fatal.
func FromJSON(data []byte) *Enforcement {
	var doc document
	if len(data) == 0 || json.Unmarshal(data, &doc) != nil || doc.MachineEnforcement == nil {
		return &Enforcement{}
	}
	return fromBlock(doc.MachineEnforcement)
}

// FromBlockJSON parses just a machine_enforcement block (no wrapping document).
func FromBlockJSON(data []byte) *Enforcement {
	var b machineBlock
	if len(data) == 0 || json.Unmarshal(data, &b) != nil {
		return &Enforcement{}
	}
	return fromBlock(&b)
}

func fromBlock(b *machineBlock) *Enforcement {
	e := &Enforcement{
		InScope:                  cleanRules(b.InScope),
		OutOfScope:               cleanRules(b.OutOfScope),
		ForbiddenDestinations:    cleanStrings(b.ForbiddenDestinations),
		ForbiddenCommandPatterns: cleanStrings(b.ForbiddenCommandPatterns),
		AllowCloudMetadata:       b.AllowCloudMetadata,
		AllowSensitiveTLDs:       b.AllowSensitiveTLDs,
		AuthorizedWindows:        parseWindows(b.AuthorizedWindows),
		BlackoutWindows:          parseWindows(b.BlackoutWindows),
	}
	e.configured = len(e.InScope) > 0 || len(e.OutOfScope) > 0 ||
		len(e.ForbiddenDestinations) > 0 || len(e.ForbiddenCommandPatterns) > 0 ||
		len(e.AuthorizedWindows) > 0 || len(e.BlackoutWindows) > 0
	for _, p := range e.ForbiddenCommandPatterns {
		if re, err := regexp.Compile(p); err == nil {
			e.cmdRE = append(e.cmdRE, re)
		}
	}
	return e
}

func cleanRules(in []ScopeRule) []ScopeRule {
	out := make([]ScopeRule, 0, len(in))
	for _, r := range in {
		r.Pattern = strings.TrimSpace(r.Pattern)
		if r.Pattern == "" {
			continue
		}
		r.Kind = strings.ToLower(strings.TrimSpace(r.Kind))
		out = append(out, r)
	}
	return out
}

func cleanStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func parseWindows(in [][2]string) []TimeWindow {
	out := make([]TimeWindow, 0, len(in))
	for _, w := range in {
		start, err1 := time.Parse(time.RFC3339, strings.TrimSpace(w[0]))
		end, err2 := time.Parse(time.RFC3339, strings.TrimSpace(w[1]))
		if err1 != nil || err2 != nil || end.Before(start) {
			continue
		}
		out = append(out, TimeWindow{Start: start, End: end})
	}
	return out
}

// EvaluateTarget decides whether a host (hostname or IP) is in scope. It is
// fail-closed: an unconfigured ruleset, an empty in-scope allowlist, or a blank
// host is denied. Denials (out-of-scope, forbidden destinations, sensitive
// TLDs) are checked before the allowlist.
func (e *Enforcement) EvaluateTarget(host string) Decision {
	if !e.Configured() {
		return deny("RoE unconfigured (fail-closed)")
	}
	host = normalizeHost(host)
	if host == "" {
		return deny("empty target")
	}
	if len(e.InScope) == 0 {
		return deny("empty in-scope allowlist (fail-closed)")
	}

	// Forbidden destinations (cloud metadata etc.) unless explicitly allowed.
	if !e.AllowCloudMetadata {
		for _, d := range forbiddenDestList(e) {
			if hostMatches(host, d) {
				return deny("forbidden destination: " + d)
			}
		}
	}
	// Sensitive TLDs unless explicitly allowed.
	if !e.AllowSensitiveTLDs && net.ParseIP(host) == nil {
		for _, tld := range DefaultSensitiveTLDs {
			if strings.HasSuffix(host, tld) {
				return deny("sensitive TLD denied by default: " + tld)
			}
		}
	}
	// Explicit out-of-scope denials precede the allowlist.
	for _, r := range e.OutOfScope {
		if ruleMatches(r, host) {
			return deny("explicitly out of scope: " + r.Pattern)
		}
	}
	// In-scope allowlist.
	for _, r := range e.InScope {
		if ruleMatches(r, host) {
			return allow()
		}
	}
	return deny("not in the in-scope allowlist")
}

// EvaluateCommand denies a command that matches any forbidden-command regex.
// Fail-closed when unconfigured.
func (e *Enforcement) EvaluateCommand(cmd string) Decision {
	if !e.Configured() {
		return deny("RoE unconfigured (fail-closed)")
	}
	for i, re := range e.cmdRE {
		if re.MatchString(cmd) {
			return deny("matches forbidden command pattern: " + e.ForbiddenCommandPatterns[i])
		}
	}
	return allow()
}

// WithinWindow reports whether t falls inside an authorized window and outside
// every blackout window. With no authorized windows configured, time is not
// gated and only blackout windows apply. Fail-closed when unconfigured.
func (e *Enforcement) WithinWindow(t time.Time) Decision {
	if !e.Configured() {
		return deny("RoE unconfigured (fail-closed)")
	}
	for _, w := range e.BlackoutWindows {
		if !t.Before(w.Start) && !t.After(w.End) {
			return deny("inside a blackout window")
		}
	}
	if len(e.AuthorizedWindows) == 0 {
		return allow()
	}
	for _, w := range e.AuthorizedWindows {
		if !t.Before(w.Start) && !t.After(w.End) {
			return allow()
		}
	}
	return deny("outside every authorized window")
}

// forbiddenDestList returns the configured forbidden destinations plus the
// built-in cloud-metadata defaults.
func forbiddenDestList(e *Enforcement) []string {
	out := make([]string, 0, len(e.ForbiddenDestinations)+len(DefaultForbiddenDestinations))
	out = append(out, DefaultForbiddenDestinations...)
	out = append(out, e.ForbiddenDestinations...)
	return out
}

// normalizeHost lowercases, strips a scheme/port/path, and trims a trailing dot.
func normalizeHost(raw string) string {
	h := strings.TrimSpace(strings.ToLower(raw))
	if h == "" {
		return ""
	}
	if strings.Contains(h, "://") {
		if i := strings.Index(h, "://"); i >= 0 {
			h = h[i+3:]
		}
	}
	// strip path/query
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	// strip port, but not for bare IPv6 (which contains colons)
	if net.ParseIP(h) == nil {
		if host, _, err := net.SplitHostPort(h); err == nil {
			h = host
		} else if i := strings.LastIndex(h, ":"); i >= 0 && !strings.Contains(h[:i], ":") {
			h = h[:i]
		}
	}
	return strings.TrimSuffix(h, ".")
}

// ruleMatches reports whether host satisfies rule r, per r's resolved kind.
func ruleMatches(r ScopeRule, host string) bool {
	switch r.ResolvedKind() {
	case "cidr":
		return ipInCIDR(host, r.Pattern)
	case "ip":
		return net.ParseIP(host) != nil && net.ParseIP(host).Equal(net.ParseIP(r.Pattern))
	case "domain-glob":
		return domainGlobMatches(r.Pattern, host)
	default: // host / domain
		return hostMatches(host, r.Pattern)
	}
}

// hostMatches is an exact host or domain-suffix match (host == pat or a
// subdomain of pat). IPs compare by value.
func hostMatches(host, pat string) bool {
	pat = normalizeHost(pat)
	if pat == "" {
		return false
	}
	if ip := net.ParseIP(pat); ip != nil {
		hip := net.ParseIP(host)
		return hip != nil && hip.Equal(ip)
	}
	return host == pat || strings.HasSuffix(host, "."+pat)
}

func ipInCIDR(host, cidr string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return false
	}
	return ipnet.Contains(ip)
}

// domainGlobMatches matches a single-label-aware glob where * matches within a
// label (not across dots) and ? matches one non-dot char. A leading "*." also
// matches the apex. Example: *.example.com matches a.example.com and
// example.com; api-* matches api-1 but not api.x.
func domainGlobMatches(pattern, host string) bool {
	pattern = normalizeHost(pattern)
	if pattern == "" {
		return false
	}
	if strings.HasPrefix(pattern, "*.") {
		apex := pattern[2:]
		if host == apex {
			return true
		}
	}
	return globLabel(pattern, host)
}

// globLabel matches pattern against s where '*' matches any run of non-dot
// characters and '?' matches a single non-dot character; dots must align.
func globLabel(pattern, s string) bool {
	// dynamic programming over bytes, treating '.' as a hard separator
	pi, si := 0, 0
	star, mark := -1, 0
	for si < len(s) {
		if pi < len(pattern) && (pattern[pi] == '?' && s[si] != '.' || pattern[pi] == s[si]) {
			pi++
			si++
		} else if pi < len(pattern) && pattern[pi] == '*' {
			star = pi
			mark = si
			pi++
		} else if star >= 0 {
			if s[mark] == '.' {
				return false
			}
			pi = star + 1
			mark++
			si = mark
		} else {
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}

// Summarize renders a short human-readable review of the ruleset, for the
// confirmation step shown to an operator before authorization.
func (e *Enforcement) Summarize() string {
	if !e.Configured() {
		return "RoE: UNCONFIGURED (fail-closed — gated operations refused)"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "in-scope (%d):\n", len(e.InScope))
	for _, r := range e.InScope {
		fmt.Fprintf(&b, "  + %s [%s]\n", r.Pattern, r.ResolvedKind())
	}
	if len(e.OutOfScope) > 0 {
		fmt.Fprintf(&b, "out-of-scope (%d):\n", len(e.OutOfScope))
		for _, r := range e.OutOfScope {
			fmt.Fprintf(&b, "  - %s [%s]\n", r.Pattern, r.ResolvedKind())
		}
	}
	fmt.Fprintf(&b, "cloud metadata: %s; sensitive TLDs: %s\n",
		allowedWord(e.AllowCloudMetadata), allowedWord(e.AllowSensitiveTLDs))
	if len(e.AuthorizedWindows) > 0 {
		fmt.Fprintf(&b, "authorized windows: %d\n", len(e.AuthorizedWindows))
	}
	return b.String()
}

func allowedWord(b bool) string {
	if b {
		return "allowed"
	}
	return "denied"
}
