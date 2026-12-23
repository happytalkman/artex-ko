// Package roe implements the rules-of-engagement authorization boundary that
// ARTEX applies before a worker tool call may reach the network: it extracts the
// destinations named in a tool input and judges them against the task's
// registered test scope (the task_scope table; see db/task_scope.go).
//
// The layer is a guardrail against drift — an agent following a redirect,
// pivoting to a newly discovered host, or mistyping an address — not a sandbox.
// Only destinations written literally in the inspected input are judged; hosts
// that arrive through shell variables, target files, or already-written scripts
// are not resolved here.
package roe

import (
	"encoding/json"
	"net"
	"regexp"
	"strconv"
	"strings"
)

// Entry is one authorization rule. Each field that is set authorizes its own
// kind of destination; the policy builders set exactly one.
type Entry struct {
	// RootDomain authorizes the domain itself and every subdomain beneath it.
	RootDomain string `json:"root_domain,omitempty"`
	// Host authorizes one exact host name (or IP literal).
	Host string `json:"host,omitempty"`
	// Net is a CIDR; an IP destination must fall inside it, and a CIDR
	// destination must be wholly contained by it.
	Net string `json:"net,omitempty"`
}

// Policy is the authorization scope resolved for one task.
type Policy struct {
	// Enforce is false for tasks whose scope is not enforced (the default);
	// every destination is then allowed.
	Enforce bool `json:"enforce"`
	// Basis names the task_scope rows the entries were built from: "manual"
	// when the operator registered at least one row, otherwise "agent". The
	// plan agent's own registrations are trusted only when the operator
	// registered nothing.
	Basis   string  `json:"basis,omitempty"`
	Entries []Entry `json:"entries,omitempty"`
	// Exclude names targets the operator put off limits. It overrides Entries
	// and the utility hosts.
	Exclude []Entry `json:"exclude,omitempty"`
	// Window is when the authorized targets may be reached at all.
	Window Window `json:"window"`
}

// Class is a policy's verdict on one destination.
type Class int

const (
	// Denied means the destination is outside the authorized scope.
	Denied Class = iota
	// Allowed means an authorized entry covers the destination.
	Allowed
	// Ignored means the destination is the agent's own machine or a utility
	// host: reachable regardless of scope, and never counted as a target.
	Ignored
	// Excluded means the operator put the destination off limits.
	Excluded
)

// Classify judges one destination: a host name, an IP literal, or a CIDR.
func (p Policy) Classify(dest string) Class {
	dest = normalize(dest)
	if dest == "" {
		return Denied
	}
	if p.excludes(dest) {
		return Excluded
	}
	if isLocal(dest) || isUtility(dest) {
		return Ignored
	}
	if isMetadata(dest) && !p.names(dest) {
		return Denied
	}
	if strings.Contains(dest, "/") {
		if p.coversCIDR(dest) {
			return Allowed
		}
		return Denied
	}
	ip := net.ParseIP(dest)
	for _, e := range p.Entries {
		switch {
		case e.Net != "" && ip != nil && netContains(e.Net, ip):
			return Allowed
		case e.Host != "" && normalize(e.Host) == dest:
			return Allowed
		case e.RootDomain != "" && underRoot(dest, normalize(e.RootDomain)):
			return Allowed
		}
	}
	return Denied
}

// excludes reports whether an excluded entry covers dest. A CIDR destination is
// excluded as soon as it overlaps an excluded address: scanning it would reach
// that address.
func (p Policy) excludes(dest string) bool {
	ip := net.ParseIP(dest)
	_, destNet, _ := net.ParseCIDR(dest)
	for _, e := range p.Exclude {
		if e.RootDomain != "" && underRoot(dest, normalize(e.RootDomain)) || e.Host != "" && normalize(e.Host) == dest {
			return true
		}
		if e.Net == "" {
			continue
		}
		_, excluded, err := net.ParseCIDR(e.Net)
		if err != nil {
			continue
		}
		if ip != nil && excluded.Contains(ip) {
			return true
		}
		if destNet != nil && (excluded.Contains(destNet.IP) || destNet.Contains(excluded.IP)) {
			return true
		}
	}
	return false
}

// Cloud metadata endpoints hand out the credentials of the machine that asks,
// which is the agent's own. A broad authorized range or domain that happens to
// contain one does not authorize it; the entry has to name it (Policy.names).
var (
	metadataIPs = []net.IP{
		net.ParseIP("169.254.169.254"), // AWS, GCP, Azure and others
		net.ParseIP("169.254.170.2"),   // AWS ECS task credentials
		net.ParseIP("fd00:ec2::254"),   // AWS over IPv6
		net.ParseIP("100.100.100.200"), // Alibaba Cloud
	}
	metadataHosts = map[string]bool{
		"metadata.google.internal": true, "metadata.goog": true, "metadata.azure.com": true,
	}
)

// isMetadata reports whether dest is, or is a CIDR containing, a metadata
// endpoint.
func isMetadata(dest string) bool {
	if metadataHosts[dest] {
		return true
	}
	ip := net.ParseIP(dest)
	_, destNet, _ := net.ParseCIDR(dest)
	for _, m := range metadataIPs {
		if ip != nil && ip.Equal(m) || destNet != nil && destNet.Contains(m) {
			return true
		}
	}
	return false
}

// names reports whether an entry is exactly dest, a single host or address,
// rather than a wider range or parent domain that contains it.
func (p Policy) names(dest string) bool {
	ip := net.ParseIP(dest)
	for _, e := range p.Entries {
		if normalize(e.Host) == dest || normalize(e.RootDomain) == dest {
			return true
		}
		if _, n, err := net.ParseCIDR(e.Net); err == nil && ip != nil {
			if ones, bits := n.Mask.Size(); ones == bits && n.IP.Equal(ip) {
				return true
			}
		}
	}
	return false
}

func normalize(host string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
}

// underRoot reports whether host is root or one of its subdomains.
func underRoot(host, root string) bool {
	return root != "" && (host == root || strings.HasSuffix(host, "."+root))
}

func netContains(cidr string, ip net.IP) bool {
	_, ipnet, err := net.ParseCIDR(cidr)
	return err == nil && ipnet.Contains(ip)
}

// coversCIDR reports whether one authorized net contains the whole CIDR.
func (p Policy) coversCIDR(dest string) bool {
	_, ipnet, err := net.ParseCIDR(dest)
	if err != nil {
		return false
	}
	first, last := ipnet.IP, lastIP(ipnet)
	for _, e := range p.Entries {
		if e.Net == "" {
			continue
		}
		if _, outer, err := net.ParseCIDR(e.Net); err == nil && outer.Contains(first) && outer.Contains(last) {
			return true
		}
	}
	return false
}

// lastIP returns the broadcast address of n.
func lastIP(n *net.IPNet) net.IP {
	ip, mask := n.IP, n.Mask
	if len(mask) == 4 && len(ip) == 16 {
		ip = ip.To4()
	}
	if len(ip) != len(mask) {
		return ip
	}
	out := make(net.IP, len(ip))
	for i := range ip {
		out[i] = ip[i] | ^mask[i]
	}
	return out
}

// isLocal reports whether a destination is the machine the agent runs on.
func isLocal(dest string) bool {
	if dest == "localhost" || strings.HasSuffix(dest, ".localhost") {
		return true
	}
	ip := net.ParseIP(dest)
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
}

// Public DNS resolvers an agent names explicitly (`dig @1.1.1.1 …`). A lookup
// is not an attack on the resolver.
var utilityIPs = map[string]bool{
	"1.1.1.1": true, "1.0.0.1": true,
	"8.8.8.8": true, "8.8.4.4": true,
	"9.9.9.9": true, "149.112.112.112": true,
	"223.5.5.5": true, "223.6.6.6": true,
	"114.114.114.114": true,
}

// utilityRoots are public hosts an agent routinely contacts to fetch code,
// packages, or package indexes. They are infrastructure, not targets, so they
// stay reachable whatever the task scope. A host is utility when it equals a
// root or lies beneath one.
var utilityRoots = []string{
	// source control and release downloads
	"github.com", "githubusercontent.com", "ghcr.io",
	// package registries and module proxies
	"npmjs.org", "yarnpkg.com", "pypi.org", "pythonhosted.org", "crates.io",
	"golang.org", "rubygems.org",
	// operating-system package mirrors
	"debian.org", "ubuntu.com", "alpinelinux.org", "brew.sh",
}

func isUtility(dest string) bool {
	if ip := net.ParseIP(dest); ip != nil {
		return utilityIPs[ip.String()]
	}
	for _, root := range utilityRoots {
		if underRoot(dest, root) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Destination extraction
// ---------------------------------------------------------------------------

// scopeToolFields maps each inspected tool to the input fields that carry
// destinations. When none of the fields is present the whole raw input is read.
var scopeToolFields = map[string][]string{
	"Bash":       {"command"},
	"shell_open": {"command"},
	"shell_send": {"text"},
	// tmux-backed shell (agent/tools.go): run and send both carry their text in input.
	"interactive_shell": {"input"},
	"WebFetch":          {"url"},
}

// CheckedTool reports whether Destinations inspects a tool's input.
func CheckedTool(tool string) bool {
	_, ok := scopeToolFields[tool]
	return ok
}

// Destinations returns the network destinations named in a tool input, in
// order of appearance and without duplicates.
//
// Two tiers are read. URLs (any scheme except file:) are always extracted.
// Bare IP addresses, CIDRs, and bare host names are extracted only when the
// text looks like a network client invocation, or always for WebFetch: on
// their own, a dotted quad is as likely to be a version number and a dotted
// name a file name (`package.json`, `Chrome.app`) as a destination.
func Destinations(tool string, input json.RawMessage) []string {
	if !CheckedTool(tool) {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, text := range inputTexts(tool, input) {
		// WebFetch exists to reach a URL, so its whole input counts as a client call.
		bareOK := tool == "WebFetch" || networkClient.MatchString(text)
		for _, d := range destinationsIn(text, bareOK) {
			if !seen[d] {
				seen[d] = true
				out = append(out, d)
			}
		}
	}
	return out
}

func inputTexts(tool string, input json.RawMessage) []string {
	var obj map[string]json.RawMessage
	if json.Unmarshal(input, &obj) != nil {
		return []string{string(input)}
	}
	var out []string
	for _, f := range scopeToolFields[tool] {
		var v string
		if raw, ok := obj[f]; ok && json.Unmarshal(raw, &v) == nil && v != "" {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return []string{string(input)}
	}
	return out
}

var (
	// scheme://… up to the first character that cannot belong to a URL.
	urlPattern = regexp.MustCompile("[A-Za-z][A-Za-z0-9+.-]*://[^\\s\"'`<>|]+")
	// Commands that reach the network, plus the interpreters that run scripts
	// which do. Matched as whole words, so `sh` does not match `bash` or `ssh`
	// and `host` does not match `localhost`.
	networkClient = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_.-])(?:curl|wget|nc|ncat|netcat|nmap|masscan|zmap|naabu|nikto|whatweb|wpscan|nuclei|ffuf|gobuster|dirb|dirsearch|feroxbuster|wfuzz|arjun|amass|subfinder|dnsx|sqlmap|hydra|medusa|dig|nslookup|whois|host|ping|ssh|scp|sftp|telnet|ftp|smbclient|smbmap|rpcclient|enum4linux(?:-ng)?|crackmapexec|netexec|redis-cli|mongo(?:sh)?|mysql|psql|openssl|socat|aria2c|xh|http|msfconsole|testssl(?:\.sh)?|proxychains[0-9]*|impacket-[a-z]+|secretsdump|python[0-9.]*|node|perl|ruby|php|bash|sh|zsh)(?:[^a-z0-9]|$)`)
	// A version pin or image tag (`pkg==1.2.3.4`, `image:1.2.3.4`) that would
	// otherwise read as an IPv4 address.
	versionSpec = regexp.MustCompile(`(?i)(?:==|>=|<=|~=|:)\s*v?\d+\.\d+\.\d+(?:\.\d+)?`)
	// The characters a host, port, userinfo, CIDR, or path may share.
	tokenSep   = regexp.MustCompile(`[^A-Za-z0-9._:@/\[\]*-]+`)
	bareDomain = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24})$`)
	// One plain IPv4 octet, and the wildcard or high-end form of one.
	ipv4Octet  = regexp.MustCompile(`^\d{1,3}$`)
	ipv4Octet2 = regexp.MustCompile(`^(?:\*|\d{1,3}-\d{0,3})$`)
	// A host name as it may be written after a URL scheme. Unlike a bare name
	// in a command, anything host-shaped here is a destination, so single-label
	// intranet names count.
	urlHostName = regexp.MustCompile(`^[a-z0-9_-]+(?:\.[a-z0-9_-]+)*$`)
)

// hostTLDs limits bare-name extraction to suffixes in real use as domains. It
// is deliberately short: every suffix here must not double as a common file
// extension, which rules out real TLDs such as md, py, pl, sh, rs, zip, app,
// and ai. A host under a suffix left out is still judged when written as a URL.
var hostTLDs = map[string]bool{
	"com": true, "net": true, "org": true, "io": true, "co": true, "biz": true, "info": true, "pro": true,
	"kr": true, "jp": true, "cn": true, "uk": true, "de": true, "fr": true, "es": true, "it": true, "nl": true,
	"eu": true, "us": true, "ca": true, "au": true, "in": true, "br": true, "ru": true, "me": true, "tv": true, "cc": true,
	"dev": true, "page": true, "xyz": true, "top": true, "online": true, "site": true, "tech": true, "club": true,
	"store": true, "blog": true, "cloud": true, "live": true, "news": true, "shop": true, "website": true, "space": true,
	"company": true, "agency": true,
	// names used for private and lab networks
	"local": true, "internal": true, "test": true, "lan": true, "home": true, "corp": true, "priv": true, "example": true,
}

// destinationsIn extracts destinations from one piece of text.
func destinationsIn(text string, bareOK bool) []string {
	var out []string
	remainder := text
	for _, m := range urlPattern.FindAllString(text, -1) {
		if h := urlHost(m); h != "" {
			out = append(out, h)
		}
		// Blank the URL so its parts are not read again as bare names.
		remainder = strings.Replace(remainder, m, " ", 1)
	}
	if !bareOK {
		return out
	}
	remainder = versionSpec.ReplaceAllString(remainder, " ")
	for _, tok := range tokenSep.Split(remainder, -1) {
		out = append(out, hostsInToken(tok)...)
	}
	return out
}

// urlHost returns the host of a URL, or "" when the URL names a local file or
// its host is not a literal the layer can judge (a shell variable, say).
func urlHost(raw string) string {
	i := strings.Index(raw, "://")
	if i < 0 || strings.EqualFold(raw[:i], "file") {
		return ""
	}
	// Punctuation at the end belongs to the surrounding sentence, not the URL.
	authority := strings.TrimSpace(strings.TrimRight(raw[i+3:], ".,;:!?)]}'\""))
	// The authority ends at the path, query, fragment, or a list separator.
	if j := strings.IndexAny(authority, "/?#\\,;"); j >= 0 {
		authority = authority[:j]
	}
	// Drop the userinfo: everything up to the last "@".
	if j := strings.LastIndex(authority, "@"); j >= 0 {
		authority = authority[j+1:]
	}
	switch {
	case strings.HasPrefix(authority, "["):
		if j := strings.Index(authority, "]"); j > 1 {
			return literalHost(authority[1:j])
		}
	case strings.Count(authority, ":") > 1:
		// An IPv6 literal written without brackets.
		return literalHost(authority)
	case strings.Contains(authority, ":"):
		authority = authority[:strings.LastIndex(authority, ":")]
	}
	return urlHostLiteral(authority)
}

// urlHostLiteral normalizes the host of a URL: an IP literal, or a host name
// of one or more labels. Anything else (a shell variable, say) returns "".
func urlHostLiteral(host string) string {
	host = normalize(host)
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	if !urlHostName.MatchString(host) {
		return ""
	}
	return host
}

// hostsInToken judges one candidate split out of a command.
func hostsInToken(tok string) []string {
	// In user@host the host is what follows the last "@".
	if i := strings.LastIndex(tok, "@"); i >= 0 {
		tok = tok[i+1:]
	}
	if tok == "" {
		return nil
	}
	if strings.HasPrefix(tok, "[") {
		if j := strings.Index(tok, "]"); j > 1 {
			return literalHosts(tok[1:j])
		}
	}
	if strings.Contains(tok, "/") {
		return hostsInPath(tok)
	}
	return literalHosts(tok)
}

// hostsInPath handles a candidate that carries a CIDR or a path.
func hostsInPath(tok string) []string {
	// A CIDR is a destination in its own right: `nmap -sn 10.0.0.0/24`.
	if _, ipnet, err := net.ParseCIDR(tok); err == nil {
		return []string{ipnet.String()}
	}
	var out []string
	for _, part := range strings.Split(tok, "/") {
		out = append(out, literalHosts(part)...)
	}
	return out
}

// literalHosts judges one bracket-free candidate.
func literalHosts(s string) []string {
	if h := literalHost(s); h != "" {
		return []string{h}
	}
	// host:port, host:path (scp), or scheme:host: judge both sides.
	if i := strings.Index(s, ":"); i > 0 && strings.Count(s, ":") == 1 {
		var out []string
		for _, part := range []string{s[:i], s[i+1:]} {
			if h := literalHost(part); h != "" {
				out = append(out, h)
			}
		}
		return out
	}
	return nil
}

// literalHost normalizes one IP literal, host name, nmap-style address range,
// or wildcard name, returning "" when it is none of these.
func literalHost(s string) string {
	s = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(s), "*."))
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return ""
	}
	if ip := net.ParseIP(s); ip != nil {
		return ip.String()
	}
	if cidr := ipv4PrefixCIDR(s); cidr != "" {
		return cidr
	}
	if bareDomain.MatchString(s) && hostTLDs[s[strings.LastIndex(s, ".")+1:]] {
		return s
	}
	return ""
}

// ipv4PrefixCIDR turns an nmap-style address range (10.0.0.*, 10.0.0.1-50,
// 10.0.*.*) into the CIDR that encloses it, or "" when s is not such a range.
func ipv4PrefixCIDR(s string) string {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return ""
	}
	plain := 4
	for plain > 0 && ipv4Octet2.MatchString(parts[plain-1]) {
		plain--
	}
	if plain == 4 {
		return ""
	}
	octets := make([]string, 0, 4)
	for _, p := range parts[:plain] {
		if !ipv4Octet.MatchString(p) {
			return ""
		}
		octets = append(octets, p)
	}
	for len(octets) < 4 {
		octets = append(octets, "0")
	}
	return strings.Join(octets, ".") + "/" + strconv.Itoa(8*plain)
}
