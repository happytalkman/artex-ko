// Package jsrecon reads the API surface of a web application out of its own
// front-end code: which paths the scripts call, with which method, and which
// client-side routes exist. It only parses text; fetching is the caller's job.
//
// Results are what the code mentions, not what the server answers: a path may be
// unused, need a sign-in, or be gone.
package jsrecon

import (
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Param stands in for a path segment whose value is only known at run time.
const Param = ":param"

// Endpoint is one request the code makes. Method is empty when the code names
// the path without saying how it is requested.
type Endpoint struct {
	Method string   `json:"method,omitempty"`
	Path   string   `json:"path"`
	Query  []string `json:"query,omitempty"`
}

// Result collects what one or more scripts mention.
type Result struct {
	Endpoints []Endpoint // requests, and paths that look like an API
	Paths     []string   // other absolute paths
	Routes    []string   // client-side routes
	Hosts     []string   // other hosts the code requests
}

var (
	methodCall = regexp.MustCompile(`\.(get|post|put|delete|patch)(?:<[^>()]{0,80}>)?\(`)
	fetchCall  = regexp.MustCompile(`\bfetch\(`)
	xhrOpen    = regexp.MustCompile(`\.open\(\s*["'](GET|POST|PUT|DELETE|PATCH|get|post|put|delete|patch)["']\s*,`)
	urlKey     = regexp.MustCompile(`[{,\s]["']?url["']?\s*:`)
	methodKey  = regexp.MustCompile(`(?i)["']?\b(?:method|type)["']?\s*:\s*["'](GET|POST|PUT|DELETE|PATCH)["']`)
	methodVar  = regexp.MustCompile(`\bmethod["']?\s*[:,}]`)
	pathStart  = regexp.MustCompile("[\"'`]/[A-Za-z0-9_~.$]")
	routeDef   = regexp.MustCompile(`\bpath\s*:\s*["']([\w\-/:.]*)["']\s*,\s*(?:component|components|loadComponent|loadChildren|children|element|lazy|canActivate|matcher|name|redirectTo)\b`)
	importRef  = regexp.MustCompile(`(?:\bimport\s*\(?|\bfrom)\s*["'](\.{0,2}/[^"'\s]+\.m?js)["']`)
	assetRef   = regexp.MustCompile(`["'](assets/[\w\-./]+\.m?js)["']`)
	cleanPath  = regexp.MustCompile(`^/[A-Za-z0-9_~.\-:%@/]*$`)
	hasWord    = regexp.MustCompile(`[A-Za-z]{2}`)
	apiSegment = regexp.MustCompile(`(?i)^(?:apis?|rest|graphql|gql|v\d+|rpc|ajax|oauth2?|odata|actuator)$`)
	staticFile = regexp.MustCompile(`(?i)\.(?:m?js|css|map|png|jpe?g|gif|svg|webp|avif|ico|bmp|woff2?|ttf|otf|eot|wasm|mp[34]|webm|wav|ogg|html?)$`)
)

// Collector accumulates the results of several scripts of one site.
type Collector struct {
	host      string
	endpoints map[string]*Endpoint
	loose     map[string]bool
	routes    map[string]bool
	hosts     map[string]bool
}

// NewCollector collects for the site at host (host:port as in its URL).
func NewCollector(host string) *Collector {
	return &Collector{host: strings.ToLower(host), endpoints: map[string]*Endpoint{}, loose: map[string]bool{}, routes: map[string]bool{}, hosts: map[string]bool{}}
}

// AddRequest records a request known from elsewhere, such as an HTML form.
func (c *Collector) AddRequest(method, target string, query ...string) {
	c.add(method, target, query...)
}

// AddScript reads one script.
func (c *Collector) AddScript(src string) {
	for _, m := range methodCall.FindAllStringSubmatchIndex(src, -1) {
		if v, _, ok := evalExpr(src, m[1], 0); ok {
			c.add(src[m[2]:m[3]], v)
		}
	}
	for _, m := range fetchCall.FindAllStringIndex(src, -1) {
		v, end, ok := evalExpr(src, m[1], 0)
		if !ok {
			continue
		}
		method := "GET"
		if stop := skipBalanced(src[:min(len(src), end+maxExpr)], m[1]-1); stop < 0 {
			method = ""
		} else if options := src[end:max(end, stop)]; methodKey.MatchString(options) {
			method = methodKey.FindStringSubmatch(options)[1]
		} else if strings.TrimSpace(options) != ")" && (methodVar.MatchString(options) || strings.Contains(options, "...") || !strings.Contains(options, "{")) {
			// The options are built elsewhere, so the method is not known here.
			method = ""
		}
		c.add(method, v)
	}
	for _, m := range xhrOpen.FindAllStringSubmatchIndex(src, -1) {
		if v, _, ok := evalExpr(src, m[1], 0); ok {
			c.add(src[m[2]:m[3]], v)
		}
	}
	for _, m := range urlKey.FindAllStringIndex(src, -1) {
		if v, _, ok := evalExpr(src, m[1], 0); ok {
			// Menus and links have a url too; without a method only an API path counts.
			method := objectMethod(src, m[0]+1)
			if p, _, host := c.normalize(v); method != "" || host != "" || isAPI(p) {
				c.add(method, v)
			} else if p != "" {
				c.loose[p] = true
			}
		}
	}
	for _, m := range pathStart.FindAllStringIndex(src, -1) {
		v, _, ok := evalExpr(src, m[0], 0)
		if !ok {
			continue
		}
		// After a +, this is the tail of a longer path unless it names an API root.
		tail := strings.HasSuffix(strings.TrimRight(src[max(0, m[0]-8):m[0]], " \n\t"), "+")
		p, _, host := c.normalize(v)
		switch {
		case p == "" || host != "":
		case isAPI(p):
			c.add("", v)
		case !tail:
			c.loose[p] = true
		}
	}
	for _, m := range routeDef.FindAllStringSubmatch(src, -1) {
		if m[1] != "" {
			c.routes["/"+strings.TrimPrefix(m[1], "/")] = true
		}
	}
}

// Imports lists the scripts a script loads, relative to its own URL for paths
// starting with "." or "/", and to the site root for bundler asset lists.
func Imports(src string) []string {
	var out []string
	for _, m := range importRef.FindAllStringSubmatch(src, -1) {
		out = append(out, m[1])
	}
	for _, m := range assetRef.FindAllStringSubmatch(src, -1) {
		out = append(out, "/"+m[1])
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// objectMethod finds the HTTP method given beside the url key at src[at], within
// the same object literal.
func objectMethod(src string, at int) string {
	open, depth := -1, 0
	for i := at - 1; i >= max(0, at-maxExpr); i-- {
		if src[i] == '}' {
			depth++
		} else if src[i] == '{' {
			if depth == 0 {
				open = i
				break
			}
			depth--
		}
	}
	if open < 0 {
		return ""
	}
	end := skipBalanced(src[:min(len(src), at+maxExpr)], open)
	if end < 0 {
		return ""
	}
	if m := methodKey.FindStringSubmatch(src[open:end]); m != nil {
		return m[1]
	}
	return ""
}

func (c *Collector) add(method, raw string, query ...string) {
	p, q, host := c.normalize(raw)
	if host != "" {
		c.hosts[host] = true
		return
	}
	if p == "" {
		return
	}
	method = strings.ToUpper(method)
	key := method + " " + p
	e := c.endpoints[key]
	if e == nil {
		e = &Endpoint{Method: method, Path: p}
		c.endpoints[key] = e
	}
	for _, name := range append(q, query...) {
		if name != "" && !slices.Contains(e.Query, name) {
			e.Query = append(e.Query, name)
		}
	}
}

// normalize turns an evaluated URL into a path on this site, or names the other
// host it points at. Both are empty when the value is not a request target.
func (c *Collector) normalize(raw string) (p string, query []string, host string) {
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") || strings.HasPrefix(raw, "//") {
		u, err := url.Parse(strings.ReplaceAll(raw, unknown, "x"))
		if err != nil || u.Host == "" {
			return "", nil, ""
		}
		if !strings.EqualFold(u.Host, c.host) {
			if strings.Contains(raw[:min(len(raw), strings.Index(raw, "//")+2+len(u.Host))], unknown) {
				return "", nil, ""
			}
			return "", nil, strings.ToLower(u.Host)
		}
		raw = raw[strings.Index(raw, "//")+2+len(u.Host):]
	}
	// A leading unknown is the base URL.
	raw = strings.TrimLeft(raw, unknown)
	if first, _, found := strings.Cut(raw, "/"); found && first != "" && apiSegment.MatchString(first) {
		raw = "/" + raw
	}
	if !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
		return "", nil, ""
	}
	raw, _, _ = strings.Cut(raw, "#")
	raw, rawQuery, _ := strings.Cut(raw, "?")
	for _, pair := range strings.Split(rawQuery, "&") {
		if name, _, _ := strings.Cut(pair, "="); name != "" && !strings.Contains(name, unknown) {
			query = append(query, name)
		}
	}
	// An unknown right after a word is a query string built elsewhere.
	if t := strings.TrimRight(raw, unknown); t != raw && t != "" && isNamePart(t[len(t)-1]) {
		raw = t
	}
	segments := strings.Split(raw, "/")
	for i, s := range segments {
		if strings.Contains(s, unknown) {
			for strings.Contains(s, unknown+unknown) {
				s = strings.ReplaceAll(s, unknown+unknown, unknown)
			}
			segments[i] = strings.ReplaceAll(s, unknown, Param)
		}
	}
	p = strings.Join(segments, "/")
	if len(p) > 200 || !cleanPath.MatchString(p) || !hasWord.MatchString(strings.ReplaceAll(p, Param, "")) || staticFile.MatchString(p) {
		return "", nil, ""
	}
	return p, query, ""
}

func isAPI(p string) bool {
	for i, s := range strings.Split(strings.Trim(p, "/"), "/") {
		if i < 3 && apiSegment.MatchString(s) {
			return true
		}
	}
	return false
}

// Result returns what was collected, sorted. A path whose method is known
// elsewhere is not repeated without one.
func (c *Collector) Result() Result {
	var r Result
	known := map[string]bool{}
	for _, e := range c.endpoints {
		if e.Method != "" {
			known[strings.TrimSuffix(e.Path, "/")] = true
		}
	}
	for _, e := range c.endpoints {
		if e.Method != "" || !known[strings.TrimSuffix(e.Path, "/")] {
			r.Endpoints = append(r.Endpoints, *e)
		}
	}
	slices.SortFunc(r.Endpoints, func(a, b Endpoint) int {
		return strings.Compare(a.Path+" "+a.Method, b.Path+" "+b.Method)
	})
	for p := range c.loose {
		if !known[strings.TrimSuffix(p, "/")] && !c.routes[path.Clean(p)] {
			r.Paths = append(r.Paths, p)
		}
	}
	for v := range c.routes {
		r.Routes = append(r.Routes, v)
	}
	for v := range c.hosts {
		r.Hosts = append(r.Hosts, v)
	}
	slices.Sort(r.Paths)
	slices.Sort(r.Routes)
	slices.Sort(r.Hosts)
	return r
}
