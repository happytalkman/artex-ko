// Package sbom reads the packages out of a software bill of materials.
//
// Checking an SBOM against OSV follows Google's osv.dev and its scanner
// (https://github.com/google/osv.dev, Apache-2.0). This is written from the
// public CycloneDX, SPDX and npm lockfile formats, not from their code.
package sbom

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
)

// MaxPackages bounds one file.
const MaxPackages = 5000

// ErrFormat reports a file that is none of the supported formats.
var ErrFormat = errors.New("unsupported SBOM format")

// ErrTooMany reports a file with more than MaxPackages packages.
var ErrTooMany = errors.New("too many packages")

type component struct {
	PURL       string      `json:"purl"`
	Components []component `json:"components"`
}

// Parse returns the distinct package URLs in data that carry a version, sorted.
// skipped counts the entries that name no version or no package URL.
func Parse(data []byte) (format string, purls []string, skipped int, err error) {
	var doc struct {
		BOMFormat   string      `json:"bomFormat"`
		Components  []component `json:"components"`
		SPDXVersion string      `json:"spdxVersion"`
		// An object in package-lock.json, a list in SPDX.
		Packages        json.RawMessage `json:"packages"`
		LockfileVersion int             `json:"lockfileVersion"`
	}
	if json.Unmarshal(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), &doc) != nil {
		return "", nil, 0, ErrFormat
	}
	add := func(raw string) {
		if p := clean(raw); p != "" {
			purls = append(purls, p)
		} else {
			skipped++
		}
	}
	switch {
	case doc.BOMFormat == "CycloneDX":
		format = "cyclonedx"
		var walk func([]component)
		walk = func(cs []component) {
			for _, c := range cs {
				add(c.PURL)
				walk(c.Components)
			}
		}
		walk(doc.Components)
	case strings.HasPrefix(doc.SPDXVersion, "SPDX-2"):
		format = "spdx"
		var pkgs []struct {
			Refs []struct {
				Type    string `json:"referenceType"`
				Locator string `json:"referenceLocator"`
			} `json:"externalRefs"`
		}
		if len(doc.Packages) > 0 && json.Unmarshal(doc.Packages, &pkgs) != nil {
			return "", nil, 0, ErrFormat
		}
		for _, p := range pkgs {
			raw := ""
			for _, r := range p.Refs {
				if r.Type == "purl" {
					raw = r.Locator
				}
			}
			add(raw)
		}
	case doc.LockfileVersion >= 2:
		format = "npm"
		var pkgs map[string]struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Link    bool   `json:"link"`
		}
		if json.Unmarshal(doc.Packages, &pkgs) != nil {
			return "", nil, 0, ErrFormat
		}
		for path, p := range pkgs {
			// "" is the project itself, a path without node_modules a workspace.
			i := strings.LastIndex(path, "node_modules/")
			if i < 0 || p.Link {
				continue
			}
			name := path[i+len("node_modules/"):]
			if p.Name != "" { // an alias: the folder is not the package
				name = p.Name
			}
			if p.Version == "" {
				skipped++
				continue
			}
			add("pkg:npm/" + strings.Replace(name, "@", "%40", 1) + "@" + url.PathEscape(p.Version))
		}
	default:
		return "", nil, 0, ErrFormat
	}
	slices.Sort(purls)
	purls = slices.Compact(purls)
	if len(purls) > MaxPackages {
		return "", nil, 0, ErrTooMany
	}
	return format, purls, skipped, nil
}

// clean returns the part of a package URL that identifies a release, or "".
// Qualifiers such as repository_url can name private hosts, so only those that
// select a distribution are kept.
func clean(raw string) string {
	raw, _, _ = strings.Cut(strings.TrimSpace(raw), "#")
	base, query, _ := strings.Cut(raw, "?")
	rest, ok := strings.CutPrefix(base, "pkg:")
	at := strings.LastIndex(rest, "@")
	if !ok || at < 1 || at == len(rest)-1 || strings.Count(rest[:at], "/") < 1 || strings.HasSuffix(rest[:at], "/") {
		return ""
	}
	if !strings.Contains(rest[at:], "/") {
		q, _ := url.ParseQuery(query)
		keep := url.Values{}
		for _, k := range []string{"arch", "distro", "epoch"} {
			if v := q.Get(k); v != "" {
				keep.Set(k, v)
			}
		}
		if len(keep) > 0 {
			base += "?" + keep.Encode()
		}
		return base
	}
	return "" // the last @ belongs to a scope: there is no version
}

// Name renders a package URL as "name version" for people.
func Name(purl string) string {
	base, _, _ := strings.Cut(purl, "?")
	at := strings.LastIndex(base, "@")
	_, name, _ := strings.Cut(base[:at], "/")
	name, version := unescape(name), unescape(base[at+1:])
	return name + " " + version
}

func unescape(s string) string {
	if v, err := url.PathUnescape(s); err == nil {
		return v
	}
	return s
}
