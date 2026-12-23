package sbom

import (
	"errors"
	"slices"
	"testing"
)

func TestParse(t *testing.T) {
	for _, c := range []struct {
		name, in, format string
		want             []string
		skipped          int
	}{
		{"cyclonedx, nested, no version, private host", `{"bomFormat":"CycloneDX","components":[
			{"purl":"pkg:npm/lodash@4.17.20?repository_url=https://npm.corp.example"},
			{"purl":"pkg:deb/debian/curl@7.88.1-10?arch=amd64&distro=debian-12","components":[{"purl":"pkg:pypi/django@3.2.0#sub"}]},
			{"purl":"pkg:npm/lodash@4.17.20"},{"purl":"pkg:npm/%40a/b"},{"name":"x"}]}`, "cyclonedx",
			[]string{"pkg:deb/debian/curl@7.88.1-10?arch=amd64&distro=debian-12", "pkg:npm/lodash@4.17.20", "pkg:pypi/django@3.2.0"}, 2},
		{"spdx", `{"spdxVersion":"SPDX-2.3","packages":[{"externalRefs":[{"referenceType":"cpe23Type","referenceLocator":"cpe:x"},{"referenceType":"purl","referenceLocator":"pkg:golang/golang.org/x/net@v0.10.0"}]},{}]}`, "spdx",
			[]string{"pkg:golang/golang.org/x/net@v0.10.0"}, 1},
		{"npm lockfile", `{"lockfileVersion":3,"packages":{"":{"version":"1.0.0"},"packages/own":{"version":"1.0.0"},"node_modules/own":{"link":true},
			"node_modules/@babel/traverse":{"version":"7.0.0"},"node_modules/a/node_modules/lodash":{"version":"4.17.20"},"node_modules/alias":{"name":"real","version":"2.0.0"}}}`, "npm",
			[]string{"pkg:npm/%40babel/traverse@7.0.0", "pkg:npm/lodash@4.17.20", "pkg:npm/real@2.0.0"}, 0},
	} {
		format, got, skipped, err := Parse([]byte(c.in))
		if err != nil || format != c.format || !slices.Equal(got, c.want) || skipped != c.skipped {
			t.Errorf("%s: %q %v skipped=%d err=%v", c.name, format, got, skipped, err)
		}
	}
	for _, in := range []string{``, `[]`, `{}`, `{"lockfileVersion":1}`, `{"spdxVersion":"SPDX-2.3","packages":{}}`, `{"runs":[]}`} {
		if _, _, _, err := Parse([]byte(in)); !errors.Is(err, ErrFormat) {
			t.Errorf("%q: err = %v", in, err)
		}
	}
	if got := Name("pkg:npm/%40babel/traverse@7.0.0?arch=x"); got != "@babel/traverse 7.0.0" {
		t.Errorf("Name = %q", got)
	}
}
