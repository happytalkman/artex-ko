package roe

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestDestinations(t *testing.T) {
	tests := []struct {
		name  string
		tool  string
		input string
		want  []string
	}{
		// URLs are read whatever the command.
		{"url in curl", "Bash", `{"command":"curl https://acme.com/api/users?x=1"}`, []string{"acme.com"}},
		{"url with ip and port", "Bash", `{"command":"curl http://10.0.0.5:8080/admin"}`, []string{"10.0.0.5"}},
		{"url in a non-network command", "Bash", `{"command":"open -a \"Google Chrome.app\" http://acme.com"}`, []string{"acme.com"}},
		{"file url is local", "Bash", `{"command":"curl file:///etc/passwd"}`, nil},
		{"url host is upper-case with a trailing dot", "Bash", `{"command":"curl https://ACME.com./x"}`, []string{"acme.com"}},
		{"url with userinfo", "Bash", `{"command":"curl https://user:pass@acme.com/x"}`, []string{"acme.com"}},
		{"url in markdown link", "Bash", `{"command":"echo \"<a href=http://link.example.com/x>see</a>\""}`, []string{"link.example.com"}},
		{"url inside sentence punctuation", "Bash", `{"command":"echo (see https://acme.com/x,y)"}`, []string{"acme.com"}},
		{"bracketed ipv6 url", "Bash", `{"command":"curl \"http://[2001:db8::1]:8443/x\""}`, []string{"2001:db8::1"}},
		{"unbracketed ipv6 url", "Bash", `{"command":"curl 'http://[fd00::5]/'"}`, []string{"fd00::5"}},
		{"single-label intranet host in url", "Bash", `{"command":"curl http://dc01/certsrv"}`, []string{"dc01"}},
		{"url through a shell variable is not judged", "Bash", `{"command":"curl \"http://$TARGET/x\""}`, nil},
		{"url through a braced variable is not judged", "Bash", `{"command":"curl http://${HOST}:8080/"}`, nil},

		// Bare addresses and names are read only for network clients.
		{"ip argument to nmap", "Bash", `{"command":"nmap -sV --script vuln 10.10.10.5"}`, []string{"10.10.10.5"}},
		{"cidr argument to nmap", "Bash", `{"command":"nmap -sn 10.10.10.0/24"}`, []string{"10.10.10.0/24"}},
		{"nmap host range becomes its enclosing cidr", "Bash", `{"command":"nmap 10.10.10.1-50"}`, []string{"10.10.10.0/24"}},
		{"nmap wildcard octet becomes its enclosing cidr", "Bash", `{"command":"nmap 10.10.10.*"}`, []string{"10.10.10.0/24"}},
		{"two wildcard octets become a /16", "Bash", `{"command":"nmap 10.10.*.*"}`, []string{"10.10.0.0/16"}},
		{"ports are not hosts", "Bash", `{"command":"nmap -p 80,443 sub.acme.com"}`, []string{"sub.acme.com"}},
		{"ssh with user", "Bash", `{"command":"ssh admin@10.10.10.5 -i key"}`, []string{"10.10.10.5"}},
		{"scp with user host and path", "Bash", `{"command":"scp file.txt user@files.acme.com:/tmp"}`, []string{"files.acme.com"}},
		{"dig names a record and a resolver", "Bash", `{"command":"dig +short TXT records.acme.com @1.1.1.1"}`, []string{"records.acme.com", "1.1.1.1"}},
		{"interpreter running a script with host args", "Bash", `{"command":"python3 exploit.py --target target.example.com -p 8080"}`, []string{"target.example.com"}},
		{"shell running a script with a host arg", "Bash", `{"command":"bash scripts/api-recon/run.sh api.acme.com"}`, []string{"api.acme.com"}},
		{"host header names a bare host", "Bash", `{"command":"curl https://app.acme.com -H \"Host: internal.acme.com\""}`, []string{"app.acme.com", "internal.acme.com"}},
		{"database client host flag", "Bash", `{"command":"mysql -h db.internal -P 3306 -u root"}`, []string{"db.internal"}},
		{"proxy and target", "Bash", `{"command":"curl --proxy http://127.0.0.1:7890 https://acme.com"}`, []string{"127.0.0.1", "acme.com"}},
		{"callback url beside an in-scope target", "Bash", `{"command":"curl -X POST https://app.acme.com/login -d \"url=http://evil.example.com/cb\""}`, []string{"app.acme.com", "evil.example.com"}},
		{"version pin is not an address", "Bash", `{"command":"python3 -m pip install \"pkg==1.2.3.4\""}`, nil},
		{"image tag is not an address", "Bash", `{"command":"python3 deploy.py image:1.2.3.4"}`, nil},
		{"wordlist path is not a host", "Bash", `{"command":"python3 tools/scan.py --wordlist /usr/share/wordlists/common.txt"}`, nil},
		{"script names are not hosts", "Bash", `{"command":"python3 -m http.server 8000"}`, nil},
		{"wildcard name is its root", "Bash", `{"command":"nmap *.acme.com"}`, []string{"acme.com"}},

		// Without a network client only URLs count, so ordinary commands pass.
		{"file names in a plain command", "Bash", `{"command":"cat package.json README.md server.go main.rs"}`, nil},
		{"version in a plain command", "Bash", `{"command":"npm install pkg@1.2.3.4"}`, nil},
		{"application bundle in a plain command", "Bash", `{"command":"open -a \"Google Chrome.app\""}`, nil},
		{"plain command", "Bash", `{"command":"cat /etc/hosts"}`, nil},

		// Other tools and input shapes.
		{"interactive_shell input", "interactive_shell", `{"action":"run","input":"curl https://acme.com"}`, []string{"acme.com"}},
		{"shell_send text", "shell_send", `{"text":"curl https://acme.com\n"}`, []string{"acme.com"}},
		{"webfetch url without scheme", "WebFetch", `{"url":"acme.com/docs"}`, []string{"acme.com"}},
		{"webfetch ip url", "WebFetch", `{"url":"10.0.0.9"}`, []string{"10.0.0.9"}},
		{"tool that is not inspected", "web_search", `{"query":"https://acme.com"}`, nil},
		{"malformed json is read as text", "Bash", `{"command":"curl https://acme.com`, []string{"acme.com"}},
		{"unexpected field name falls back to the raw input", "Bash", `{"cmd":"https://acme.com"}`, []string{"acme.com"}},
		{"input without a destination", "Bash", `{"command":"ls -la"}`, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Destinations(tt.tool, json.RawMessage(tt.input))
			if tt.want == nil {
				tt.want = []string{}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("Destinations(%s, %s) = %q, want %q", tt.tool, tt.input, got, tt.want)
			}
			for _, d := range got {
				if d == "" {
					t.Errorf("Destinations returned an empty destination")
				}
			}
		})
	}
}

func TestDestinationsBashUsesOnlyTheCommandField(t *testing.T) {
	// A destination named outside the command field is not something the shell
	// will run.
	input := json.RawMessage(`{"command":"ls -la","description":"lists https://acme.com"}`)
	if got := Destinations("Bash", input); len(got) != 0 {
		t.Errorf("Destinations read outside the command field: %q", got)
	}
}

func TestCheckedTool(t *testing.T) {
	for _, tool := range []string{"Bash", "shell_open", "shell_send", "interactive_shell", "WebFetch"} {
		if !CheckedTool(tool) {
			t.Errorf("CheckedTool(%q) = false, want true", tool)
		}
	}
	for _, tool := range []string{"", "web_search", "Read", "Write", "add_task_scope"} {
		if CheckedTool(tool) {
			t.Errorf("CheckedTool(%q) = true, want false", tool)
		}
	}
}

// labPolicy is a typical authorized scope: one root domain, one exact host,
// and one network.
var labPolicy = Policy{Enforce: true, Basis: "manual", Entries: []Entry{
	{RootDomain: "acme.com"},
	{Host: "api.other.com"},
	{Net: "10.10.10.0/24"},
}}

func TestPolicyClassify(t *testing.T) {
	tests := []struct {
		dest  string
		want  Class
		entry []Entry
	}{
		{"acme.com", Allowed, nil},
		{"www.acme.com", Allowed, nil},
		{"a.b.acme.com", Allowed, nil},
		{"WWW.Acme.COM.", Allowed, nil},
		{"notacme.com", Denied, nil},
		{"acme.com.evil.com", Denied, nil},
		{"api.other.com", Allowed, nil},
		{"sub.api.other.com", Denied, nil},
		{"10.10.10.5", Allowed, nil},
		{"10.10.11.5", Denied, nil},
		{"2001:db8::1", Denied, nil},
		{"::ffff:10.10.10.5", Allowed, nil},
		{"10.10.10.0/25", Allowed, nil},
		{"10.10.10.0/23", Denied, nil},
		{"10.10.0.0/16", Denied, nil},
		{"acme.com/24", Denied, nil},

		// The agent's own machine and public infrastructure.
		{"localhost", Ignored, nil},
		{"api.localhost", Ignored, nil},
		{"127.0.0.1", Ignored, nil},
		{"127.8.8.8", Ignored, nil},
		{"::1", Ignored, nil},
		{"0.0.0.0", Ignored, nil},
		{"github.com", Ignored, nil},
		{"raw.githubusercontent.com", Ignored, nil},
		{"proxy.golang.org", Ignored, nil},
		{"8.8.8.8", Ignored, nil},
		{"1.1.1.1", Ignored, nil},
		{"github.com.evil.com", Denied, nil},
		{"1.2.3.4", Denied, nil},

		{"", Denied, nil},
		{"acme.com", Denied, []Entry{}},
		{"acme.com", Allowed, []Entry{{Host: "acme.com"}}},
		{"www.acme.com", Denied, []Entry{{Host: "acme.com"}}},
		{"10.10.10.5", Allowed, []Entry{{Host: "10.10.10.5"}}},
		{"10.10.10.6", Allowed, []Entry{{Net: "10.10.10.6/32"}}},
		{"10.10.10.7", Denied, []Entry{{Net: "10.10.10.6/32"}}},
		{"fd00::5", Allowed, []Entry{{Net: "fd00::/16"}}},
		{"fd01::5", Denied, []Entry{{Net: "fd00::/16"}}},
		{"2001:db8::/32", Allowed, []Entry{{Net: "2001:db8::/32"}}},
		{"10.10.10.5", Denied, []Entry{{Net: "not-a-cidr"}}},
	}
	className := map[Class]string{Denied: "Denied", Allowed: "Allowed", Ignored: "Ignored"}
	for _, tt := range tests {
		p := labPolicy
		if tt.entry != nil {
			p.Entries = tt.entry
		}
		if got := p.Classify(tt.dest); got != tt.want {
			t.Errorf("Policy{%v}.Classify(%q) = %v, want %v", p.Entries, tt.dest, className[got], className[tt.want])
		}
	}
}

func TestDestinationsAreClassifiable(t *testing.T) {
	// Every destination Destinations emits must be a form Classify judges as
	// allowed under a matching entry, so extraction and matching stay in step.
	for dest, entry := range map[string]Entry{
		"acme.com":       {Host: "acme.com"},
		"www.acme.com":   {RootDomain: "acme.com"},
		"10.10.10.5":     {Net: "10.10.10.0/24"},
		"2001:db8::1":    {Net: "2001:db8::/32"},
		"10.10.10.0/24":  {Net: "10.10.10.0/23"},
		"10.10.0.0/16":   {Net: "10.10.0.0/16"},
		"dc01":           {Host: "dc01"},
		"db.internal":    {RootDomain: "internal"},
		"files.acme.com": {RootDomain: "acme.com"},
	} {
		p := Policy{Enforce: true, Entries: []Entry{entry}}
		if got := p.Classify(dest); got != Allowed {
			t.Errorf("Policy{%v}.Classify(%q) = %v, want Allowed", entry, dest, got)
		}
	}
}

func TestPolicyJSONRoundTrip(t *testing.T) {
	// The policy crosses the task scope API as JSON; keep its field names.
	p := Policy{Enforce: true, Basis: "manual", Entries: []Entry{{RootDomain: "acme.com"}, {Net: "10.0.0.0/8"}}}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"enforce":true`, `"basis":"manual"`, `"root_domain":"acme.com"`, `"net":"10.0.0.0/8"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("marshalled policy %s lacks %s", raw, want)
		}
	}
	var back Policy
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if !back.Enforce || back.Basis != "manual" || len(back.Entries) != 2 {
		t.Errorf("policy did not round-trip: %+v", back)
	}
}

func TestEntryFieldsAuthorizeIndependently(t *testing.T) {
	// A builder may fold several rules into one entry; each field is then a
	// rule of its own rather than the entry matching on whichever comes first.
	p := Policy{Entries: []Entry{{RootDomain: "acme.com", Net: "10.0.0.0/8"}}}
	if p.Classify("10.9.9.9") != Allowed || p.Classify("www.acme.com") != Allowed {
		t.Errorf("every set field of an entry must authorize its own destinations")
	}
	if p.Classify("11.0.0.1") != Denied || p.Classify("other.com") != Denied {
		t.Errorf("an entry must not authorize destinations outside its fields")
	}
}

func TestExcludeOverridesEverything(t *testing.T) {
	p := labPolicy
	p.Exclude = []Entry{{RootDomain: "pay.acme.com"}, {Net: "10.10.10.7/32"}, {Net: "10.10.10.64/26"}, {RootDomain: "github.com"}}
	for dest, want := range map[string]Class{
		"pay.acme.com":      Excluded,
		"API.Pay.acme.com.": Excluded,
		"notpay.acme.com":   Allowed,
		"acme.com":          Allowed,
		"10.10.10.7":        Excluded,
		"10.10.10.8":        Allowed,
		"10.10.10.0/28":     Excluded, // contains the excluded address
		"10.10.10.16/28":    Allowed,
		"10.10.10.80/28":    Excluded, // inside the excluded range
		"10.10.0.0/16":      Excluded,
		"api.github.com":    Excluded, // utility hosts give way too
		"pypi.org":          Ignored,
		"evil.com":          Denied,
	} {
		if got := p.Classify(dest); got != want {
			t.Errorf("Classify(%q) = %v, want %v", dest, got, want)
		}
	}
}

func TestMetadataNeedsToBeNamed(t *testing.T) {
	broad := []Entry{{Net: "169.254.0.0/16"}, {Net: "100.64.0.0/10"}, {Net: "fd00::/8"}, {RootDomain: "internal"}, {RootDomain: "azure.com"}}
	for _, tt := range []struct {
		dest    string
		entries []Entry
		want    Class
	}{
		{"169.254.169.254", broad, Denied},
		{"::ffff:169.254.169.254", broad, Denied},
		{"169.254.170.2", broad, Denied},
		{"100.100.100.200", broad, Denied},
		{"fd00:ec2::254", broad, Denied},
		{"metadata.google.internal", broad, Denied},
		{"metadata.azure.com", broad, Denied},
		{"169.254.0.0/16", broad, Denied},
		{"169.254.1.1", broad, Allowed},
		{"db.internal", broad, Allowed},
		{"169.254.169.254", []Entry{{Net: "169.254.169.254/32"}}, Allowed},
		{"169.254.169.254", []Entry{{Host: "169.254.169.254"}}, Allowed},
		{"169.254.170.2", []Entry{{Net: "169.254.0.0/16"}, {Net: "169.254.169.254/32"}}, Denied},
		{"metadata.google.internal", []Entry{{Host: "metadata.google.internal"}}, Allowed},
	} {
		if got := (Policy{Enforce: true, Entries: tt.entries}).Classify(tt.dest); got != tt.want {
			t.Errorf("Policy{%v}.Classify(%q) = %v, want %v", tt.entries, tt.dest, got, tt.want)
		}
	}
}
