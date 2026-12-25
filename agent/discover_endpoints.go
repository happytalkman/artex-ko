package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/jsrecon"
	actool "github.com/Autumn-27/norma/tool"
	"golang.org/x/net/html"
)

const (
	discoverTimeout    = 60 * time.Second
	discoverMaxScripts = 40
	discoverMaxFile    = 8 << 20
	discoverMaxTotal   = 32 << 20
	discoverMaxListed  = 200
	discoverMaxSaved   = 200
)

const discoverEndpointsGuidance = "\n\n**先取真实接口，不要猜路径**：目标是 Web 应用（尤其是页面几乎为空的单页应用）而你还不知道它的接口时，先对其首页调用一次 discover_endpoints，再按返回的 method + path 测试。不要逐个猜测 /api/v1/users、/api/login 这类常见路径。同一站点已有 endpoint 资产时（list_assets）直接使用，不必重复调用。"

// A call reads the page at url and that page's own scripts, which is what the
// guard judges a WebFetch by. Registering it as one puts it under the scope
// check, the allowed hours, and the operator's WebFetch rules.
func init() { guard.RegisterToolAlias("discover_endpoints", "WebFetch") }

// discoverEndpoints reads the API paths a web application calls out of its own
// scripts. WebFetch refuses script files, which left agents guessing paths.
func (t *ToolSet) discoverEndpoints() actool.CoreTool {
	return writeTool("discover_endpoints",
		"读取一个网页及其引用的同源 JavaScript，提取前端代码真实调用的接口（method + path + 查询参数名）、前端路由和其他路径。只发 GET 请求读取页面与脚本，不请求提取出的接口。用于单页应用等看不到接口的目标，代替猜测路径；WebFetch 不能读取 .js 文件。\n"+
			"返回的是【代码里出现的】接口，不代表服务端一定存在或可访问，需自行请求确认。路径中的 :param 是运行时才知道的值（如 id），请求时要替换。没有 method 的条目表示代码未写明请求方式。已知 method 的接口会登记为 endpoint 资产。按需加载的脚本可能读不全。",
		obj(map[string]any{"url": str("页面的完整 http(s) URL，通常是站点首页")}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL string `json:"url"`
			}
			_ = json.Unmarshal(in, &a)
			page, err := url.Parse(strings.TrimSpace(a.URL))
			if err != nil || page.Host == "" || page.Scheme != "http" && page.Scheme != "https" {
				return actool.Errorf("url 必须是完整的 http:// 或 https:// 地址"), nil
			}
			ctx, cancel := context.WithTimeout(ctx, discoverTimeout)
			defer cancel()
			found, err := readSite(ctx, discoverClient(t.proxyAddr, t.proxyCACert, page.Hostname()), page)
			if err != nil {
				return actool.Errorf("读取页面失败：" + err.Error()), nil
			}
			saved, saveErr := t.saveEndpoints(found.base, found.result.Endpoints)
			r := found.result
			out := map[string]any{
				"page": found.base.String(), "status": found.status, "scripts_read": found.read,
				"endpoints": capped(r.Endpoints), "endpoints_total": len(r.Endpoints), "saved_assets": saved,
				"client_routes": capped(r.Routes), "other_paths": capped(r.Paths), "other_hosts": capped(r.Hosts),
				"note": "以上来自前端代码，尚未请求验证；:param 需替换为实际值",
			}
			if len(found.skipped) > 0 {
				out["scripts_not_read"] = capped(found.skipped)
			}
			if saveErr != nil {
				out["save_error"] = saveErr.Error()
			}
			if len(r.Endpoints) == 0 {
				out["note"] = "前端代码中没有找到接口。这不代表站点没有接口：脚本可能按需加载、在其他主机上，或页面由服务端渲染"
			}
			return jsonResult(out)
		})
}

// capped shortens a list for the model; an empty one stays a list, not null.
func capped[T any](list []T) []T { return append([]T{}, list[:min(len(list), discoverMaxListed)]...) }

type siteScripts struct {
	base    *url.URL
	status  int
	read    int // scripts whose text was parsed
	fetched int // every page/script response, including rejected ones
	bytes   int // every response body, so hostile pages cannot bypass the cap
	skipped []string
	result  jsrecon.Result
}

// readSite fetches the page and the scripts it loads from the same host.
func readSite(ctx context.Context, client *http.Client, page *url.URL) (*siteScripts, error) {
	body, resp, err := fetchText(ctx, client, page)
	if err != nil {
		return nil, err
	}
	base := *resp.Request.URL
	base.Fragment = ""
	site := &siteScripts{base: &base, status: resp.StatusCode}
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	refs := jsrecon.NewCollector(base.Host)
	docBase := &base
	queue := []*url.URL{}
	seen := map[string]bool{}
	enqueue := func(from *url.URL, ref string) {
		u, err := from.Parse(strings.TrimSpace(ref))
		if err != nil {
			return
		}
		u.Fragment = ""
		if seen[u.String()] || u.Scheme != "http" && u.Scheme != "https" {
			return
		}
		seen[u.String()] = true
		if !sameOrigin(&base, u) {
			site.skipped = append(site.skipped, u.String()+" (其他主机)")
			return
		}
		queue = append(queue, u)
	}
	site.fetched++
	site.bytes += len(body)
	total := site.bytes
	for n := range doc.Descendants() {
		if n.Type != html.ElementNode {
			continue
		}
		switch n.Data {
		case "base":
			if u, err := base.Parse(attr(n, "href")); err == nil && attr(n, "href") != "" && sameOrigin(&base, u) {
				docBase = u
			}
		case "script":
			if src := attr(n, "src"); src != "" {
				enqueue(docBase, src)
			} else if n.FirstChild != nil {
				refs.AddScript(n.FirstChild.Data)
				for _, ref := range jsrecon.Imports(n.FirstChild.Data) {
					enqueue(docBase, ref)
				}
			}
		case "link":
			if rel := strings.ToLower(attr(n, "rel")); rel == "modulepreload" || rel == "preload" && attr(n, "as") == "script" {
				enqueue(docBase, attr(n, "href"))
			}
		case "form":
			addForm(refs, docBase, n)
		}
	}
	for i := 0; i < len(queue); i++ {
		u := queue[i]
		if site.fetched >= discoverMaxScripts || total >= discoverMaxTotal {
			site.skipped = append(site.skipped, fmt.Sprintf("其余 %d 个脚本 (已达读取上限)", len(queue)-i))
			break
		}
		src, resp, err := fetchText(ctx, client, u)
		switch {
		case err != nil:
			site.skipped = append(site.skipped, u.String()+" ("+err.Error()+")")
			continue
		case resp.StatusCode != http.StatusOK:
			site.skipped = append(site.skipped, fmt.Sprintf("%s (HTTP %d)", u, resp.StatusCode))
			continue
		case strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "html"):
			// A single-page app answers unknown paths with its own page.
			site.skipped = append(site.skipped, u.String()+" (返回的是 HTML)")
			continue
		}
		site.fetched++
		site.bytes += len(src)
		total = site.bytes
		site.read++
		refs.AddScript(src)
		for _, ref := range jsrecon.Imports(src) {
			enqueue(u, ref)
		}
	}
	site.result = refs.Result()
	return site, nil
}

// addForm records where an HTML form submits to and its field names.
func addForm(refs *jsrecon.Collector, base *url.URL, form *html.Node) {
	target, err := base.Parse(attr(form, "action"))
	if err != nil {
		return
	}
	method := strings.ToUpper(attr(form, "method"))
	if method != "POST" {
		method = "GET"
	}
	var fields []string
	if method == "GET" {
		for n := range form.Descendants() {
			if name := attr(n, "name"); name != "" && slices.Contains([]string{"input", "select", "textarea"}, n.Data) {
				fields = append(fields, name)
			}
		}
	}
	refs.AddRequest(method, target.String(), fields...)
}

func attr(n *html.Node, name string) string {
	for _, a := range n.Attr {
		if a.Key == name {
			return a.Val
		}
	}
	return ""
}

func sameOrigin(a, b *url.URL) bool { return strings.EqualFold(a.Host, b.Host) }

func fetchText(ctx context.Context, client *http.Client, u *url.URL) (string, *http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, discoverMaxFile))
	return string(body), resp, err
}

// discoverClient reaches the target the way WebFetch does, and refuses to be
// redirected to another host: only the one in the call was checked against the
// task's scope.
func discoverClient(proxy, caCert, host string) *http.Client {
	tr := &http.Transport{TLSHandshakeTimeout: 15 * time.Second, IdleConnTimeout: 10 * time.Second}
	if u, err := url.Parse(proxy); err == nil && proxy != "" {
		tr.Proxy = http.ProxyURL(u)
	}
	if pem, err := os.ReadFile(caCert); caCert != "" && err == nil {
		pool, _ := x509.SystemCertPool()
		if pool == nil {
			pool = x509.NewCertPool()
		}
		if pool.AppendCertsFromPEM(pem) {
			tr.TLSClientConfig = &tls.Config{RootCAs: pool}
		}
	}
	return &http.Client{Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if !strings.EqualFold(req.URL.Host, host) {
			return fmt.Errorf("页面重定向到其他源 %s，未跟随", req.URL.Host)
		}
		if len(via) >= 5 {
			return errors.New("重定向次数过多")
		}
		return nil
	}}
}

// saveEndpoints registers the requests whose method is known, so the planner and
// other workers see them. They count as untested until a fact refers to them,
// and the task's scope is left as it is.
func (t *ToolSet) saveEndpoints(base *url.URL, endpoints []jsrecon.Endpoint) (int, error) {
	if t.as == nil {
		return 0, nil
	}
	ip := ""
	if net.ParseIP(base.Hostname()) != nil {
		ip = base.Hostname()
	}
	saved := 0
	for _, e := range endpoints {
		if e.Method == "" {
			continue
		}
		if saved >= discoverMaxSaved {
			break
		}
		params := []map[string]any{}
		for _, name := range e.Query {
			params = append(params, map[string]any{"location": "query", "name": name})
		}
		id, err := t.as.UpsertEndpoint(db.UpsertEndpointReq{
			URL: base.Scheme + "://" + base.Host + e.Path, Method: e.Method, Params: params, IP: ip, TaskID: t.taskID,
		})
		if err != nil {
			return saved, err
		}
		saved++
		t.anchorOwner(id)
		if t.taskID > 0 {
			var source *int64
			if t.ownerNode > 0 {
				node := t.ownerNode
				source = &node
			}
			_ = t.as.SetTaskAssetSource(t.taskID, id, "agent", "Agent 通过 discover_endpoints 从前端代码提取", source)
		}
	}
	return saved, nil
}
