package jsrecon

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func requests(src string) []string {
	c := NewCollector("shop.test:3000")
	c.AddScript(src)
	var out []string
	for _, e := range c.Result().Endpoints {
		s := strings.TrimSpace(e.Method + " " + e.Path)
		if len(e.Query) > 0 {
			s += "?" + strings.Join(e.Query, "&")
		}
		out = append(out, s)
	}
	return out
}

func TestRequests(t *testing.T) {
	for name, tc := range map[string]struct {
		src  string
		want []string
	}{
		// The shape Angular's build gives Juice Shop's services.
		"angular service": {
			`class U{http;hostServer=Q.hostServer;host=this.hostServer+"/api/Users";constructor(e){this.http=e}` +
				`find(e){return this.http.get(this.hostServer+"/rest/user/authentication-details/",{params:e}).pipe(R(i=>i.data))}` +
				`get(e){return this.http.get(` + "`${this.host}/${e}`" + `)}save(e){return this.http.post(this.host+"/",e)}` +
				`login(e){return this.http.post(this.hostServer+"/rest/user/login",e)}}` +
				`class B{hostServer=Q.hostServer;host=this.hostServer+"/api/BasketItems";put(e,i){return this.http.put(` + "`${this.host}/${e}`" + `,i)}` +
				`checkout(e,i){return this.http.post(` + "`${this.hostServer}/rest/basket/${e}/checkout`" + `,i)}}`,
			[]string{"/api/BasketItems", "PUT /api/BasketItems/:param", "POST /api/Users/", "GET /api/Users/:param", "POST /rest/basket/:param/checkout",
				"GET /rest/user/authentication-details/", "POST /rest/user/login"},
		},
		"concat and query":  {`x.get("".concat(base,"/rest/products/search?q=").concat(e))`, []string{"GET /rest/products/search?q"}},
		"fetch default":     {`fetch("/api/me")`, []string{"GET /api/me"}},
		"fetch with method": {`fetch("/api/cart",{method:"POST",body:JSON.stringify({a:1})})`, []string{"POST /api/cart"}},
		"fetch headers":     {`fetch("/api/cart",{headers:h})`, []string{"GET /api/cart"}},
		"fetch opaque":      {`fetch("/api/cart",opts)`, []string{"/api/cart"}},
		"fetch variable":    {`fetch("/api/cart",{method:m})`, []string{"/api/cart"}},
		"axios object":      {`axios({headers:{a:1},url:"/api/order/"+id,method:"delete"})`, []string{"DELETE /api/order/:param"}},
		"object no method":  {`r({url:"/api/order"}),r({method:"PUT"})`, []string{"/api/order"}},
		"jquery":            {`$.ajax({type:"POST",url:"/ajax/save"})`, []string{"POST /ajax/save"}},
		"xhr":               {`x.open("PUT","/file/"+n,!0)`, []string{"PUT /file/:param"}},
		"relative api":      {`h.get("api/users")`, []string{"GET /api/users"}},
		"same host":         {`fetch("http://shop.test:3000/api/a")`, []string{"GET /api/a"}},
		"constant":          {`const API_URL="/api/v2";h.post(API_URL+"/token",b)`, []string{"/api/v2", "POST /api/v2/token"}},
		"not requests":      {`h.get("Content-Type");m.get("key");x.get(e);a.replace(/\/x/,"");s="</div>"`, nil},
		"assigned url":      {`host=b.h+"/api/Users";save(e){return h.post(this.host,e)}`, []string{"POST /api/Users"}},
		"query variable":    {`h.get("/api/logs"+q)`, []string{"GET /api/logs"}},
		"wrapper":           {"fetch(`/api${p}`,{...o,headers:h})", []string{"/api"}},
		"menu link":         {`[{title:"x",url:"/system/tools"}]`, nil},
		"static files":      {`h.get("/assets/i18n/en.js");i="/logo.png"`, nil},
		// The variable belongs to another function, too far away to trust.
		"reused short name": {`e="/api/old";` + strings.Repeat("f();", 100) + `h.get(e+"/info")`, []string{"/api/old", "GET /info"}},
	} {
		if got := requests(tc.src); !slices.Equal(got, tc.want) {
			t.Errorf("%s:\n got %q\nwant %q", name, got, tc.want)
		}
	}
}

func TestRoutesPathsHosts(t *testing.T) {
	c := NewCollector("shop.test")
	c.AddScript(`[{path:"administration",component:A,canActivate:[G]},{path:"",component:H}];` +
		`d="/ftp/legal.md";svg={path:"M0 0"};fetch("https://pay.example/charge");fetch("https://"+h+"/x")`)
	r := c.Result()
	if !slices.Equal(r.Routes, []string{"/administration"}) || !slices.Equal(r.Paths, []string{"/ftp/legal.md"}) || !slices.Equal(r.Hosts, []string{"pay.example"}) {
		t.Fatalf("got %+v", r)
	}
}

func TestImports(t *testing.T) {
	got := Imports(`import{a}from"./chunk-A.js";import("./lazy-B.js");const d=["assets/C-1.js","assets/x.css"]`)
	if !slices.Equal(got, []string{"./chunk-A.js", "./lazy-B.js", "/assets/C-1.js"}) {
		t.Fatalf("got %q", got)
	}
}

// Target-controlled text must neither panic nor take long.
func TestHostileInput(t *testing.T) {
	start := time.Now()
	for _, s := range []string{
		`x.get(`, `x.get("`, "x.get(`${", "x.get(`${a", `fetch(`, `url:`, `{url:"/api/a"`, `"/a`, "`/a${`${`${", `a=a+"/api/x";a=a+"/api/x"`,
		strings.Repeat(`x.get((((((`, 20000), strings.Repeat("x.get(`${", 20000), strings.Repeat(`abc=abc+"/api/x";x.get(abc+abc+abc);`, 20000),
		strings.Repeat(`"/a"+`, 50000), strings.Repeat(`{url:`, 50000), strings.Repeat("\x00/", 1000),
	} {
		requests(s)
		Imports(s)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("took %v", d)
	}
}
