package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	sitter "github.com/odvcencio/gotreesitter"
)

func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	return dir
}

// analyzeDir scans every file in dir the same way main.go's directory pass
// does: build the index, then run pass 2 per file with the shared index.
func analyzeDir(t *testing.T, dir string) map[string]*ASTAnalysis {
	t.Helper()
	var paths []string
	err := filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() && IsJSSourceFile(p) {
			paths = append(paths, p)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	idx := BuildCrossFileIndex(dir, paths, DefaultASTMaxFileBytes)
	out := make(map[string]*ASTAnalysis, len(paths))
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		key := ModuleKeyForPath(dir, p)
		out[key] = AnalyzeEndpointsAST(data, ASTOptions{
			MaxLines:  2,
			MaxChars:  160,
			CrossFile: idx,
			FileKey:   key,
		})
	}
	return out
}

func hasAnyAPI(res *ASTAnalysis, method, urlContains string) *APIEndpoint {
	if res == nil {
		return nil
	}
	for i := range res.APIEndpoints {
		ep := &res.APIEndpoints[i]
		if ep.Method == method && strings.Contains(ep.URL, urlContains) {
			return ep
		}
	}
	return nil
}

func ambiguousContains(res *ASTAnalysis, value string) bool {
	if res == nil {
		return false
	}
	for _, a := range res.Ambiguous {
		if a.Value == value || strings.Contains(a.Value, value) {
			return true
		}
	}
	return false
}

func TestCrossFileNamespaceWrapperAndTemplateConst(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"module-100.js": `export const as = "/v1/orders";`,
		"module-200.js": `const api = axios.create({ baseURL: "https://api.example.com" });
export const aG = (u, d) => api.post(u, d);`,
		"module-300.js": "import * as Ds from \"./module-200.js\";\n" +
			"import { as } from \"./module-100.js\";\n" +
			"Ds.aG(`${as}/${fg}`, { status: \"paid\" });\n" +
			"Ds.aG(\"login\", { email });\n",
	})
	results := analyzeDir(t, dir)
	res := results["module-300.js"]
	if res == nil {
		t.Fatal("module-300.js not analyzed")
	}

	ep := hasAnyAPI(res, "POST", "https://api.example.com/v1/orders/${fg}")
	if ep == nil {
		t.Fatalf("missing POST https://api.example.com/v1/orders/${fg}; got %+v", res.APIEndpoints)
	}
	if got := strings.Join(ep.BodyParams, ","); got != "status" {
		t.Errorf("body_params = %q, want status", got)
	}
	if !strings.HasPrefix(ep.SourceType, "wrapper:module-200.js#") {
		t.Errorf("source_type = %q, want wrapper:module-200.js#...", ep.SourceType)
	}

	login := hasAnyAPI(res, "POST", "https://api.example.com/login")
	if login == nil {
		t.Fatalf("missing POST https://api.example.com/login; got %+v", res.APIEndpoints)
	}
	if got := strings.Join(login.BodyParams, ","); got != "email" {
		t.Errorf("login body_params = %q, want email", got)
	}
	if ambiguousContains(res, "/v1/orders") || ambiguousContains(res, "login") {
		t.Errorf("resolved wrapper strings leaked into AMBIGUOUS: %+v", res.Ambiguous)
	}

	// Pass-1 wrapper summary for module-200.js.
	idxResults := results["module-200.js"]
	if idxResults == nil {
		t.Fatal("module-200.js not analyzed")
	}
	if len(idxResults.DetectedWrappers) == 0 {
		t.Errorf("module-200.js missing detected_wrappers")
	} else {
		w := idxResults.DetectedWrappers[0]
		if w.ExportName != "aG" || w.Method != "POST" || w.BaseURL != "https://api.example.com" || w.ParamStyle != "positional" {
			t.Errorf("wrapper summary = %+v", w)
		}
	}
}

func TestCrossFileWakaruNumericRequireOptionsObject(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"module-201.js": "export let req = ({ path, method = \"POST\", body }) => fetch(`https://auth.example.com${path}`, { method, body });",
		"module-301.js": "const auth = require(201);\n" +
			"auth.req({ path: \"/oidc/start\", body: JSON.stringify({ provider, redirectUrl }) });",
	})
	results := analyzeDir(t, dir)
	res := results["module-301.js"]
	if res == nil {
		t.Fatal("module-301.js not analyzed")
	}
	ep := hasAnyAPI(res, "POST", "https://auth.example.com/oidc/start")
	if ep == nil {
		t.Fatalf("missing POST https://auth.example.com/oidc/start; got %+v", res.APIEndpoints)
	}
	if got := strings.Join(ep.BodyParams, ","); got != "provider,redirectUrl" {
		t.Errorf("body_params = %q, want provider,redirectUrl", got)
	}
	w := results["module-201.js"].DetectedWrappers
	if len(w) != 1 || w[0].ParamStyle != "options_object" || w[0].Method != "DYNAMIC" {
		t.Errorf("module-201 wrapper = %+v", w)
	}
}

func TestCrossFileDefaultObjectAndAliasedNamedImport(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"module-210.js": "const api = axios.create({ baseURL: \"https://obj.example.com\" });\n" +
			"export const aG = (u, d) => api.post(u, d);\n" +
			"export const bH = (u) => api.get(u);\n" +
			"export default {\n" +
			"  aG: (u, d) => api.post(u, d),\n" +
			"  bH: (u) => api.get(u),\n" +
			"};",
		"module-310.js": "import api from \"./module-210.js\";\n" +
			"import { aG as doUpdate, bH } from \"./module-210.js\";\n" +
			"api.aG(\"/v1/a\", { x });\n" +
			"doUpdate(\"/v1/b\", { y });\n" +
			"api.bH(\"/v1/c\");\n" +
			"bH(\"/v1/d\");\n",
	})
	results := analyzeDir(t, dir)
	res := results["module-310.js"]
	if res == nil {
		t.Fatal("module-310.js not analyzed")
	}
	for _, tc := range []struct {
		method, url string
	}{
		{"POST", "https://obj.example.com/v1/a"},
		{"POST", "https://obj.example.com/v1/b"},
		{"GET", "https://obj.example.com/v1/c"},
		{"GET", "https://obj.example.com/v1/d"},
	} {
		if ep := hasAnyAPI(res, tc.method, tc.url); ep == nil {
			t.Errorf("missing %s %s; got %+v", tc.method, tc.url, res.APIEndpoints)
		}
	}
	if ep := hasAnyAPI(res, "POST", "https://obj.example.com/v1/b"); ep != nil {
		if got := strings.Join(ep.BodyParams, ","); got != "y" {
			t.Errorf("aliased body_params = %q, want y", got)
		}
	}
}

func TestCrossFileChainedWrapper(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"module-10.js": `export const baseFetch = (url, init) => fetch(url, init);`,
		"module-20.js": "import { baseFetch } from \"./module-10.js\";\n" +
			"export const postJson = (path, body) => baseFetch(path, { method: \"POST\", body });",
		"module-30.js": "import { postJson } from \"./module-20.js\";\n" +
			"postJson(\"/v2/profile\", { firstName });",
	})
	results := analyzeDir(t, dir)
	res := results["module-30.js"]
	if res == nil {
		t.Fatal("module-30.js not analyzed")
	}
	ep := hasAnyAPI(res, "POST", "/v2/profile")
	if ep == nil {
		t.Fatalf("missing POST /v2/profile; got %+v (wrapper index=%+v)",
			res.APIEndpoints, results["module-20.js"].DetectedWrappers)
	}
	if got := strings.Join(ep.BodyParams, ","); got != "firstName" {
		t.Errorf("body_params = %q, want firstName", got)
	}
	if !strings.Contains(ep.SourceType, "module-20.js") {
		t.Errorf("source_type = %q, want module-20.js", ep.SourceType)
	}
}

func TestCrossFileFalsePositiveAndReactContextHook(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"module-999.js": "export const aG = (x) => someHelper(x);\n" +
			"const ApiContext = createContext(null);\n" +
			"export const useApiClient = () => {\n" +
			"  const api = useContext(ApiContext);\n" +
			"  return (url, data) => api.post(url, data);\n" +
			"};",
		"module-399.js": "import * as U from \"./module-999.js\";\n" +
			"U.aG(\"not/an/endpoint\");",
	})
	results := analyzeDir(t, dir)
	res := results["module-399.js"]
	if res == nil {
		t.Fatal("module-399.js not analyzed")
	}
	for _, ep := range res.APIEndpoints {
		if ep.URL == "not/an/endpoint" || strings.Contains(ep.URL, "not/an/endpoint") {
			t.Errorf("unrelated helper promoted to API_ENDPOINT: %+v", ep)
		}
	}
	if amb := ambiguousContains(res, "not/an/endpoint"); !amb {
		// The regex might not even extract it; either way it must not be API.
		t.Logf("not-an-endpoint not in ambiguous either (accepted): %+v", res.Ambiguous)
	}

	hookRes := results["module-999.js"]
	if hookRes == nil {
		t.Fatal("module-999.js not analyzed")
	}
	found := false
	for _, h := range hookRes.IndirectWrappers {
		if h.ExportName == "useApiClient" && h.Kind == "react_context_hook" {
			found = true
		}
	}
	if !found {
		t.Errorf("useApiClient not in indirect_wrappers: %+v", hookRes.IndirectWrappers)
	}
}

func TestCrossFileReexportAndRelativeNormalization(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"module-5.js": `export const BASE = "https://re.example.com";`,
		"module-6.js": `export { BASE as API_BASE } from "./module-5.js";`,
		"module-7.js": "import { API_BASE } from \"./module-6\";\n" +
			"export const svc = (u) => fetch(`${API_BASE}${u}`);",
		"module-8.js": "import { svc } from \"./module-7\";\nsvc(\"/items\");",
	})
	results := analyzeDir(t, dir)
	res := results["module-8.js"]
	if res == nil {
		t.Fatal("module-8.js not analyzed")
	}
	if ep := hasAnyAPI(res, "GET", "https://re.example.com/items"); ep == nil {
		t.Fatalf("re-export + missing-extension resolution failed; got %+v", res.APIEndpoints)
	}
}

func TestCrossFileIndexMemoryShape(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"module-400.js": `export const as = "/v1/orders";`,
		"module-401.js": `const api = axios.create({ baseURL: "https://m.example.com" }); export const aG = (u, d) => api.post(u, d);`,
	})
	paths := []string{
		filepath.Join(dir, "module-400.js"),
		filepath.Join(dir, "module-401.js"),
	}
	idx := BuildCrossFileIndex(dir, paths, DefaultASTMaxFileBytes)
	if idx == nil {
		t.Fatal("nil index")
	}
	if got, ok := idx.ByModuleID["400"]; !ok || got != "module-400.js" {
		t.Errorf("numeric module ID 400 -> %q (ok=%v)", got, ok)
	}
	if got, ok := idx.ByModuleID["401"]; !ok || got != "module-401.js" {
		t.Errorf("numeric module ID 401 -> %q (ok=%v)", got, ok)
	}
	if v, ok := idx.Files["module-400.js"].Consts["as"]; !ok || v != "/v1/orders" {
		t.Errorf("const as = %q (ok=%v)", v, ok)
	}
	if w := idx.lookupWrapper("module-401.js", "aG"); w == nil || w.Method != "POST" || w.BaseURL != "https://m.example.com" {
		t.Errorf("wrapper aG = %+v", w)
	}
	wrappers := idx.AllDetectedWrappers()
	if len(wrappers) != 1 || wrappers[0].File != "module-401.js" {
		t.Errorf("all wrappers = %+v", wrappers)
	}
}

func TestCrossFileParentRelativeAndCJSStringRequire(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"lib/const.js": `export const BASE = "/api";`,
		"module-1.js":  "export const call = (u, d) => fetch(`${u}`, { method: \"POST\", body: d });",
		"feature/caller.js": "import { BASE } from \"../lib/const\";\n" +
			"import { call as post } from \"../module-1\";\n" +
			"post(BASE + \"/x\", { q });",
		"feature/cjs.js": "const { call: post } = require(\"../module-1.js\");\n" +
			"post(\"/y\", { r });",
	})
	results := analyzeDir(t, dir)
	caller := results["feature/caller.js"]
	if caller == nil {
		t.Fatal("feature/caller.js not analyzed")
	}
	if ep := hasAnyAPI(caller, "POST", "/api/x"); ep == nil {
		t.Errorf("parent-relative import not resolved: %+v", caller.APIEndpoints)
	}
	cjs := results["feature/cjs.js"]
	if cjs == nil {
		t.Fatal("feature/cjs.js not analyzed")
	}
	if ep := hasAnyAPI(cjs, "POST", "/y"); ep == nil {
		t.Errorf("CJS destructured require not resolved: %+v", cjs.APIEndpoints)
	}
}

func TestCrossFileQueryOptionKey(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"module-50.js": "export const req = ({ path, query }) => fetch(`https://q.example.com${path}`, { method: \"GET\" });",
		"module-51.js": "import { req } from \"./module-50.js\";\n" +
			"req({ path: \"/search\", query: { q, page } });",
	})
	results := analyzeDir(t, dir)
	res := results["module-51.js"]
	if res == nil {
		t.Fatal("module-51.js not analyzed")
	}
	ep := hasAnyAPI(res, "GET", "https://q.example.com/search")
	if ep == nil {
		t.Fatalf("missing GET https://q.example.com/search; got %+v", res.APIEndpoints)
	}
	if got := strings.Join(ep.QueryParams, ","); got != "q,page" {
		t.Errorf("query_params = %q, want q,page", got)
	}
}

func TestCrossFileConstantFoldingForms(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"module-100.js": "export const API_BASE = \"https://api.example.com\";\n" +
			"export const ENDPOINTS = { USERS: \"/v1/users\", ORDERS: \"/v1/orders\" };",
		"module-200.js": "export const aG = (u, d) => fetch(`${u}`, { method: \"POST\", body: d });",
		"module-300.js": "import * as Ds from \"./module-200.js\";\n" +
			"import { API_BASE, ENDPOINTS } from \"./module-100.js\";\n" +
			"Ds.aG(`${API_BASE}${ENDPOINTS.ORDERS}/${fg}`, { a });\n" +
			"Ds.aG([\"orders\", id].join(\"/\"), { b });\n" +
			"Ds.aG(ENDPOINTS.USERS + \"/\" + userId, { c });\n",
	})
	results := analyzeDir(t, dir)
	res := results["module-300.js"]
	if res == nil {
		t.Fatal("module-300.js not analyzed")
	}
	for _, want := range []string{
		"https://api.example.com/v1/orders/${fg}",
		"orders/${id}",
		"/v1/users/${userId}",
	} {
		if ep := hasAnyAPI(res, "POST", want); ep == nil {
			t.Errorf("missing POST containing %q; got %+v", want, res.APIEndpoints)
		}
	}
}

// Non-Wakaru Webpack/Next.js chunk with inline module factories:
//
//	module 100 exports a constant via n.d getter,
//	module 200 exports an HTTP wrapper via n.d getter over fetch,
//	module 300 requires both with the chunk's require param and calls the wrapper.
func TestCrossFileInlineWebpackChunkModules(t *testing.T) {
	chunk := `(self.webpackChunkwww = self.webpackChunkwww || []).push([
  [1],
  {
    100: function (e, t, n) {
      n.d(t, { A: function () { return a; } });
      const a = "https://inline.example.com";
    },
    200: function (e, t, n) {
      n.d(t, { xG: () => w });
      const api = axios.create({ baseURL: "https://inline.example.com" });
      const w = (u, d) => api.post(u, d);
    },
    300: function (e, t, n) {
      n.d(t, { run: function () { return go; } });
      var r = n(100), s = n(200);
      function go(id) {
        return s.xG(r.A + "/orders/" + id, { status: "paid" });
      }
      function go2(id) {
        return (0, n(200).xG)(r.A + "/orders/" + id, { status: "paid" });
      }
    },
  },
]);
`
	dir := writeFiles(t, map[string]string{"main.chunk.js": chunk})
	results := analyzeDir(t, dir)
	res := results["main.chunk.js"]
	if res == nil {
		t.Fatal("main.chunk.js not analyzed")
	}
	ep := hasAnyAPI(res, "POST", "https://inline.example.com/orders/${id}")
	if ep == nil {
		t.Fatalf("inline webpack wrapper call not resolved; API=%+v wrappers=%+v",
			res.APIEndpoints, res.DetectedWrappers)
	}
	if got := strings.Join(ep.BodyParams, ","); got != "status" {
		t.Errorf("body_params = %q, want status", got)
	}
	if !strings.Contains(ep.SourceType, "main.chunk.js#") {
		t.Errorf("source_type = %q, want main.chunk.js#...", ep.SourceType)
	}
	foundWrapper := false
	for _, w := range res.DetectedWrappers {
		if w.ExportName == "200.xG" && w.Method == "POST" && w.BaseURL == "https://inline.example.com" {
			foundWrapper = true
		}
	}
	if !foundWrapper {
		t.Errorf("missing inline wrapper 200.xG; wrappers=%+v", res.DetectedWrappers)
	}
}

func TestWebpackModuleScopeIgnoresNonModuleObjects(t *testing.T) {
	src := []byte(`const config = { 1: "a", 2: "b" };
const mixed = { 10: function (e) { return e; }, named: 1 };
const names = { alpha: function (e) { return e; } };`)
	root := parseTestJS(t, src)
	scopes := collectWebpackModuleScopes(root, src, newLineIndex(string(src)), "x.js")
	if len(scopes) != 0 {
		t.Fatalf("expected no webpack scopes, got %d", len(scopes))
	}
}

func parseTestJS(t *testing.T, src []byte) *sitter.Node {
	t.Helper()
	tree, err := sitter.NewParser(jsLang).Parse(src)
	if err != nil || tree == nil {
		t.Fatalf("parse failed: %v", err)
	}
	t.Cleanup(tree.Release)
	return tree.RootNode()
}

func TestSingleFileASTBehaviorUnchanged(t *testing.T) {
	// A single-file scan (no CrossFile index) must keep legacy behavior:
	// wrapper call not resolved, but direct fetch still captured, and no
	// detected_wrappers emitted.
	src := []byte("export const aG = (u, d) => fetch(u, { method: \"POST\" });\nDs.aG(\"/v1/x\", 1);")
	res := AnalyzeEndpointsAST(src, ASTOptions{MaxLines: 2, MaxChars: 160})
	if len(res.DetectedWrappers) != 0 || len(res.IndirectWrappers) != 0 {
		t.Errorf("single-file scan should not emit cross-file summaries: %+v %+v", res.DetectedWrappers, res.IndirectWrappers)
	}
	for _, ep := range res.APIEndpoints {
		if strings.Contains(ep.SourceType, "wrapper:") {
			t.Errorf("single-file scan should not emit wrapper endpoints: %+v", ep)
		}
	}
}
