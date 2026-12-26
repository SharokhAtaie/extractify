package scanner

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func analyzeOpts() ASTOptions {
	return ASTOptions{MaxLines: 2, MaxChars: 160}
}

func hasAPI(res *ASTAnalysis, method, url string) *APIEndpoint {
	for i := range res.APIEndpoints {
		if res.APIEndpoints[i].Method == method && res.APIEndpoints[i].URL == url {
			return &res.APIEndpoints[i]
		}
	}
	return nil
}

func hasRoute(res *ASTAnalysis, url string) bool {
	for _, r := range res.ClientRoutes {
		if r.URL == url {
			return true
		}
	}
	return false
}

func noiseReason(res *ASTAnalysis, value string) (string, bool) {
	for _, n := range res.DroppedNoise {
		if n.Value == value {
			return n.Reason, true
		}
	}
	return "", false
}

func TestASTFetchPostBodyParams(t *testing.T) {
	src := []byte(`function save(id, email, role) {
  return fetch("/api/v1/users/" + id, { method: "POST", body: JSON.stringify({ email, role }) });
}`)
	res := AnalyzeEndpointsAST(src, analyzeOpts())
	ep := hasAPI(res, "POST", "/api/v1/users/EXPR")
	if ep == nil {
		t.Fatalf("missing POST /api/v1/users/EXPR; got %+v", res.APIEndpoints)
	}
	if ep.SourceType != "fetch" {
		t.Errorf("source_type = %q, want fetch", ep.SourceType)
	}
	if got := strings.Join(ep.BodyParams, ","); got != "email,role" {
		t.Errorf("body_params = %q, want email,role", got)
	}
	if ep.QueryParams == nil {
		t.Errorf("query_params should be non-nil slice")
	}
	if ep.Line != 2 {
		t.Errorf("line = %d, want 2", ep.Line)
	}
	if ep.Context == "" {
		t.Errorf("context should not be empty")
	}
}

func TestASTAxiosPutTemplate(t *testing.T) {
	src := []byte("const save = (e) => axios.put(`/address-book/${e.addressType}`, { postcode });")
	res := AnalyzeEndpointsAST(src, analyzeOpts())
	ep := hasAPI(res, "PUT", "/address-book/EXPR")
	if ep == nil {
		t.Fatalf("missing PUT /address-book/EXPR; got %+v", res.APIEndpoints)
	}
	if ep.SourceType != "axios" {
		t.Errorf("source_type = %q, want axios", ep.SourceType)
	}
	if got := strings.Join(ep.BodyParams, ","); got != "postcode" {
		t.Errorf("body_params = %q, want postcode", got)
	}
}

func TestASTAxiosConfigObject(t *testing.T) {
	src := []byte(`axios({ url: "/api/orders", method: "PATCH", data: { status: 1 }, params: { draft: true }, headers: { "Content-Type": "application/json" } });`)
	res := AnalyzeEndpointsAST(src, analyzeOpts())
	ep := hasAPI(res, "PATCH", "/api/orders")
	if ep == nil {
		t.Fatalf("missing PATCH /api/orders; got %+v", res.APIEndpoints)
	}
	if got := strings.Join(ep.BodyParams, ","); got != "status" {
		t.Errorf("body_params = %q", got)
	}
	if got := strings.Join(ep.QueryParams, ","); got != "draft" {
		t.Errorf("query_params = %q", got)
	}
	if ep.ContentType != "application/json" {
		t.Errorf("content_type = %q", ep.ContentType)
	}
}

func TestASTClientRoutesJSXAndConfig(t *testing.T) {
	src := []byte(`function C() {
  return <div>
    <Route path="/team-member-link-page" element={<Page />} />
    <Link to="/home">Home</Link>
  </div>;
}
const routes = [
  { path: "/change-security-level", component: Sec },
];
`)
	res := AnalyzeEndpointsAST(src, analyzeOpts())
	if !hasRoute(res, "/team-member-link-page") {
		t.Errorf("missing JSX Route /team-member-link-page; got %+v", res.ClientRoutes)
	}
	if !hasRoute(res, "/home") {
		t.Errorf("missing JSX Link /home; got %+v", res.ClientRoutes)
	}
	if !hasRoute(res, "/change-security-level") {
		t.Errorf("missing route config /change-security-level; got %+v", res.ClientRoutes)
	}
	for _, r := range res.ClientRoutes {
		if r.URL == "/team-member-link-page" && r.Via != "jsx:Route" {
			t.Errorf("via = %q, want jsx:Route", r.Via)
		}
		if r.URL == "/change-security-level" && r.Via != "routeConfig" {
			t.Errorf("via = %q, want routeConfig", r.Via)
		}
	}
}

func TestASTRouterNavigation(t *testing.T) {
	src := []byte(`navigate("/dash"); router.push("/profile"); router.replace("/login");`)
	res := AnalyzeEndpointsAST(src, analyzeOpts())
	for _, want := range []string{"/dash", "/profile", "/login"} {
		if !hasRoute(res, want) {
			t.Errorf("missing navigate route %s; got %+v", want, res.ClientRoutes)
		}
	}
}

func TestASTNoiseDroppedButFetchKept(t *testing.T) {
	src := []byte(`function View() {
  return <div>
    <Icon name="Icon/outline/edit" />
    <input placeholder="Postcode/suburb" />
  </div>;
}
const form = { mask: "99/99/9999" };
createAsyncThunk("customer-profile/get", async () => fetch("/api/profile", { method: "GET" }));
`)
	res := AnalyzeEndpointsAST(src, analyzeOpts())

	if ep := hasAPI(res, "GET", "/api/profile"); ep == nil {
		t.Fatalf("fetch /api/profile was not captured in API_ENDPOINT; API=%+v noise=%+v ambiguous=%+v",
			res.APIEndpoints, res.DroppedNoise, res.Ambiguous)
	}

	noiseCases := []struct {
		value  string
		reason string
	}{
		{"Icon/outline/edit", "jsx:icon"},
		{"Postcode/suburb", "jsx:placeholder"},
		{"customer-profile/get", "call:createAsyncThunk"},
		{"99/99/9999", "objKey:mask"},
	}
	for _, tc := range noiseCases {
		reason, ok := noiseReason(res, tc.value)
		if !ok {
			t.Errorf("noise string %q not in DROPPED_NOISE; noise=%+v",
				tc.value, res.DroppedNoise)
			continue
		}
		if reason != tc.reason {
			t.Errorf("noise %q reason = %q, want %q", tc.value, reason, tc.reason)
		}
	}
	if len(res.Ambiguous) != 0 {
		t.Errorf("expected no AMBIGUOUS items, got %+v", res.Ambiguous)
	}
}

func TestASTAmbiguousCustomBridgeBoundedContext(t *testing.T) {
	// 50 KB single-line minified file with the noisy snippet in the middle.
	pad := strings.Repeat("var a=1;console.log('noise');", 1600) // ~52 KB
	src := []byte(pad + `const EP = "firstName/update"; customBridge.invoke(EP);` + pad)

	res := AnalyzeEndpointsAST(src, analyzeOpts())
	if len(res.Ambiguous) != 1 {
		t.Fatalf("expected 1 AMBIGUOUS item, got %d: %+v", len(res.Ambiguous), res.Ambiguous)
	}
	item := res.Ambiguous[0]
	if item.Value != "firstName/update" {
		t.Errorf("value = %q", item.Value)
	}
	if item.ASTHint != "const:EP" {
		t.Errorf("ast_hint = %q, want const:EP", item.ASTHint)
	}
	if len(item.Contexts) == 0 {
		t.Fatalf("missing contexts")
	}
	ctx := item.Contexts[0]
	idx := strings.Index(ctx, item.Value)
	if idx < 0 {
		t.Fatalf("context does not contain value: %q", ctx)
	}
	// At most 160 bytes on each side of the value (plus line boundary slack).
	if idx > 200 {
		t.Errorf("context too large before value: %d bytes", idx)
	}
	if len(ctx)-(idx+len(item.Value)) > 200 {
		t.Errorf("context too large after value: %d bytes", len(ctx)-(idx+len(item.Value)))
	}
	if len(ctx) > 400 {
		t.Errorf("context length = %d, expected bounded context", len(ctx))
	}
}

func TestASTAmbiguousHintBoundedForIIFEAndMinified(t *testing.T) {
	// An IIFE callee or a huge minified line must never be echoed into
	// AST hints / AmbiguousItem output.
	iife := []byte("(() => { var e = 'x'; customBridge.invoke('/iife/path'); return e; })();\n")
	res := AnalyzeEndpointsAST(iife, analyzeOpts())
	for _, item := range res.Ambiguous {
		if len(item.ASTHint) > 96 {
			t.Errorf("ast_hint too long (%d): %q", len(item.ASTHint), item.ASTHint)
		}
		if strings.Contains(item.ASTHint, "\n") {
			t.Errorf("ast_hint contains newline: %q", item.ASTHint)
		}
	}

	// A 20 KB single line with a call whose callee is a long inline function.
	payload := "const r = " + strings.Repeat("a", 20000) + "( '/minified/path' );"
	res2 := AnalyzeEndpointsAST([]byte(payload), analyzeOpts())
	for _, item := range res2.Ambiguous {
		if len(item.ASTHint) > 96 {
			t.Errorf("minified ast_hint too long (%d)", len(item.ASTHint))
		}
		if len(item.Contexts) > 0 && len(item.Contexts[0]) > 500 {
			t.Errorf("context not bounded: %d bytes", len(item.Contexts[0]))
		}
	}
}

func TestASTEscapedStringStress(t *testing.T) {
	var b strings.Builder
	b.WriteString(`const s = "`)
	for i := 0; i < 2000; i++ {
		b.WriteString(`\"`)
	}
	b.WriteString(`"; const u = fetch("/api/stress", { method: "POST" });`)
	src := []byte(b.String())

	start := time.Now()
	res := AnalyzeEndpointsAST(src, analyzeOpts())
	elapsed := time.Since(start)
	if elapsed > 10*time.Second {
		t.Errorf("AST parse too slow: %s", elapsed)
	}
	if ep := hasAPI(res, "POST", "/api/stress"); ep == nil {
		t.Errorf("fetch after escaped literal not captured; API=%+v", res.APIEndpoints)
	}
}

func TestASTFileSizeCapFallsBackToRegex(t *testing.T) {
	src := []byte(`const EP = "firstName/update"; customBridge.invoke(EP);`)
	res := AnalyzeEndpointsAST(src, ASTOptions{MaxLines: 2, MaxChars: 160, MaxFileBytes: 10})
	if len(res.APIEndpoints) != 0 || len(res.ClientRoutes) != 0 {
		t.Errorf("AST should be skipped over size cap")
	}
	if len(res.Ambiguous) != 1 || res.Ambiguous[0].ASTHint != "ast-unavailable" {
		t.Errorf("ambiguous = %+v, want AST-unavailable fallback", res.Ambiguous)
	}
}

func TestASTMalformedInputDoesNotPanic(t *testing.T) {
	src := []byte(`function ( { [ <Route path="/x" /><div class=`)
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("AnalyzeEndpointsAST panicked on malformed input: %v", r)
		}
	}()
	res := AnalyzeEndpointsAST(src, analyzeOpts())
	if res == nil {
		t.Fatal("nil result")
	}
}

func TestASTDedupMerge(t *testing.T) {
	src := []byte(`
fetch("/api/users", { method: "POST", body: JSON.stringify({ name }) });
axios.post("/api/users", { email, role });
`)
	res := AnalyzeEndpointsAST(src, analyzeOpts())
	count := 0
	for _, ep := range res.APIEndpoints {
		if ep.Method == "POST" && ep.URL == "/api/users" {
			count++
			joined := strings.Join(ep.BodyParams, ",")
			for _, want := range []string{"name", "email", "role"} {
				if !strings.Contains(joined, want) {
					t.Errorf("body_params missing %q: %q", want, joined)
				}
			}
		}
	}
	if count != 1 {
		t.Errorf("expected 1 merged POST /api/users, got %d", count)
	}
}

func TestLooksLikeNumericDateMask(t *testing.T) {
	cases := map[string]bool{
		"99/99/9999":   true,
		"00/00/0000":   true,
		"##/##/####":   true,
		"99-99-9999":   true,
		"____/____":    true,
		"/api/users":   false,
		"99/ab/9999":   false,
		"2024/01/01":   false,
		"99/99/9999/x": false,
	}
	for in, want := range cases {
		if got := looksLikeNumericDateMask(in); got != want {
			t.Errorf("looksLikeNumericDateMask(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestEndpointMasksDroppedByLegacyMatcher(t *testing.T) {
	body := []byte(`const a = { mask: "99/99/9999", other: "00-00-0000" };`)
	got := EndpointsMatchWithOptions(body, nil, nil)
	for _, v := range got {
		if looksLikeNumericDateMask(v) {
			t.Errorf("legacy matcher should drop numeric mask %q", v)
		}
	}
}

func TestExtractBoundedContextSingleLine(t *testing.T) {
	body := strings.Repeat("x", 1000) + `"/api/endpoint"` + strings.Repeat("y", 1000)
	start := strings.Index(body, "/api/endpoint")
	end := start + len("/api/endpoint")
	ctx := extractBoundedContext(body, start, end, 2, 160)
	if len(ctx) > 320+len("/api/endpoint") {
		t.Errorf("context exceeds char bound: %d", len(ctx))
	}
	if !strings.Contains(ctx, "/api/endpoint") {
		t.Errorf("context missing match")
	}
	left := strings.Index(ctx, "/api/endpoint")
	if left > 160 {
		t.Errorf("left context = %d bytes, want <= 160", left)
	}
	right := len(ctx) - (left + len("/api/endpoint"))
	if right > 160 {
		t.Errorf("right context = %d bytes, want <= 160", right)
	}
}

func TestExtractBoundedContextMultiLine(t *testing.T) {
	body := "line1\nline2\nline3\nconst x = \"/api/foo\";\nline5\nline6\nline7"
	start := strings.Index(body, "/api/foo")
	end := start + len("/api/foo")
	ctx := extractBoundedContext(body, start, end, 2, 160)
	for _, want := range []string{"line2", "line3", "/api/foo", "line5", "line6"} {
		if !strings.Contains(ctx, want) {
			t.Errorf("context missing %q: %q", want, ctx)
		}
	}
	for _, absent := range []string{"line1", "line7"} {
		if strings.Contains(ctx, absent) {
			t.Errorf("context should not include %q: %q", absent, ctx)
		}
	}
}

func TestExtractBoundedContextUTF8Boundary(t *testing.T) {
	body := strings.Repeat("é", 200) + "/api/user" + strings.Repeat("é", 200)
	start := strings.Index(body, "/api/user")
	end := start + len("/api/user")
	ctx := extractBoundedContext(body, start, end, 2, 10)
	if !utf8.ValidString(ctx) {
		t.Errorf("context is not valid UTF-8: %q", ctx)
	}
	if !strings.Contains(ctx, "/api/user") {
		t.Errorf("context missing match: %q", ctx)
	}
	left := strings.Index(ctx, "/api/user")
	if left > 10 {
		t.Errorf("left bytes = %d, want <= 10", left)
	}
	if len(ctx)-(left+len("/api/user")) > 10 {
		t.Errorf("right bytes = %d, want <= 10", len(ctx)-(left+len("/api/user")))
	}
}

func TestParseContextWindow(t *testing.T) {
	lines, chars, err := ParseContextWindow("2L,160C")
	if err != nil || lines != 2 || chars != 160 {
		t.Fatalf("got %d,%d,%v", lines, chars, err)
	}
	lines, chars, err = ParseContextWindow("0")
	if err != nil || lines != 0 || chars != 0 {
		t.Fatalf("0 spec: got %d,%d,%v", lines, chars, err)
	}
	if _, _, err := ParseContextWindow("2X"); err == nil {
		t.Errorf("expected error for invalid unit")
	}
}

func TestScoreContext(t *testing.T) {
	high := `fetch("/api/users", { method: "POST" })`
	noise := `<Icon className="icon" placeholder="x" mask="y" data-testid="z" />`
	if scoreContext(high) <= scoreContext(noise) {
		t.Errorf("high score %d should exceed noise score %d", scoreContext(high), scoreContext(noise))
	}
}

func TestEndpointsMatchDetailedThreeContexts(t *testing.T) {
	pad := strings.Repeat("// padding padding padding padding padding padding padding padding padding\n", 4)
	body := []byte(
		`<Icon name="/api/shared" />;` + "\n" + pad +
			`fetch("/api/shared");` + "\n" + pad +
			`const x = { placeholder: "/api/shared" };` + "\n" + pad +
			`axios.get("/api/shared");`)
	hits := EndpointsMatchDetailed(body, nil, nil, 2, 160)
	var hit *RegexEndpointHit
	for i := range hits {
		if hits[i].Value == "/api/shared" {
			hit = &hits[i]
		}
	}
	if hit == nil {
		t.Fatalf("missing /api/shared")
	}
	if len(hit.Contexts) > 3 {
		t.Errorf("contexts = %d, want <= 3", len(hit.Contexts))
	}
	if len(hit.Contexts) < 2 {
		t.Errorf("expected multiple contexts, got %d", len(hit.Contexts))
	}
	// Best-scoring occurrence should be a call site (fetch or axios), not the icon.
	if !strings.Contains(hit.Contexts[0], "fetch(") && !strings.Contains(hit.Contexts[0], "axios") {
		t.Errorf("top context should be call site, got %q", hit.Contexts[0])
	}
}

// ---------------------------------------------------------------------------
// GraphQL AST + persisted query extraction (v2.3)
// ---------------------------------------------------------------------------

func findRPC(res *ASTAnalysis, kind, operation, name string) *RPCHit {
	for i := range res.RPCHits {
		h := &res.RPCHits[i]
		if h.Kind != kind {
			continue
		}
		if operation != "" && h.Operation != operation {
			continue
		}
		if name != "" && h.NameOrURL != name {
			continue
		}
		return h
	}
	return nil
}

func TestGraphQLCompiledOperationDefinition(t *testing.T) {
	src := []byte(`const doc = {
  kind: "Document",
  definitions: [
    {
      kind: "OperationDefinition",
      operation: "mutation",
      name: { kind: "Name", value: "CompletePasskeyRegistration" },
      variableDefinitions: [
        { kind: "VariableDefinition", variable: { kind: "Variable", name: { kind: "Name", value: "input" } } },
      ],
      selectionSet: {
        kind: "SelectionSet",
        selections: [
          { kind: "Field", name: { kind: "Name", value: "completePasskeyRegistration" } },
          { kind: "Field", name: { kind: "Name", value: "__typename" } },
        ],
      },
    },
  ],
};`)
	res := AnalyzeEndpointsAST(src, analyzeOpts())
	h := findRPC(res, "graphql_ast", "mutation", "CompletePasskeyRegistration")
	if h == nil {
		t.Fatalf("missing graphql_ast mutation; rpc=%+v", res.RPCHits)
	}
	if h.Method != "POST" {
		t.Errorf("method = %q, want POST", h.Method)
	}
	if got := strings.Join(h.Variables, ","); got != "input" {
		t.Errorf("variables = %q, want input", got)
	}
	if got := strings.Join(h.RootFields, ","); got != "completePasskeyRegistration" {
		t.Errorf("root_fields = %q, want completePasskeyRegistration (__typename excluded)", got)
	}
	if h.Line <= 0 || h.Context == "" {
		t.Errorf("line/context missing: line=%d ctx=%q", h.Line, h.Context)
	}
}

func TestGraphQLAnonymousOperationFallsBackToFirstField(t *testing.T) {
	src := []byte(`const doc = {
  kind: "OperationDefinition",
  operation: "query",
  selectionSet: { selections: [
    { kind: "Field", name: { kind: "Name", value: "removePasskey" } },
  ] },
};`)
	res := AnalyzeEndpointsAST(src, analyzeOpts())
	if findRPC(res, "graphql_ast", "query", "anonymous:removePasskey") == nil {
		t.Errorf("missing anonymous fallback; rpc=%+v", res.RPCHits)
	}
}

func TestGraphQLPersistedQueryAPQ(t *testing.T) {
	src := []byte(`send({
  operationName: "GetAgentProfile",
  variables: { agencyId: e },
  extensions: {
    persistedQuery: {
      version: 1,
      sha256Hash: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
    },
  },
});`)
	res := AnalyzeEndpointsAST(src, analyzeOpts())
	h := findRPC(res, "graphql_persisted", "", "GetAgentProfile")
	if h == nil {
		t.Fatalf("missing graphql_persisted; rpc=%+v", res.RPCHits)
	}
	if h.SHA256Hash != "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2" {
		t.Errorf("sha256_hash = %q", h.SHA256Hash)
	}
	if got := strings.Join(h.Variables, ","); got != "agencyId" {
		t.Errorf("variables = %q, want agencyId", got)
	}
	if h.Method != "POST" {
		t.Errorf("method = %q, want POST", h.Method)
	}
}

func TestGraphQLPlainOperationWithoutHash(t *testing.T) {
	src := []byte(`client.mutate({ operationName: "CreateOrder", query: "mutation CreateOrder($id: ID) { createOrder }" });`)
	res := AnalyzeEndpointsAST(src, analyzeOpts())
	h := findRPC(res, "graphql_operation", "mutation", "CreateOrder")
	if h == nil {
		t.Fatalf("missing graphql_operation mutation; rpc=%+v", res.RPCHits)
	}
	if h.SHA256Hash != "" {
		t.Errorf("sha256_hash should be empty without persisted metadata: %q", h.SHA256Hash)
	}
}

func TestGraphQLStandalonePersistedQueryDescriptor(t *testing.T) {
	src := []byte(`const descriptor = {
  operationName: "GetPasskeys",
  persistedQuery: { version: 1, sha256Hash: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" },
};`)
	res := AnalyzeEndpointsAST(src, analyzeOpts())
	if findRPC(res, "graphql_persisted", "", "GetPasskeys") == nil {
		t.Errorf("missing standalone persisted descriptor; rpc=%+v", res.RPCHits)
	}
}

func TestGraphQLASTDedupMergesMetadata(t *testing.T) {
	src := []byte(`const doc = {
  kind: "OperationDefinition", operation: "query",
  name: { kind: "Name", value: "GetAgentProfile" },
  variableDefinitions: [ { variable: { name: { kind: "Name", value: "agencyId" } } } ],
  selectionSet: { selections: [ { kind: "Field", name: { kind: "Name", value: "agentProfile" } } ] },
};
const apq = {
  operationName: "GetAgentProfile",
  variables: { agencyId: e },
  extensions: { persistedQuery: { sha256Hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" } },
};`)
	res := AnalyzeEndpointsAST(src, analyzeOpts())
	count := 0
	var h *RPCHit
	for i := range res.RPCHits {
		if res.RPCHits[i].NameOrURL == "GetAgentProfile" {
			count++
			h = &res.RPCHits[i]
		}
	}
	if count != 1 {
		t.Fatalf("expected 1 deduped GetAgentProfile hit, got %d: %+v", count, res.RPCHits)
	}
	if h.SHA256Hash == "" || len(h.Variables) != 1 || len(h.RootFields) != 1 {
		t.Errorf("merged metadata incomplete: %+v", h)
	}
}

func TestGraphQLNegativeNoiseCases(t *testing.T) {
	src := []byte(`
const frag = {
  kind: "FragmentDefinition",
  name: { kind: "Name", value: "PasskeyFields" },
  selectionSet: { selections: [ { kind: "Field", name: { kind: "Name", value: "id" } } ] },
};
const possibleTypes = {
  PasskeyAuthChallengeResponse: ["RegistrationOptions", "AuthenticationOptions"],
  User: ["Member", "Guest"],
};
const log = { operationName: "click", level: "info" };
const telemetry = { operationName: "VAC_EgClickstreamError", eventName: "vac.runtime" };
`)
	res := AnalyzeEndpointsAST(src, analyzeOpts())
	if len(res.RPCHits) != 0 {
		t.Errorf("negative noise emitted RPC hits: %+v", res.RPCHits)
	}

	// possibleTypes must never produce graphql_ast or persisted hits either.
	src2 := []byte(`const schema = { possibleTypes: { PasskeyAuthChallengeResponse: ["RegistrationOptions"] } };`)
	res2 := AnalyzeEndpointsAST(src2, analyzeOpts())
	if len(res2.RPCHits) != 0 {
		t.Errorf("possibleTypes emitted RPC hits: %+v", res2.RPCHits)
	}
}
