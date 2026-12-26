package scanner

import (
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	sitter "github.com/odvcencio/gotreesitter"
	"github.com/odvcencio/gotreesitter/grammars/javascript"
	"github.com/praetorian-inc/jsluice"
)

// Bucket names used by the deterministic 4-bucket triage.
const (
	BucketAPIEndpoint  = "API_ENDPOINT"
	BucketClientRoute  = "CLIENT_ROUTE"
	BucketDroppedNoise = "DROPPED_NOISE"
	BucketAmbiguous    = "AMBIGUOUS"
)

// DefaultASTMaxFileBytes is the size cap above which AST parsing is skipped
// and the analyzer falls back to the regex pass (5 MB).
const DefaultASTMaxFileBytes = 5 * 1024 * 1024

// DefaultEndpointContext is the default dual-bounded context window.
const DefaultEndpointContext = "2L,160C"

// APIEndpoint is a confirmed HTTP API call extracted from the AST.
type APIEndpoint struct {
	URL         string            `json:"url"`
	Method      string            `json:"method"`
	QueryParams []string          `json:"query_params,omitempty"`
	BodyParams  []string          `json:"body_params,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	ContentType string            `json:"content_type,omitempty"`
	SourceType  string            `json:"source_type"`
	Line        int               `json:"line"`
	Context     string            `json:"context,omitempty"`
}

// ClientRoute is a confirmed client-side SPA route.
type ClientRoute struct {
	URL     string `json:"url"`
	Via     string `json:"via"`
	Line    int    `json:"line"`
	Context string `json:"context,omitempty"`
}

// DroppedNoise is a regex candidate deterministically excluded by its AST
// syntactic role.
type DroppedNoise struct {
	Value  string `json:"value"`
	Reason string `json:"reason"`
	Line   int    `json:"line"`
}

// AmbiguousItem is a regex candidate the AST could not prove API, route, or
// noise.
type AmbiguousItem struct {
	Value    string   `json:"value"`
	ASTHint  string   `json:"ast_hint"`
	Line     int      `json:"line"`
	Contexts []string `json:"contexts,omitempty"`
}

// ASTAnalysis holds the four triage buckets for one source.
type ASTAnalysis struct {
	APIEndpoints     []APIEndpoint
	ClientRoutes     []ClientRoute
	Ambiguous        []AmbiguousItem
	DroppedNoise     []DroppedNoise
	DetectedWrappers []WrapperSummary
	IndirectWrappers []IndirectWrapperHit
	RPCHits          []RPCHit
	RPCAndRealtime   []RPCHit
	consumedSpans    []byteSpan
}

// ASTOptions configures AnalyzeEndpointsAST.
type ASTOptions struct {
	FilterExtensions []string
	Excluder         *Excluder
	MaxLines         int // context lines per side; 0 disables if MaxChars also 0
	MaxChars         int // context bytes per side; 0 disables if MaxLines also 0
	MaxFileBytes     int // 0 => DefaultASTMaxFileBytes
	CrossFile        *CrossFileIndex
	FileKey          string
}

func (o ASTOptions) maxBytes() int {
	if o.MaxFileBytes > 0 {
		return o.MaxFileBytes
	}
	return DefaultASTMaxFileBytes
}

var (
	templateVarRe       = regexp.MustCompile(`\$\{[^}]+\}`)
	jsxRouteTags        = map[string]string{"Route": "path", "Link": "to", "NavLink": "to", "Navigate": "to"}
	jsxNoiseAttrs       = map[string]struct{}{"icon": {}, "className": {}, "class": {}, "placeholder": {}, "mask": {}, "alt": {}, "title": {}, "aria-label": {}, "data-testid": {}, "testId": {}, "d": {}, "viewBox": {}}
	jsxNoiseAttrsLower  = map[string]struct{}{"icon": {}, "classname": {}, "class": {}, "placeholder": {}, "mask": {}, "alt": {}, "title": {}, "aria-label": {}, "data-testid": {}, "testid": {}, "d": {}, "viewbox": {}}
	noiseCallFns        = map[string]struct{}{"createAsyncThunk": {}, "createAction": {}, "createSlice": {}, "track": {}, "gtag": {}, "trackEvent": {}, "Error": {}}
	noiseObjectKeys     = map[string]struct{}{"icon": {}, "mask": {}, "placeholder": {}, "label": {}, "en-GB": {}, "en-US": {}, "nl-NL": {}, "className": {}, "displayName": {}, "content_type": {}, "event": {}}
	noiseObjectKeysFold = map[string]struct{}{"icon": {}, "mask": {}, "placeholder": {}, "label": {}, "engb": {}, "enus": {}, "nlnl": {}, "classname": {}, "displayname": {}, "content_type": {}, "event": {}}
	customAPIClientRe   = regexp.MustCompile(`(?i)^(api|http|rest|client|service).*?\.(get|post|put|patch|delete|request)$`)
	axiosMethods        = map[string]struct{}{"get": {}, "post": {}, "put": {}, "patch": {}, "delete": {}, "head": {}}
	httpMethods         = map[string]struct{}{"GET": {}, "POST": {}, "PUT": {}, "PATCH": {}, "DELETE": {}, "HEAD": {}, "OPTIONS": {}}
)

// AnalyzeEndpointsAST runs the hybrid jsluice AST + regex triage over body.
func AnalyzeEndpointsAST(body []byte, opts ASTOptions) (res *ASTAnalysis) {
	res = &ASTAnalysis{}
	defer func() {
		if r := recover(); r != nil {
			// Never crash the scan: fall back to the regex pass.
			fallback := &ASTAnalysis{}
			regexLeftovers(body, opts, fallback, true)
			res = fallback
		}
	}()

	if len(body) == 0 {
		return res
	}

	if len(body) > opts.maxBytes() {
		regexLeftovers(body, opts, res, true)
		return res
	}

	ast := &ASTAnalysis{}
	astPanicked := false
	func() {
		defer func() {
			if r := recover(); r != nil {
				astPanicked = true
				ast = &ASTAnalysis{}
			}
		}()
		runASTPasses(body, opts, ast)
	}()

	res.APIEndpoints = ast.APIEndpoints
	res.ClientRoutes = ast.ClientRoutes
	res.DetectedWrappers = ast.DetectedWrappers
	res.IndirectWrappers = ast.IndirectWrappers
	res.RPCHits = ast.RPCHits
	res.RPCAndRealtime = ast.RPCAndRealtime
	res.consumedSpans = ast.consumedSpans

	regexLeftovers(body, opts, res, astPanicked)
	return res
}

// ---------------------------------------------------------------------------
// AST passes
// ---------------------------------------------------------------------------

func runASTPasses(body []byte, opts ASTOptions, out *ASTAnalysis) {
	analyzer := jsluice.NewAnalyzer(body)
	registerCustomURLMatchers(analyzer)

	bodyStr := string(body)
	lines := newLineIndex(bodyStr)

	apiAccs := newAPIMergeSet(bodyStr, lines, opts)
	routeAccs := newRouteMergeSet(bodyStr, lines, opts)

	rawURLs := analyzer.GetURLs()
	hasFetchMethod := make(map[string]bool)
	for _, u := range rawURLs {
		if u == nil {
			continue
		}
		if u.Type == "fetch" && u.Method != "" {
			hasFetchMethod[u.URL] = true
		}
	}

	for _, u := range rawURLs {
		if u == nil || u.URL == "" {
			continue
		}
		t := u.Type
		// Skip generic string/template literal catch-all: regex leftovers
		// handle those with AST syntactic-role tagging.
		if t == "stringLiteral" || t == "template_string" {
			continue
		}
		// jsluice's generic call matcher duplicates fetch with an empty method.
		if t == "fetch" && u.Method == "" && hasFetchMethod[u.URL] {
			continue
		}

		switch {
		case t == "fetch" || t == "XMLHttpRequest.open" || isJQueryCall(t) || t == "fetchCustom":
			method := normalizeMethod(u.Method)
			if method == "" {
				method = "GET"
			}
			endpoint := APIEndpoint{
				URL:         u.URL,
				Method:      method,
				QueryParams: append([]string(nil), u.QueryParams...),
				BodyParams:  append([]string(nil), u.BodyParams...),
				Headers:     cloneStringMap(u.Headers),
				ContentType: u.ContentType,
				SourceType:  sourceTypeFor(t),
			}
			apiAccs.add(endpoint, u.Source, bodyStr, lines)

		case t == "axios":
			method := normalizeMethod(u.Method)
			if method == "" {
				if suffix := methodFromCallName(t); suffix != "" {
					method = suffix
				} else {
					method = "GET"
				}
			}
			endpoint := APIEndpoint{
				URL:         u.URL,
				Method:      method,
				QueryParams: append([]string(nil), u.QueryParams...),
				BodyParams:  append([]string(nil), u.BodyParams...),
				Headers:     cloneStringMap(u.Headers),
				ContentType: u.ContentType,
				SourceType:  "axios",
			}
			apiAccs.add(endpoint, u.Source, bodyStr, lines)

		case t == "customClient":
			method := normalizeMethod(u.Method)
			if method == "" {
				method = "GET"
			}
			endpoint := APIEndpoint{
				URL:         u.URL,
				Method:      method,
				QueryParams: append([]string(nil), u.QueryParams...),
				BodyParams:  append([]string(nil), u.BodyParams...),
				Headers:     cloneStringMap(u.Headers),
				ContentType: u.ContentType,
				SourceType:  "customClient",
			}
			apiAccs.add(endpoint, u.Source, bodyStr, lines)

		case customAPIClientRe.MatchString(t):
			method := methodFromCallName(t)
			if method == "" {
				method = "GET"
			}
			endpoint := APIEndpoint{
				URL:         u.URL,
				Method:      method,
				QueryParams: append([]string(nil), u.QueryParams...),
				BodyParams:  append([]string(nil), u.BodyParams...),
				Headers:     cloneStringMap(u.Headers),
				ContentType: u.ContentType,
				SourceType:  "customClient",
			}
			apiAccs.add(endpoint, u.Source, bodyStr, lines)

		case t == "locationAssignment" || t == "locationReplacement" || t == "window.open":
			if isInternalPath(u.URL) {
				routeAccs.add(ClientRoute{URL: u.URL, Via: t}, u.Source, bodyStr, lines)
			}

		case t == "navigate" || t == "router.push" || t == "router.replace" || isRouterNavCall(t):
			if isInternalPath(u.URL) {
				via := t
				if t == "navigate" {
					via = "navigate"
				}
				routeAccs.add(ClientRoute{URL: u.URL, Via: via}, u.Source, bodyStr, lines)
			}

		case strings.HasPrefix(t, "jsxRoute:"):
			if isInternalPath(u.URL) {
				routeAccs.add(ClientRoute{URL: u.URL, Via: "jsx:" + strings.TrimPrefix(t, "jsxRoute:")}, u.Source, bodyStr, lines)
			}

		case t == "routeConfig":
			if isInternalPath(u.URL) {
				routeAccs.add(ClientRoute{URL: u.URL, Via: "routeConfig"}, u.Source, bodyStr, lines)
			}
		}
	}

	// Custom analyzer.Query passes for JSX routes and route config objects
	// (these node types are not visited by jsluice's built-in GetURLs query).
	extractJSXRoutes(analyzer, routeAccs, bodyStr, lines)
	extractRouteConfigs(analyzer, routeAccs, bodyStr, lines)
	if hits, spans := extractRPCHits(bodyStr, opts, lines); len(hits) > 0 || len(spans) > 0 {
		out.RPCHits = hits
		out.RPCAndRealtime = hits
		out.consumedSpans = append(out.consumedSpans, spans...)
	}

	if opts.CrossFile != nil {
		resolveKey := opts.FileKey
		if _, ok := opts.CrossFile.Files[resolveKey]; !ok {
			if k, ok2 := opts.CrossFile.matchFileKey(resolveKey); ok2 {
				resolveKey = k
			}
		}
		out.DetectedWrappers = opts.CrossFile.DetectedWrappers(resolveKey)
		out.IndirectWrappers = opts.CrossFile.IndirectWrappers(resolveKey)
		_, indexed := opts.CrossFile.Files[resolveKey]
		if fi := opts.CrossFile.Files[resolveKey]; fi != nil {
			out.consumedSpans = append(out.consumedSpans, fi.ConsumedSpans...)
		}
		if resolveKey != "" && (indexed || IsJSSourceFile(resolveKey)) {
			opts.FileKey = resolveKey
			if spans := resolveCrossFileCalls(bodyStr, opts, apiAccs); len(spans) > 0 {
				out.consumedSpans = append(out.consumedSpans, spans...)
			}
		}
	}

	out.APIEndpoints = apiAccs.list()
	out.ClientRoutes = routeAccs.list()
}

func isJQueryCall(t string) bool {
	switch t {
	case "$.get", "$.post", "$.ajax", "jQuery.get", "jQuery.post", "jQuery.ajax":
		return true
	}
	return false
}

func isRouterNavCall(t string) bool {
	switch t {
	case "router.push", "router.replace":
		return true
	}
	if strings.HasSuffix(t, ".push") || strings.HasSuffix(t, ".replace") {
		obj := t[:strings.LastIndex(t, ".")]
		return strings.Contains(strings.ToLower(obj), "router")
	}
	return false
}

func sourceTypeFor(t string) string {
	switch t {
	case "fetch", "fetchCustom":
		return "fetch"
	case "XMLHttpRequest.open":
		return "xhr"
	case "$.get", "$.post", "$.ajax", "jQuery.get", "jQuery.post", "jQuery.ajax":
		return "jquery"
	}
	return t
}

// registerCustomURLMatchers adds matchers for fetch body params, axios, and
// the generic API client heuristic. They run on call_expression nodes visited
// by jsluice's GetURLs pass.
func registerCustomURLMatchers(a *jsluice.Analyzer) {
	a.AddURLMatcher(jsluice.URLMatcher{Type: "call_expression", Fn: matchFetchDetailed})
	a.AddURLMatcher(jsluice.URLMatcher{Type: "call_expression", Fn: matchAxios})
	a.AddURLMatcher(jsluice.URLMatcher{Type: "call_expression", Fn: matchCustomClient})
}

func matchFetchDetailed(n *jsluice.Node) *jsluice.URL {
	fn := n.ChildByFieldName("function")
	if !fn.IsValid() {
		return nil
	}
	name := fn.Content()
	if name != "fetch" && name != "window.fetch" && name != "globalThis.fetch" {
		return nil
	}
	args := n.ChildByFieldName("arguments")
	if !args.IsValid() || args.NamedChildCount() == 0 {
		return nil
	}
	urlArg := args.NamedChild(0)
	if !urlArg.IsValid() || !urlArg.IsStringy() {
		return nil
	}
	u := &jsluice.URL{
		URL:    urlArg.CollapsedString(),
		Method: "GET",
		Type:   "fetchCustom",
		Source: n.Content(),
	}
	init := args.NamedChild(1)
	if init == nil || init.Type() != "object" {
		return u
	}
	obj := init.AsObject()
	if m := obj.GetStringI("method", ""); m != "" {
		u.Method = strings.ToUpper(m)
	}
	u.Headers = headersFromObject(obj)
	if ct := contentTypeFromHeaders(u.Headers); ct != "" {
		u.ContentType = ct
	}
	if bodyNode := obj.GetNode("body"); bodyNode != nil && bodyNode.IsValid() {
		keys, isJSON := bodyKeys(bodyNode)
		if len(keys) > 0 {
			u.BodyParams = keys
			if u.ContentType == "" && isJSON {
				u.ContentType = "application/json"
			}
		}
	}
	return u
}

func matchAxios(n *jsluice.Node) *jsluice.URL {
	fn := n.ChildByFieldName("function")
	if !fn.IsValid() {
		return nil
	}
	name := fn.Content()
	parts := strings.Split(name, ".")
	if len(parts) == 0 {
		return nil
	}
	last := parts[len(parts)-1]
	base := ""
	if len(parts) >= 2 {
		base = parts[len(parts)-2]
	}
	args := n.ChildByFieldName("arguments")
	if !args.IsValid() || args.NamedChildCount() == 0 {
		return nil
	}

	// axios({ url, method, data, params, headers })
	if last == "axios" || (base == "axios" && last == "request") {
		first := args.NamedChild(0)
		if first == nil || first.Type() != "object" {
			return nil
		}
		obj := first.AsObject()
		urlNode := obj.GetNode("url")
		if urlNode == nil || !urlNode.IsValid() || !urlNode.IsStringy() {
			return nil
		}
		url := urlNode.CollapsedString()
		if url == "" {
			return nil
		}
		method := normalizeMethod(stringValueNode(obj.GetNode("method")))
		if method == "" {
			method = "GET"
		}
		u := &jsluice.URL{
			URL:     url,
			Method:  method,
			Headers: headersFromObject(obj),
			Type:    "axios",
			Source:  n.Content(),
		}
		if ct := contentTypeFromHeaders(u.Headers); ct != "" {
			u.ContentType = ct
		}
		if dataNode := obj.GetNode("data"); dataNode != nil && dataNode.IsValid() {
			u.BodyParams = objectLikeKeys(dataNode)
			if u.ContentType == "" && len(u.BodyParams) > 0 {
				u.ContentType = "application/json"
			}
		}
		if paramsNode := obj.GetNode("params"); paramsNode != nil && paramsNode.IsValid() {
			u.QueryParams = objectLikeKeys(paramsNode)
		}
		return u
	}

	// axios.get/post/put/patch/delete/head(url, ...)
	if base != "axios" {
		return nil
	}
	if _, ok := axiosMethods[last]; !ok {
		return nil
	}
	first := args.NamedChild(0)
	if first == nil || !first.IsValid() || !first.IsStringy() {
		return nil
	}
	method := strings.ToUpper(last)
	u := &jsluice.URL{
		URL:    first.CollapsedString(),
		Method: method,
		Type:   "axios",
		Source: n.Content(),
	}
	if u.URL == "" {
		return nil
	}
	second := args.NamedChild(1)
	if second == nil || !second.IsValid() || second.Type() != "object" {
		return u
	}
	obj := second.AsObject()
	u.Headers = headersFromObject(obj)
	if ct := contentTypeFromHeaders(u.Headers); ct != "" {
		u.ContentType = ct
	}
	if method == "GET" || method == "DELETE" || method == "HEAD" {
		if paramsNode := obj.GetNode("params"); paramsNode != nil && paramsNode.IsValid() {
			u.QueryParams = objectLikeKeys(paramsNode)
		}
		return u
	}
	// Write methods: second argument is usually the request body itself
	// (axios.put(url, { postcode })); it can also be a config object with
	// a nested `data` property.
	if dataNode := obj.GetNode("data"); dataNode != nil && dataNode.IsValid() {
		u.BodyParams = objectLikeKeys(dataNode)
	} else {
		u.BodyParams = objectLikeKeysExcluding(second, axiosConfigKeys)
	}
	if u.ContentType == "" && len(u.BodyParams) > 0 {
		u.ContentType = "application/json"
	}
	return u
}

var axiosConfigKeys = map[string]struct{}{
	"headers": {}, "params": {}, "timeout": {}, "signal": {}, "withCredentials": {},
	"responseType": {}, "auth": {}, "baseURL": {}, "transformRequest": {}, "transformResponse": {},
	"validateStatus": {}, "onUploadProgress": {}, "onDownloadProgress": {}, "maxContentLength": {},
	"maxBodyLength": {}, "maxRedirects": {}, "httpAgent": {}, "httpsAgent": {},
}

func matchCustomClient(n *jsluice.Node) *jsluice.URL {
	fn := n.ChildByFieldName("function")
	if !fn.IsValid() {
		return nil
	}
	name := fn.Content()
	if !customAPIClientRe.MatchString(name) {
		return nil
	}
	args := n.ChildByFieldName("arguments")
	if !args.IsValid() || args.NamedChildCount() == 0 {
		return nil
	}
	first := args.NamedChild(0)
	if first == nil || !first.IsValid() || !first.IsStringy() {
		return nil
	}
	u := &jsluice.URL{
		URL:    first.CollapsedString(),
		Method: methodFromCallName(name),
		Type:   "customClient",
		Source: n.Content(),
	}
	if u.URL == "" {
		return nil
	}
	if u.Method == "" {
		u.Method = "GET"
	}
	second := args.NamedChild(1)
	if second != nil && second.IsValid() && second.Type() == "object" {
		obj := second.AsObject()
		u.Headers = headersFromObject(obj)
		if ct := contentTypeFromHeaders(u.Headers); ct != "" {
			u.ContentType = ct
		}
		if u.Method == "GET" || u.Method == "DELETE" || u.Method == "HEAD" {
			if paramsNode := obj.GetNode("params"); paramsNode != nil && paramsNode.IsValid() {
				u.QueryParams = objectLikeKeys(paramsNode)
			} else {
				u.QueryParams = objectLikeKeysExcluding(second, axiosConfigKeys)
			}
		} else {
			if dataNode := obj.GetNode("data"); dataNode != nil && dataNode.IsValid() {
				u.BodyParams = objectLikeKeys(dataNode)
			} else {
				u.BodyParams = objectLikeKeysExcluding(second, axiosConfigKeys)
			}
		}
	}
	return u
}

func methodFromCallName(name string) string {
	idx := strings.LastIndex(name, ".")
	if idx < 0 || idx+1 >= len(name) {
		return ""
	}
	last := strings.ToLower(name[idx+1:])
	switch last {
	case "get", "post", "put", "patch", "delete", "head":
		return strings.ToUpper(last)
	case "request", "ajax":
		return "GET"
	}
	return ""
}

func normalizeMethod(m string) string {
	m = strings.ToUpper(strings.TrimSpace(m))
	if _, ok := httpMethods[m]; ok {
		return m
	}
	return ""
}

func isInternalPath(s string) bool {
	return strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "//")
}

func stringValueNode(n *jsluice.Node) string {
	if n == nil || !n.IsValid() || !n.IsStringLiteral() {
		return ""
	}
	return n.RawString()
}

func headersFromObject(obj jsluice.Object) map[string]string {
	if !obj.HasValidNode() {
		return nil
	}
	h := obj.GetObject("headers")
	if !h.HasValidNode() {
		return nil
	}
	m := h.AsMap()
	if len(m) == 0 {
		return nil
	}
	return m
}

func contentTypeFromHeaders(headers map[string]string) string {
	for k, v := range headers {
		if strings.EqualFold(k, "content-type") {
			return v
		}
	}
	return ""
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// objectLikeKeys extracts property names from a jsluice object node,
// including ES shorthand properties ({ postcode }).
func objectLikeKeys(n *jsluice.Node) []string {
	return objectLikeKeysExcluding(n, nil)
}

func objectLikeKeysExcluding(n *jsluice.Node, exclude map[string]struct{}) []string {
	if n == nil || !n.IsValid() || n.Type() != "object" {
		return nil
	}
	out := make([]string, 0, n.NamedChildCount())
	seen := make(map[string]struct{}, n.NamedChildCount())
	for i := 0; i < n.NamedChildCount(); i++ {
		ch := n.NamedChild(i)
		var key string
		switch ch.Type() {
		case "pair":
			k := ch.ChildByFieldName("key")
			if k == nil || !k.IsValid() {
				continue
			}
			key = cleanPropertyKey(k.Content())
		case "shorthand_property_identifier", "shorthand_property_identifier_pattern":
			key = ch.Content()
		default:
			continue
		}
		if key == "" {
			continue
		}
		if exclude != nil {
			if _, skip := exclude[key]; skip {
				continue
			}
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, key)
	}
	return out
}

func cleanPropertyKey(raw string) string {
	raw = strings.TrimSpace(raw)
	if len(raw) >= 2 && (raw[0] == '"' || raw[0] == '\'' || raw[0] == '`') {
		return jsluice.Unescape(raw[1 : len(raw)-1])
	}
	return raw
}

// bodyKeys extracts request body parameter names from a fetch `body` node.
// Returns keys and whether the body is JSON.
func bodyKeys(n *jsluice.Node) ([]string, bool) {
	if n == nil || !n.IsValid() {
		return nil, false
	}
	switch n.Type() {
	case "object":
		return objectLikeKeys(n), false
	case "call_expression":
		fn := n.ChildByFieldName("function")
		if fn.IsValid() && fn.Content() == "JSON.stringify" {
			args := n.ChildByFieldName("arguments")
			if args.IsValid() && args.NamedChildCount() > 0 {
				return objectLikeKeys(args.NamedChild(0)), true
			}
		}
	}
	return nil, false
}

// extractJSXRoutes queries JSX elements for <Route path>, <Link to>,
// <NavLink to>, and <Navigate to>.
func extractJSXRoutes(a *jsluice.Analyzer, routes *routeMergeSet, bodyStr string, lines lineIndex) {
	for _, q := range []string{"(jsx_self_closing_element) @el", "(jsx_opening_element) @el"} {
		a.Query(q, func(n *jsluice.Node) {
			nameNode := n.ChildByFieldName("name")
			if !nameNode.IsValid() {
				return
			}
			tag := nameNode.Content()
			attrName, ok := jsxRouteTags[tag]
			if !ok {
				return
			}
			val := jsxAttrValue(n, attrName)
			if val == "" || !isInternalPath(val) {
				return
			}
			routes.add(ClientRoute{URL: val, Via: "jsx:" + tag}, n.Content(), bodyStr, lines)
		})
	}
}

func jsxAttrValue(n *jsluice.Node, attr string) string {
	for i := 0; i < n.NamedChildCount(); i++ {
		ch := n.NamedChild(i)
		if ch.Type() != "jsx_attribute" {
			continue
		}
		key := ch.NamedChild(0)
		if key == nil || !key.IsValid() || key.Content() != attr {
			continue
		}
		val := ch.NamedChild(1)
		if val == nil || !val.IsValid() {
			return ""
		}
		if val.Type() == "string" || val.Type() == "template_string" {
			if !val.IsStringLiteral() {
				return ""
			}
			return val.DecodedString()
		}
	}
	return ""
}

// extractRouteConfigs queries objects that look like router config entries:
// { path: "/...", element|component|Component|lazy: ... }.
func extractRouteConfigs(a *jsluice.Analyzer, routes *routeMergeSet, bodyStr string, lines lineIndex) {
	a.Query("(object) @obj", func(n *jsluice.Node) {
		var path string
		hasRouteTarget := false
		for i := 0; i < n.NamedChildCount(); i++ {
			pair := n.NamedChild(i)
			if pair.Type() != "pair" {
				continue
			}
			keyNode := pair.ChildByFieldName("key")
			if !keyNode.IsValid() {
				continue
			}
			key := cleanPropertyKey(keyNode.Content())
			switch key {
			case "path":
				val := pair.ChildByFieldName("value")
				if val != nil && val.IsValid() && val.IsStringLiteral() {
					path = val.DecodedString()
				}
			case "element", "component", "Component", "lazy":
				hasRouteTarget = true
			}
		}
		if path == "" || !hasRouteTarget || !isInternalPath(path) {
			return
		}
		routes.add(ClientRoute{URL: path, Via: "routeConfig"}, n.Content(), bodyStr, lines)
	})
}

// ---------------------------------------------------------------------------
// Merge sets for API endpoints and client routes
// ---------------------------------------------------------------------------

type apiMergeSet struct {
	body  string
	lines lineIndex
	opts  ASTOptions
	order []string
	byKey map[string]*apiMergeEntry
}

type apiMergeEntry struct {
	ep      APIEndpoint
	qSeen   map[string]struct{}
	bSeen   map[string]struct{}
	bestCtx int
	hasCtx  bool
}

func newAPIMergeSet(body string, lines lineIndex, opts ASTOptions) *apiMergeSet {
	return &apiMergeSet{body: body, lines: lines, opts: opts, byKey: make(map[string]*apiMergeEntry)}
}

func (s *apiMergeSet) add(ep APIEndpoint, source, body string, lines lineIndex) {
	if ep.URL == "" {
		return
	}
	ep.Method = normalizeMethod(ep.Method)
	if ep.Method == "" {
		ep.Method = "GET"
	}
	key := ep.Method + "\x00" + ep.URL
	entry := s.byKey[key]
	if entry == nil {
		entry = &apiMergeEntry{
			ep:    ep,
			qSeen: make(map[string]struct{}),
			bSeen: make(map[string]struct{}),
		}
		entry.ep.QueryParams = nil
		entry.ep.BodyParams = nil
		s.byKey[key] = entry
		s.order = append(s.order, key)
	}
	for _, p := range ep.QueryParams {
		if p == "" {
			continue
		}
		if _, dup := entry.qSeen[p]; !dup {
			entry.qSeen[p] = struct{}{}
			entry.ep.QueryParams = append(entry.ep.QueryParams, p)
		}
	}
	for _, p := range ep.BodyParams {
		if p == "" {
			continue
		}
		if _, dup := entry.bSeen[p]; !dup {
			entry.bSeen[p] = struct{}{}
			entry.ep.BodyParams = append(entry.ep.BodyParams, p)
		}
	}
	if entry.ep.Headers == nil && len(ep.Headers) > 0 {
		entry.ep.Headers = cloneStringMap(ep.Headers)
	} else if entry.ep.Headers != nil && len(ep.Headers) > 0 {
		for k, v := range ep.Headers {
			if _, exists := entry.ep.Headers[k]; !exists {
				entry.ep.Headers[k] = v
			}
		}
	}
	if entry.ep.ContentType == "" && ep.ContentType != "" {
		entry.ep.ContentType = ep.ContentType
	}
	if entry.ep.SourceType == "" {
		entry.ep.SourceType = ep.SourceType
	}

	start, end := locateValueSpan(body, ep.URL, source)
	line := lines.lineAt(start)
	ctx := extractBoundedContext(body, start, end, s.opts.MaxLines, s.opts.MaxChars)
	score := scoreContext(ctx)
	if !entry.hasCtx || score > entry.bestCtx || (score == entry.bestCtx && (entry.ep.Line == 0 || line < entry.ep.Line)) {
		entry.hasCtx = true
		entry.bestCtx = score
		entry.ep.Line = line
		entry.ep.Context = ctx
	}
}

// addWithSpan adds an endpoint whose wrapper call site already supplied its
// exact byte span, so line/context do not need to be relocated by URL text.
func (s *apiMergeSet) addWithSpan(ep APIEndpoint, source string, start, end int) {
	if ep.URL == "" {
		return
	}
	ep.Method = normalizeMethod(ep.Method)
	if ep.Method == "" {
		ep.Method = "GET"
	}
	key := ep.Method + "\x00" + ep.URL
	entry := s.byKey[key]
	if entry == nil {
		entry = &apiMergeEntry{
			ep:    ep,
			qSeen: make(map[string]struct{}),
			bSeen: make(map[string]struct{}),
		}
		entry.ep.QueryParams = nil
		entry.ep.BodyParams = nil
		s.byKey[key] = entry
		s.order = append(s.order, key)
	}
	entry.ep.Headers = mergeStringMaps(entry.ep.Headers, ep.Headers)
	if entry.ep.ContentType == "" && ep.ContentType != "" {
		entry.ep.ContentType = ep.ContentType
	}
	if entry.ep.SourceType == "" {
		entry.ep.SourceType = ep.SourceType
	}
	for _, p := range ep.QueryParams {
		if p == "" {
			continue
		}
		if _, dup := entry.qSeen[p]; !dup {
			entry.qSeen[p] = struct{}{}
			entry.ep.QueryParams = append(entry.ep.QueryParams, p)
		}
	}
	for _, p := range ep.BodyParams {
		if p == "" {
			continue
		}
		if _, dup := entry.bSeen[p]; !dup {
			entry.bSeen[p] = struct{}{}
			entry.ep.BodyParams = append(entry.ep.BodyParams, p)
		}
	}
	line := s.lines.lineAt(start)
	ctx := extractBoundedContext(s.body, start, end, s.opts.MaxLines, s.opts.MaxChars)
	if !entry.hasCtx {
		entry.hasCtx = true
		entry.ep.Line = line
		entry.ep.Context = ctx
	}
}

func mergeStringMaps(dst, src map[string]string) map[string]string {
	if len(src) == 0 {
		return dst
	}
	if dst == nil {
		return cloneStringMap(src)
	}
	for k, v := range src {
		if _, ok := dst[k]; !ok {
			dst[k] = v
		}
	}
	return dst
}

func (s *apiMergeSet) list() []APIEndpoint {
	out := make([]APIEndpoint, 0, len(s.order))
	for _, k := range s.order {
		ep := s.byKey[k].ep
		if ep.QueryParams == nil {
			ep.QueryParams = []string{}
		}
		if ep.BodyParams == nil {
			ep.BodyParams = []string{}
		}
		out = append(out, ep)
	}
	return out
}

type routeMergeSet struct {
	body  string
	lines lineIndex
	opts  ASTOptions
	order []string
	byURL map[string]*routeMergeEntry
}

type routeMergeEntry struct {
	route   ClientRoute
	bestCtx int
	hasCtx  bool
}

func newRouteMergeSet(body string, lines lineIndex, opts ASTOptions) *routeMergeSet {
	return &routeMergeSet{body: body, lines: lines, opts: opts, byURL: make(map[string]*routeMergeEntry)}
}

func (s *routeMergeSet) add(r ClientRoute, source, body string, lines lineIndex) {
	if r.URL == "" {
		return
	}
	entry := s.byURL[r.URL]
	if entry == nil {
		entry = &routeMergeEntry{route: r}
		s.byURL[r.URL] = entry
		s.order = append(s.order, r.URL)
	} else if entry.route.Via == "" {
		entry.route.Via = r.Via
	}
	start, end := locateValueSpan(body, r.URL, source)
	line := lines.lineAt(start)
	ctx := extractBoundedContext(body, start, end, s.opts.MaxLines, s.opts.MaxChars)
	score := scoreContext(ctx)
	if !entry.hasCtx || score > entry.bestCtx || (score == entry.bestCtx && (entry.route.Line == 0 || line < entry.route.Line)) {
		entry.hasCtx = true
		entry.bestCtx = score
		entry.route.Line = line
		entry.route.Context = ctx
	}
}

func (s *routeMergeSet) list() []ClientRoute {
	out := make([]ClientRoute, 0, len(s.order))
	for _, u := range s.order {
		out = append(out, s.byURL[u].route)
	}
	return out
}

// ---------------------------------------------------------------------------
// Regex leftovers: AST noise / ambiguity triage
// ---------------------------------------------------------------------------

type nodeClass struct {
	bucket string
	reason string
	hint   string
}

func regexLeftovers(body []byte, opts ASTOptions, out *ASTAnalysis, astSkippedOrFailed bool) {
	hits := endpointsMatchDetailed(body, opts.FilterExtensions, opts.Excluder, opts.MaxLines, opts.MaxChars, true)
	if len(hits) == 0 {
		return
	}

	bodyStr := string(body)
	astValues := make(map[string]struct{}, len(out.APIEndpoints)+len(out.ClientRoutes))
	for _, ep := range out.APIEndpoints {
		astValues[ep.URL] = struct{}{}
	}
	for _, r := range out.ClientRoutes {
		astValues[r.URL] = struct{}{}
	}

	var root *sitter.Node
	var tree *sitter.Tree
	lang := javascript.Language()
	if !astSkippedOrFailed {
		func() {
			defer func() {
				if r := recover(); r != nil {
					root, tree = nil, nil
				}
			}()
			parser := sitter.NewParser(lang)
			parsed, err := parser.Parse(body)
			if err == nil && parsed != nil {
				tree = parsed
				root = parsed.RootNode()
			}
		}()
	}
	if tree != nil {
		defer tree.Release()
	}

	noiseSeen := make(map[string]struct{})
	ambSeen := make(map[string]struct{})

	// AST passes that confirm an API call or route prove the strings they use
	// are not noise; only regex leftovers need AST syntactic-role tagging.
	for _, hit := range hits {
		if hit.Value == "" {
			continue
		}
		if coversASTValue(astValues, hit.Value) {
			continue
		}
		if consumedSpansCover(out.consumedSpans, hit) {
			continue
		}

		class := nodeClass{bucket: BucketAmbiguous}
		if astSkippedOrFailed || root == nil {
			class.hint = "ast-unavailable"
		} else {
			occStart, occEnd := bestOccurrenceSpan(hit)
			class = classifyRegexNode(root, lang, body, occStart, occEnd)
		}

		switch class.bucket {
		case BucketDroppedNoise:
			reason := class.reason
			if reason == "" {
				reason = "ast-noise"
			}
			key := hit.Value + "\x00" + reason
			if _, dup := noiseSeen[key]; dup {
				continue
			}
			noiseSeen[key] = struct{}{}
			out.DroppedNoise = append(out.DroppedNoise, DroppedNoise{
				Value:  hit.Value,
				Reason: reason,
				Line:   hit.Line,
			})

		case BucketAPIEndpoint:
			// A regex leftover AST-classified as an API call (e.g. a custom
			// wrapper not matched by the URL matchers). Promote it.
			ep := APIEndpoint{
				URL:        hit.Value,
				Method:     "GET",
				SourceType: "regex-ast",
				Line:       hit.Line,
				Context:    firstContext(hit.Contexts),
			}
			if class.hint != "" && strings.HasPrefix(class.hint, "method:") {
				if m := normalizeMethod(strings.TrimPrefix(class.hint, "method:")); m != "" {
					ep.Method = m
				}
			}
			out.APIEndpoints = mergeAPIEndpoint(out.APIEndpoints, ep)
			astValues[hit.Value] = struct{}{}

		case BucketClientRoute:
			route := ClientRoute{
				URL:     hit.Value,
				Via:     class.hint,
				Line:    hit.Line,
				Context: firstContext(hit.Contexts),
			}
			if route.Via == "" {
				route.Via = "ast"
			}
			out.ClientRoutes = mergeClientRoute(out.ClientRoutes, route)
			astValues[hit.Value] = struct{}{}

		default:
			if _, dup := ambSeen[hit.Value]; dup {
				continue
			}
			ambSeen[hit.Value] = struct{}{}
			out.Ambiguous = append(out.Ambiguous, AmbiguousItem{
				Value:    hit.Value,
				ASTHint:  compactASTHint(class.hint),
				Line:     hit.Line,
				Contexts: append([]string(nil), hit.Contexts...),
			})
		}
	}

	// Keep deterministic ordering by line then value.
	sort.SliceStable(out.Ambiguous, func(i, j int) bool {
		if out.Ambiguous[i].Line != out.Ambiguous[j].Line {
			return out.Ambiguous[i].Line < out.Ambiguous[j].Line
		}
		return out.Ambiguous[i].Value < out.Ambiguous[j].Value
	})
	_ = bodyStr
}

func bestOccurrenceSpan(hit RegexEndpointHit) (int, int) {
	if hit.Start >= 0 && hit.End >= hit.Start && hit.End > 0 {
		return hit.Start, hit.End
	}
	for _, occ := range hit.Occurrences {
		if occ.End > occ.Start {
			return occ.Start, occ.End
		}
	}
	return 0, 0
}

func firstContext(ctxs []string) string {
	if len(ctxs) > 0 {
		return ctxs[0]
	}
	return ""
}

func coversASTValue(astValues map[string]struct{}, rv string) bool {
	if _, ok := astValues[rv]; ok {
		return true
	}
	norm := templateVarRe.ReplaceAllString(rv, "EXPR")
	if _, ok := astValues[norm]; ok {
		return true
	}
	for v := range astValues {
		if strings.HasSuffix(v, "EXPR") {
			base := strings.TrimSuffix(v, "EXPR")
			if rv == base || norm == base {
				return true
			}
		}
	}
	return false
}

// consumedSpansCover reports whether every known occurrence of a regex hit
// lies inside a consumed/classified AST node span (cross-file wrapper URL,
// body, or import specifier).
func consumedSpansCover(spans []byteSpan, hit RegexEndpointHit) bool {
	if len(spans) == 0 {
		return false
	}
	covered := func(start, end int) bool {
		if end <= start {
			return false
		}
		for _, sp := range spans {
			if start >= sp.Start && end <= sp.End {
				return true
			}
		}
		return false
	}
	known := 0
	for _, occ := range hit.Occurrences {
		if occ.End <= occ.Start {
			continue
		}
		known++
		if !covered(occ.Start, occ.End) {
			return false
		}
	}
	if known > 0 {
		return true
	}
	if hit.End > hit.Start {
		return covered(hit.Start, hit.End)
	}
	return false
}

func mergeAPIEndpoint(list []APIEndpoint, ep APIEndpoint) []APIEndpoint {
	for i := range list {
		if list[i].URL == ep.URL && list[i].Method == ep.Method {
			list[i].QueryParams = unionStrings(list[i].QueryParams, ep.QueryParams)
			list[i].BodyParams = unionStrings(list[i].BodyParams, ep.BodyParams)
			if list[i].Headers == nil {
				list[i].Headers = cloneStringMap(ep.Headers)
			} else if len(ep.Headers) > 0 {
				for k, v := range ep.Headers {
					if _, ok := list[i].Headers[k]; !ok {
						list[i].Headers[k] = v
					}
				}
			}
			if list[i].ContentType == "" {
				list[i].ContentType = ep.ContentType
			}
			if list[i].Context == "" {
				list[i].Context = ep.Context
			}
			return list
		}
	}
	return append(list, ep)
}

func mergeClientRoute(list []ClientRoute, r ClientRoute) []ClientRoute {
	for i := range list {
		if list[i].URL == r.URL {
			if list[i].Via == "" {
				list[i].Via = r.Via
			}
			if list[i].Context == "" {
				list[i].Context = r.Context
			}
			return list
		}
	}
	return append(list, r)
}

func unionStrings(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	for _, s := range a {
		seen[s] = struct{}{}
	}
	for _, s := range b {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		a = append(a, s)
	}
	return a
}

// ---------------------------------------------------------------------------
// AST node classification for regex leftovers
// ---------------------------------------------------------------------------

func classifyRegexNode(root *sitter.Node, lang *sitter.Language, src []byte, start, end int) nodeClass {
	if root == nil {
		return nodeClass{bucket: BucketAmbiguous}
	}
	n := locateSitterNode(root, start, end)
	if n == nil {
		return nodeClass{bucket: BucketAmbiguous}
	}

	var firstCall *sitter.Node
	var firstPair *sitter.Node
	var firstJSXAttr *sitter.Node
	var firstDecl *sitter.Node

	for cur, depth := n, 0; cur != nil && depth < 32; cur, depth = cur.Parent(), depth+1 {
		switch cur.Type(lang) {
		case "jsx_attribute":
			if firstJSXAttr == nil {
				firstJSXAttr = cur
			}
		case "pair":
			if firstPair == nil {
				firstPair = cur
			}
		case "call_expression":
			if firstCall == nil {
				firstCall = cur
			}
		case "new_expression":
			if firstCall == nil {
				firstCall = cur
			}
		case "variable_declarator":
			if firstDecl == nil {
				firstDecl = cur
			}
		}
	}

	// 1) JSX attribute noise / route roles.
	if firstJSXAttr != nil {
		attrKey := firstNamedChildContent(firstJSXAttr, lang, src)
		elemName := enclosingJSXElementName(firstJSXAttr, lang, src)
		lowerElem := strings.ToLower(elemName)
		if _, noise := jsxNoiseAttrs[attrKey]; noise {
			return nodeClass{bucket: BucketDroppedNoise, reason: "jsx:" + attrKey}
		}
		if _, noise := jsxNoiseAttrsLower[strings.ToLower(attrKey)]; noise {
			return nodeClass{bucket: BucketDroppedNoise, reason: "jsx:" + attrKey}
		}
		if strings.Contains(lowerElem, "icon") {
			return nodeClass{bucket: BucketDroppedNoise, reason: "jsx:icon"}
		}
		if _, ok := jsxRouteTags[elemName]; ok {
			if attrKey == "to" || attrKey == "path" {
				return nodeClass{bucket: BucketClientRoute, hint: "jsx:" + elemName}
			}
		}
	}

	// 2) Enclosing call noise. The nearest call expression wins, so a
	// string passed to createAsyncThunk is noise while a fetch() nested in
	// its thunk callback still resolves to API_ENDPOINT via the AST pass.
	if firstCall != nil {
		callName := callExprName(firstCall, lang, src)
		if callName != "" {
			base := callName
			if idx := strings.LastIndex(base, "."); idx >= 0 {
				base = base[idx+1:]
			}
			if _, noise := noiseCallFns[base]; noise {
				return nodeClass{bucket: BucketDroppedNoise, reason: "call:" + base}
			}
			if base == "console" || strings.HasPrefix(callName, "console.") {
				return nodeClass{bucket: BucketDroppedNoise, reason: "call:console"}
			}
			if isErrorConstructor(base) {
				return nodeClass{bucket: BucketDroppedNoise, reason: "call:" + base}
			}
		}
	}

	// 3) Object property noise.
	if firstPair != nil {
		key := childContent(firstPair, "key", lang, src)
		if key == "" {
			key = firstNamedChildContent(firstPair, lang, src)
		}
		key = cleanSitterPropertyKey(key)
		if _, noise := noiseObjectKeys[key]; noise {
			return nodeClass{bucket: BucketDroppedNoise, reason: "objKey:" + key}
		}
		if _, noise := noiseObjectKeysFold[strings.ToLower(key)]; noise {
			return nodeClass{bucket: BucketDroppedNoise, reason: "objKey:" + key}
		}
	}

	// 4) Ambiguous with a short hint from the nearest syntactic role.
	if firstCall != nil {
		if callName := callExprName(firstCall, lang, src); callName != "" {
			return nodeClass{bucket: BucketAmbiguous, hint: "argOf:" + compactASTHint(callName)}
		}
	}
	if firstDecl != nil {
		name := childContent(firstDecl, "name", lang, src)
		if name == "" {
			name = firstNamedChildContent(firstDecl, lang, src)
		}
		if name != "" {
			return nodeClass{bucket: BucketAmbiguous, hint: "const:" + name}
		}
	}
	if firstPair != nil {
		key := cleanSitterPropertyKey(childContent(firstPair, "key", lang, src))
		if key != "" {
			return nodeClass{bucket: BucketAmbiguous, hint: "prop:" + key}
		}
	}
	if firstJSXAttr != nil {
		attrKey := firstNamedChildContent(firstJSXAttr, lang, src)
		if attrKey != "" {
			return nodeClass{bucket: BucketAmbiguous, hint: "jsx:" + attrKey}
		}
	}
	return nodeClass{bucket: BucketAmbiguous, hint: "node:" + n.Type(lang)}
}

func callExprName(call *sitter.Node, lang *sitter.Language, src []byte) string {
	if call == nil {
		return ""
	}
	switch call.Type(lang) {
	case "new_expression":
		if ctor := childContent(call, "constructor", lang, src); ctor != "" {
			return ctor
		}
		return firstNamedChildContent(call, lang, src)
	case "call_expression":
		fn := unwrapCalleeExpr(call.ChildByFieldName("function", lang), src)
		if fn == nil {
			return ""
		}
		switch fn.Type(lang) {
		case "identifier", "member_expression", "property_identifier":
			return strings.TrimSpace(fn.Text(src))
		}
		// IIFEs and inline function expressions have huge bodies; never embed
		// them in a hint.
		return "<anonymous>"
	}
	return ""
}

// compactASTHint collapses whitespace and caps hint length so a minified or
// huge source line can never be echoed into AST hints/output.
func compactASTHint(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	const maxHintLen = 80
	if len(s) > maxHintLen {
		cut := maxHintLen
		for cut > 0 && cut < len(s) && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + "…"
	}
	return s
}

func isErrorConstructor(name string) bool {
	switch name {
	case "Error", "TypeError", "RangeError", "SyntaxError", "ReferenceError", "EvalError", "URIError":
		return true
	}
	return false
}

func locateSitterNode(root *sitter.Node, start, end int) *sitter.Node {
	if start < 0 {
		start = 0
	}
	if end < start {
		end = start
	}
	n := root.NamedDescendantForByteRange(uint32(start), uint32(end))
	if n == nil {
		n = root.NamedNodeAtByte(uint32(start))
	}
	if n == nil {
		n = root
	}
	return n
}

func childContent(n *sitter.Node, field string, lang *sitter.Language, src []byte) string {
	if n == nil {
		return ""
	}
	ch := n.ChildByFieldName(field, lang)
	if ch == nil {
		return ""
	}
	return strings.TrimSpace(ch.Text(src))
}

func firstNamedChildContent(n *sitter.Node, lang *sitter.Language, src []byte) string {
	if n == nil || n.NamedChildCount() == 0 {
		return ""
	}
	ch := n.NamedChild(0)
	if ch == nil {
		return ""
	}
	return strings.TrimSpace(ch.Text(src))
}

func enclosingJSXElementName(attr *sitter.Node, lang *sitter.Language, src []byte) string {
	for cur := attr.Parent(); cur != nil; cur = cur.Parent() {
		t := cur.Type(lang)
		if t == "jsx_self_closing_element" || t == "jsx_opening_element" {
			if cur.NamedChildCount() > 0 {
				return strings.TrimSpace(cur.NamedChild(0).Text(src))
			}
			return ""
		}
	}
	return ""
}

func cleanSitterPropertyKey(k string) string {
	k = strings.TrimSpace(k)
	if len(k) >= 2 && (k[0] == '"' || k[0] == '\'' || k[0] == '`') {
		return k[1 : len(k)-1]
	}
	return k
}

// ---------------------------------------------------------------------------
// Byte span location + line indexing
// ---------------------------------------------------------------------------

type lineIndex []int

func newLineIndex(body string) lineIndex {
	idx := make(lineIndex, 0, 64)
	idx = append(idx, 0)
	for i := 0; i < len(body); i++ {
		if body[i] == '\n' {
			idx = append(idx, i+1)
		}
	}
	return idx
}

// lineAt returns the 1-based line number for a byte offset.
func (li lineIndex) lineAt(off int) int {
	if len(li) == 0 || off <= 0 {
		return 1
	}
	// Count newline starts <= off.
	n := sort.Search(len(li), func(i int) bool { return li[i] > off })
	if n < 1 {
		return 1
	}
	return n
}

// locateValueSpan finds the byte range of url in body, preferring the
// occurrence inside the provided source snippet.
func locateValueSpan(body, url, source string) (int, int) {
	if url == "" {
		return 0, 0
	}
	if source != "" {
		if si := strings.Index(body, source); si >= 0 {
			if relStart, relEnd, ok := locateURLInText(source, url); ok {
				return si + relStart, si + relEnd
			}
		}
	}
	if pos, end, ok := locateURLInText(body, url); ok {
		return pos, end
	}
	return 0, 0
}

func locateURLInText(text, url string) (int, int, bool) {
	// Exact quoted forms.
	for _, q := range []string{`"`, `'`, "`"} {
		pat := q + url + q
		if i := strings.Index(text, pat); i >= 0 {
			return i + 1, i + 1 + len(url), true
		}
	}
	// Template URL collapsed to EXPR: locate the literal prefix.
	if idx := strings.Index(url, "EXPR"); idx > 0 {
		prefix := url[:idx]
		for _, q := range []string{`"`, `'`, "`"} {
			pat := q + prefix
			if i := strings.Index(text, pat); i >= 0 {
				start := i + 1
				end := start + len(prefix)
				for end < len(text) && text[end] != q[0] && text[end] != '\n' {
					end++
				}
				return start, end, true
			}
		}
		// Unquoted prefix (e.g. template without quotes in source snippet).
		if i := strings.Index(text, prefix); i >= 0 {
			return i, i + len(prefix), true
		}
	}
	if i := strings.Index(text, url); i >= 0 {
		return i, i + len(url), true
	}
	// Quoted first path segment fallback (e.g. URL with query params parsed
	// differently).
	if cut := strings.IndexAny(url, "?#"); cut > 0 {
		base := url[:cut]
		for _, q := range []string{`"`, `'`, "`"} {
			pat := q + base
			if i := strings.Index(text, pat); i >= 0 {
				return i + 1, i + 1 + len(base), true
			}
		}
	}
	return 0, 0, false
}
