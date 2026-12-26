package scanner

import (
	"fmt"
	"strconv"
	"strings"

	sitter "github.com/odvcencio/gotreesitter"
)

// ---------------------------------------------------------------------------
// Function parameter model
// ---------------------------------------------------------------------------

type jsOptionParam struct {
	Key     string
	Local   string
	Default string
}

type jsParam struct {
	Name    string // local identifier for plain positional params
	Index   int
	Default string
	IsBag   bool // positional param that is an object pattern (destructured bag)
	BagOpts []jsOptionParam
}

type jsFuncParams struct {
	Style string // "positional" or "options_object"
	Pos   []jsParam
	Opts  []jsOptionParam
}

func (p jsFuncParams) optionByLocal(local string) (jsOptionParam, bool) {
	for _, o := range p.Opts {
		if o.Local == local {
			return o, true
		}
	}
	return jsOptionParam{}, false
}

func (p jsFuncParams) optionByKey(key string) (jsOptionParam, bool) {
	for _, o := range p.Opts {
		if o.Key == key {
			return o, true
		}
	}
	return jsOptionParam{}, false
}

func (p jsFuncParams) positionalByName(name string) (jsParam, bool) {
	for _, pos := range p.Pos {
		if !pos.IsBag && pos.Name == name {
			return pos, true
		}
	}
	return jsParam{}, false
}

func (p jsFuncParams) bagOptionByLocal(local string) (int, jsOptionParam, bool) {
	for _, pos := range p.Pos {
		if !pos.IsBag {
			continue
		}
		for _, o := range pos.BagOpts {
			if o.Local == local {
				return pos.Index, o, true
			}
		}
	}
	return 0, jsOptionParam{}, false
}

func (p jsFuncParams) bagOptionByKey(index int, key string) (jsOptionParam, bool) {
	for _, pos := range p.Pos {
		if pos.Index != index || !pos.IsBag {
			continue
		}
		for _, o := range pos.BagOpts {
			if o.Key == key {
				return o, true
			}
		}
	}
	return jsOptionParam{}, false
}

// ---------------------------------------------------------------------------
// Wrapper slots
// ---------------------------------------------------------------------------

const (
	slotNone  = "none"
	slotParam = "param" // direct positional argument index
	slotOpt   = "opt"   // key on a single options-object argument
	slotBag   = "bag"   // key on an options object supplied at positional index
)

type wrapperSlot struct {
	Kind  string
	Index int
	Key   string
}

func (s wrapperSlot) valid() bool {
	return s.Kind == slotParam || s.Kind == slotOpt || s.Kind == slotBag
}

var defaultURLKeys = []string{"url", "path", "endpoint", "uri", "route"}
var defaultQueryKeys = []string{"query", "params", "search", "searchParams", "filter"}

// ---------------------------------------------------------------------------
// AST helpers for params and functions
// ---------------------------------------------------------------------------

func parseDefaultLiteral(n *sitter.Node, src []byte, localConsts map[string]string) string {
	if n == nil {
		return ""
	}
	if v, ok := jsDecodedString(n, src); ok {
		return v
	}
	if t := jsType(n); t == "number" || t == "true" || t == "false" {
		return strings.TrimSpace(jsText(n, src))
	}
	if localConsts != nil {
		if v, ok := jsLiteralString(n, src, jsExprResolvers{
			Ident:  func(name string) (string, bool) { v, ok := localConsts[name]; return v, ok },
			Member: func(path string) (string, bool) { v, ok := localConsts[path]; return v, ok },
		}); ok {
			return v
		}
	}
	return ""
}

func parseObjectPatternOptions(obj *sitter.Node, src []byte, localConsts map[string]string) []jsOptionParam {
	if obj == nil {
		return nil
	}
	var out []jsOptionParam
	add := func(key, local, def string) {
		if key == "" || local == "" {
			return
		}
		for i := range out {
			if out[i].Key == key && out[i].Local == local {
				return
			}
		}
		out = append(out, jsOptionParam{Key: key, Local: local, Default: def})
	}
	for _, ch := range jsNamedChildren(obj) {
		switch jsType(ch) {
		case "shorthand_property_identifier_pattern":
			t := strings.TrimSpace(jsText(ch, src))
			add(t, t, "")
		case "object_assignment_pattern":
			left := jsChild(ch, "left")
			right := jsChild(ch, "right")
			key := strings.TrimSpace(jsText(left, src))
			if jsType(left) == "identifier" || jsType(left) == "shorthand_property_identifier_pattern" {
				add(key, key, parseDefaultLiteral(right, src, localConsts))
			}
		case "pair_pattern":
			key := jsPropertyKey(jsChild(ch, "key"), src)
			val := jsChild(ch, "value")
			if key == "" || val == nil {
				continue
			}
			switch jsType(val) {
			case "identifier", "shorthand_property_identifier_pattern":
				add(key, strings.TrimSpace(jsText(val, src)), "")
			case "assignment_pattern":
				left := jsChild(val, "left")
				right := jsChild(val, "right")
				if left != nil {
					add(key, strings.TrimSpace(jsText(left, src)), parseDefaultLiteral(right, src, localConsts))
				}
			}
		}
	}
	return out
}

// parseJSFunction returns the parameter model and body of an arrow, function,
// or method node.
func parseJSFunction(fn *sitter.Node, src []byte, localConsts map[string]string) (jsFuncParams, *sitter.Node, bool) {
	if fn == nil {
		return jsFuncParams{}, nil, false
	}
	var params jsFuncParams
	switch jsType(fn) {
	case "arrow_function", "function_declaration", "function_expression",
		"generator_function", "generator_function_declaration", "method_definition":
	default:
		return params, nil, false
	}
	body := jsChild(fn, "body")
	paramNode := jsChild(fn, "parameters")
	if paramNode == nil {
		paramNode = jsChild(fn, "parameter")
	}
	if paramNode == nil {
		params.Style = "positional"
		return params, body, body != nil
	}

	var raw []*sitter.Node
	switch jsType(paramNode) {
	case "formal_parameters":
		raw = jsNamedChildren(paramNode)
	default:
		raw = []*sitter.Node{paramNode}
	}

	// A single object-pattern parameter is the classic options-object wrapper.
	if len(raw) == 1 {
		only := raw[0]
		if jsType(only) == "assignment_pattern" {
			if left := jsChild(only, "left"); left != nil && jsType(left) == "object_pattern" {
				params.Style = "options_object"
				params.Opts = parseObjectPatternOptions(left, src, localConsts)
				return params, body, body != nil
			}
		}
		if jsType(only) == "object_pattern" {
			params.Style = "options_object"
			params.Opts = parseObjectPatternOptions(only, src, localConsts)
			return params, body, body != nil
		}
	}

	params.Style = "positional"
	idx := 0
	for _, p := range raw {
		switch jsType(p) {
		case "identifier":
			params.Pos = append(params.Pos, jsParam{Name: strings.TrimSpace(jsText(p, src)), Index: idx})
			idx++
		case "assignment_pattern":
			left := jsChild(p, "left")
			right := jsChild(p, "right")
			def := parseDefaultLiteral(right, src, localConsts)
			if left != nil && jsType(left) == "object_pattern" {
				params.Pos = append(params.Pos, jsParam{
					Index:   idx,
					IsBag:   true,
					BagOpts: parseObjectPatternOptions(left, src, localConsts),
				})
			} else if left != nil {
				params.Pos = append(params.Pos, jsParam{
					Name:    strings.TrimSpace(jsText(left, src)),
					Index:   idx,
					Default: def,
				})
			}
			idx++
		case "object_pattern":
			params.Pos = append(params.Pos, jsParam{
				Index:   idx,
				IsBag:   true,
				BagOpts: parseObjectPatternOptions(p, src, localConsts),
			})
			idx++
		default:
			idx++
		}
	}
	return params, body, body != nil
}

// ---------------------------------------------------------------------------
// Local constants + HTTP client environments
// ---------------------------------------------------------------------------

type byteSpan struct {
	Start int
	End   int
}

type localConstInfo struct {
	Values map[string]string
	Spans  map[string]byteSpan
}

// collectLocalConsts gathers module-scope string constants and flat string-map
// objects (ENDPOINTS.USERS). Function bodies are skipped so inner bindings do
// not shadow module constants.
func collectLocalConsts(root *sitter.Node, src []byte) localConstInfo {
	info := localConstInfo{
		Values: make(map[string]string),
		Spans:  make(map[string]byteSpan),
	}
	type entry struct {
		name  string
		value *sitter.Node
	}
	var entries []entry
	var walk func(*sitter.Node, bool)
	walk = func(n *sitter.Node, top bool) {
		if n == nil {
			return
		}
		switch jsType(n) {
		case "function_declaration", "function_expression", "arrow_function",
			"generator_function", "generator_function_declaration", "method_definition",
			"class_declaration", "class":
			if !top {
				return
			}
		}
		if jsType(n) == "variable_declarator" {
			name := jsChild(n, "name")
			value := jsChild(n, "value")
			if name != nil && value != nil && jsType(name) == "identifier" {
				entries = append(entries, entry{name: strings.TrimSpace(jsText(name, src)), value: value})
			}
		}
		for i := 0; i < n.NamedChildCount(); i++ {
			walk(n.NamedChild(i), false)
		}
	}
	walk(root, true)

	resolver := func() jsExprResolvers {
		lookup := func(name string) (string, bool) {
			v, ok := info.Values[name]
			return v, ok
		}
		return jsExprResolvers{Ident: lookup, Member: lookup}
	}
	var flattenObject func(prefix string, obj *sitter.Node)
	flattenObject = func(prefix string, obj *sitter.Node) {
		if obj == nil || jsType(obj) != "object" {
			return
		}
		res := resolver()
		for _, prop := range jsObjectProperties(obj, src) {
			if prop.Spread || prop.Key == "" || prop.Value == nil {
				continue
			}
			key := prefix + "." + prop.Key
			if jsType(prop.Value) == "object" {
				flattenObject(key, prop.Value)
				continue
			}
			val := evalStringExpr(prop.Value, src, res)
			if val == "" || strings.Contains(val, "${") {
				continue
			}
			if _, exists := info.Values[key]; !exists {
				info.Values[key] = val
				info.Spans[key] = byteSpan{Start: int(prop.Value.StartByte()), End: int(prop.Value.EndByte())}
			}
		}
	}

	for pass := 0; pass < 4; pass++ {
		changed := false
		for _, e := range entries {
			if jsType(e.value) == "object" {
				before := len(info.Values)
				flattenObject(e.name, e.value)
				if len(info.Values) != before {
					changed = true
				}
				continue
			}
			val := evalStringExpr(e.value, src, resolver())
			if val == "" || strings.Contains(val, "${") {
				continue
			}
			if cur, ok := info.Values[e.name]; !ok || cur != val {
				info.Values[e.name] = val
				info.Spans[e.name] = byteSpan{Start: int(e.value.StartByte()), End: int(e.value.EndByte())}
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	return info
}

type httpClientInstance struct {
	Kind    string
	BaseURL string
}

type httpClientEnv struct {
	Instances map[string]httpClientInstance
	XHRVars   map[string]bool
	BaseSpans []byteSpan
}

func collectHTTPEnv(root *sitter.Node, src []byte, localConsts map[string]string) httpClientEnv {
	env := httpClientEnv{
		Instances: make(map[string]httpClientInstance),
		XHRVars:   make(map[string]bool),
	}
	res := jsExprResolvers{
		Ident:  func(name string) (string, bool) { v, ok := localConsts[name]; return v, ok },
		Member: func(path string) (string, bool) { v, ok := localConsts[path]; return v, ok },
	}
	jsWalk(root, func(n *sitter.Node) bool {
		if jsType(n) != "variable_declarator" {
			return true
		}
		name := jsChild(n, "name")
		value := jsChild(n, "value")
		if name == nil || value == nil || jsType(name) != "identifier" {
			return true
		}
		varName := strings.TrimSpace(jsText(name, src))
		if jsType(value) == "new_expression" {
			ctor := jsChild(value, "constructor")
			if ctor != nil {
				if p, ok := jsMemberPath(ctor, src); ok && strings.HasSuffix(p, "XMLHttpRequest") {
					env.XHRVars[varName] = true
				}
			}
			return true
		}
		if jsType(value) != "call_expression" {
			return true
		}
		callName := jsCallName(value, src)
		var kind, baseKey string
		switch {
		case strings.HasSuffix(callName, "axios.create"):
			kind, baseKey = "axios", "baseURL"
		case strings.HasSuffix(callName, "ky.create"):
			kind, baseKey = "ky", "prefixUrl"
		case strings.HasSuffix(callName, "ofetch.create"), strings.HasSuffix(callName, "$fetch.create"):
			kind, baseKey = "ofetch", "baseURL"
		default:
			return true
		}
		args := jsArguments(value)
		if len(args) == 0 {
			env.Instances[varName] = httpClientInstance{Kind: kind}
			return true
		}
		cfg := args[0]
		if jsType(cfg) != "object" {
			if v, ok := jsLiteralString(cfg, src, res); ok {
				env.Instances[varName] = httpClientInstance{Kind: kind, BaseURL: v}
			} else {
				env.Instances[varName] = httpClientInstance{Kind: kind}
			}
			return true
		}
		baseNode := jsObjectPropertyValue(cfg, baseKey, src)
		if baseNode == nil && kind == "ky" {
			baseNode = jsObjectPropertyValue(cfg, "baseURL", src)
		}
		base := ""
		if baseNode != nil {
			env.BaseSpans = append(env.BaseSpans, byteSpan{Start: int(baseNode.StartByte()), End: int(baseNode.EndByte())})
			if v, ok := jsLiteralString(baseNode, src, res); ok {
				base = v
			}
		}
		env.Instances[varName] = httpClientInstance{Kind: kind, BaseURL: base}
		return true
	})
	return env
}

// ---------------------------------------------------------------------------
// HTTP sink call classification
// ---------------------------------------------------------------------------

type httpSinkCall struct {
	Kind    string
	Args    []*sitter.Node
	BaseURL string
	// URL
	URLNode      *sitter.Node
	URLArgIndex  int
	URLConfigArg int
	URLKey       string
	// Method
	MethodFixed     string
	MethodNode      *sitter.Node
	MethodArgIndex  int
	MethodConfigArg int
	MethodConfigKey string
	// Body
	BodyNode      *sitter.Node
	BodyArgIndex  int
	BodyConfigArg int
	BodyConfigKey string
	// Query
	QueryNode      *sitter.Node
	QueryArgIndex  int
	QueryConfigArg int
	QueryConfigKey string
	// Forwarded options bag (fetch(url, opts), axios(cfg), ...)
	OptionsBagArg  int
	OptionsBagNode *sitter.Node
	OptionsObject  *sitter.Node
	FetchLike      bool
	DefaultMethod  string
}

func isClientMethodProp(prop string) bool {
	switch prop {
	case "get", "post", "put", "patch", "delete", "head", "request":
		return true
	}
	return false
}

func clientMethodFixed(prop string) string {
	switch prop {
	case "get", "post", "put", "patch", "delete", "head":
		return strings.ToUpper(prop)
	}
	return ""
}

func isXHRReceiver(receiver string, env *httpClientEnv) bool {
	lower := strings.ToLower(receiver)
	if strings.Contains(lower, "xhr") || strings.Contains(lower, "xmlhttprequest") {
		return true
	}
	last := receiver
	if i := strings.LastIndex(last, "."); i >= 0 {
		last = last[i+1:]
	}
	return env != nil && env.XHRVars[last]
}

// classifyHTTPCall recognizes the known HTTP sinks and normalizes their
// argument layout. It returns false for non-sink calls.
func classifyHTTPCall(call *sitter.Node, src []byte, env *httpClientEnv) (*httpSinkCall, bool) {
	if call == nil || jsType(call) != "call_expression" {
		return nil, false
	}
	fn := jsChild(call, "function")
	if fn == nil {
		return nil, false
	}
	args := jsArguments(call)
	if len(args) == 0 {
		return nil, false
	}
	name := strings.TrimSpace(jsText(fn, src))
	if p, ok := jsMemberPath(fn, src); ok {
		name = p
	}
	parts := strings.Split(name, ".")
	last := parts[len(parts)-1]
	receiver := ""
	if len(parts) > 1 {
		receiver = strings.Join(parts[:len(parts)-1], ".")
	}
	if last == "create" {
		return nil, false
	}

	baseURL := ""
	if inst, ok := env.Instances[receiver]; ok {
		baseURL = inst.BaseURL
	}

	// Direct fetch / ky / ofetch / $fetch.
	switch name {
	case "fetch", "window.fetch", "globalThis.fetch", "$fetch", "ofetch", "ky":
		return classifyFetchLike(args, src, baseURL)
	}

	// axios(config) / axios.request(config)
	if name == "axios" || (last == "request" && receiver == "axios") {
		if cfg := firstConfigArg(args); cfg != nil {
			return classifyConfigCall(args, cfg, src, baseURL, 0)
		}
		if name == "axios" {
			return classifyFetchLike(args, src, baseURL)
		}
	}

	// axios.get / api.post / this.http.post / instance methods / ky.post.
	if isClientMethodProp(last) {
		recognized := false
		switch {
		case receiver == "axios" || receiver == "axios.defaults":
			recognized = true
		case receiver == "ky" || receiver == "ofetch" || receiver == "$fetch":
			recognized = true
		case receiver == "this.http":
			recognized = true
		case strings.HasSuffix(receiver, ".http"):
			recognized = true
		case customAPIClientRe.MatchString(name):
			recognized = true
		}
		if !recognized {
			if _, ok := env.Instances[receiver]; ok {
				recognized = true
			} else if i := strings.LastIndex(receiver, "."); i >= 0 {
				if _, ok := env.Instances[receiver[i+1:]]; ok {
					recognized = true
				}
			}
		}
		if recognized {
			return classifyClientMethod(receiver, last, args, src, baseURL)
		}
	}

	// XMLHttpRequest.open(method, url)
	if last == "open" && isXHRReceiver(receiver, env) && len(args) >= 2 {
		return &httpSinkCall{
			Kind:            "xhr",
			Args:            args,
			URLNode:         args[1],
			URLArgIndex:     1,
			URLConfigArg:    -1,
			MethodNode:      args[0],
			MethodArgIndex:  0,
			MethodConfigArg: -1,
			BodyArgIndex:    -1,
			BodyConfigArg:   -1,
			QueryArgIndex:   -1,
			QueryConfigArg:  -1,
			OptionsBagArg:   -1,
		}, true
	}

	// jQuery $.get/$.post/$.ajax
	if (receiver == "$" || receiver == "jQuery") && (last == "get" || last == "post" || last == "ajax") {
		if last == "ajax" {
			if cfg := firstConfigArg(args); cfg != nil {
				return classifyConfigCall(args, cfg, src, baseURL, 0)
			}
		}
		s := &httpSinkCall{
			Kind:            "jquery",
			Args:            args,
			URLNode:         args[0],
			URLArgIndex:     0,
			URLConfigArg:    -1,
			MethodFixed:     strings.ToUpper(last),
			MethodArgIndex:  -1,
			MethodConfigArg: -1,
			BodyArgIndex:    -1,
			BodyConfigArg:   -1,
			QueryArgIndex:   -1,
			QueryConfigArg:  -1,
			OptionsBagArg:   -1,
			BaseURL:         baseURL,
		}
		if last == "post" && len(args) > 1 {
			s.BodyNode = args[1]
			s.BodyArgIndex = 1
		}
		return s, true
	}

	return nil, false
}

func firstConfigArg(args []*sitter.Node) *sitter.Node {
	if len(args) == 0 {
		return nil
	}
	if jsType(args[0]) == "object" {
		return args[0]
	}
	return nil
}

func classifyFetchLike(args []*sitter.Node, src []byte, baseURL string) (*httpSinkCall, bool) {
	s := &httpSinkCall{
		Kind:            "fetch",
		Args:            args,
		URLNode:         args[0],
		URLArgIndex:     0,
		URLConfigArg:    -1,
		MethodArgIndex:  -1,
		MethodConfigArg: -1,
		BodyArgIndex:    -1,
		BodyConfigArg:   -1,
		QueryArgIndex:   -1,
		QueryConfigArg:  -1,
		OptionsBagArg:   -1,
		BaseURL:         baseURL,
		FetchLike:       true,
		DefaultMethod:   "GET",
	}
	if len(args) < 2 {
		return s, true
	}
	init := args[1]
	if jsType(init) == "object" {
		s.OptionsObject = init
		if m := jsObjectPropertyValue(init, "method", src); m != nil {
			s.MethodNode = m
			s.MethodConfigArg = 1
			s.MethodConfigKey = "method"
		}
		if b := jsObjectPropertyValue(init, "body", src); b != nil {
			s.BodyNode = b
			s.BodyConfigArg = 1
			s.BodyConfigKey = "body"
		}
		if q := jsObjectPropertyValue(init, "query", src); q != nil {
			s.QueryNode = q
			s.QueryConfigArg = 1
			s.QueryConfigKey = "query"
		} else if q := jsObjectPropertyValue(init, "params", src); q != nil {
			s.QueryNode = q
			s.QueryConfigArg = 1
			s.QueryConfigKey = "params"
		}
		return s, true
	}
	if jsType(init) == "identifier" || jsType(init) == "member_expression" {
		s.OptionsBagArg = 1
		s.OptionsBagNode = init
	}
	return s, true
}

func classifyClientMethod(receiver, prop string, args []*sitter.Node, src []byte, baseURL string) (*httpSinkCall, bool) {
	if prop == "request" {
		if cfg := firstConfigArg(args); cfg != nil {
			return classifyConfigCall(args, cfg, src, baseURL, 0)
		}
		return nil, false
	}
	fixed := clientMethodFixed(prop)
	if fixed == "" {
		return nil, false
	}
	s := &httpSinkCall{
		Kind:            "client",
		Args:            args,
		URLNode:         args[0],
		URLArgIndex:     0,
		URLConfigArg:    -1,
		MethodFixed:     fixed,
		MethodArgIndex:  -1,
		MethodConfigArg: -1,
		BodyArgIndex:    -1,
		BodyConfigArg:   -1,
		QueryArgIndex:   -1,
		QueryConfigArg:  -1,
		OptionsBagArg:   -1,
		BaseURL:         baseURL,
	}
	if len(args) < 2 {
		return s, true
	}
	second := args[1]
	switch fixed {
	case "POST", "PUT", "PATCH":
		if jsType(second) == "object" {
			if data := jsObjectPropertyValue(second, "data", src); data != nil {
				s.BodyNode = data
				s.BodyConfigArg = 1
				s.BodyConfigKey = "data"
			} else {
				s.BodyNode = second
				s.BodyArgIndex = 1
			}
			if params := jsObjectPropertyValue(second, "params", src); params != nil {
				s.QueryNode = params
				s.QueryConfigArg = 1
				s.QueryConfigKey = "params"
			}
		} else {
			s.BodyNode = second
			s.BodyArgIndex = 1
		}
		if len(args) > 2 && jsType(args[2]) == "object" {
			if params := jsObjectPropertyValue(args[2], "params", src); params != nil && s.QueryNode == nil {
				s.QueryNode = params
				s.QueryConfigArg = 2
				s.QueryConfigKey = "params"
			}
		}
	case "GET", "HEAD", "DELETE":
		if jsType(second) == "object" {
			if params := jsObjectPropertyValue(second, "params", src); params != nil {
				s.QueryNode = params
				s.QueryConfigArg = 1
				s.QueryConfigKey = "params"
			}
			if data := jsObjectPropertyValue(second, "data", src); data != nil {
				s.BodyNode = data
				s.BodyConfigArg = 1
				s.BodyConfigKey = "data"
			}
		} else if jsType(second) == "identifier" || jsType(second) == "member_expression" {
			// (url, params) => axios.get(url, params)
			s.QueryNode = second
			s.QueryArgIndex = 1
		}
	}
	return s, true
}

func classifyConfigCall(args []*sitter.Node, cfg *sitter.Node, src []byte, baseURL string, argIndex int) (*httpSinkCall, bool) {
	urlNode := jsObjectPropertyValue(cfg, "url", src)
	if urlNode == nil {
		return nil, false
	}
	return &httpSinkCall{
		Kind:            "config",
		Args:            args,
		URLNode:         urlNode,
		URLArgIndex:     -1,
		URLConfigArg:    argIndex,
		URLKey:          "url",
		MethodNode:      jsObjectPropertyValue(cfg, "method", src),
		MethodArgIndex:  -1,
		MethodConfigArg: argIndex,
		MethodConfigKey: "method",
		BodyNode:        jsObjectPropertyValue(cfg, "data", src),
		BodyArgIndex:    -1,
		BodyConfigArg:   argIndex,
		BodyConfigKey:   "data",
		QueryNode:       jsObjectPropertyValue(cfg, "params", src),
		QueryArgIndex:   -1,
		QueryConfigArg:  argIndex,
		QueryConfigKey:  "params",
		OptionsBagArg:   -1,
		OptionsObject:   cfg,
		BaseURL:         baseURL,
		DefaultMethod:   "GET",
	}, true
}

// ---------------------------------------------------------------------------
// Slot extraction from wrapper bodies
// ---------------------------------------------------------------------------

func unwrapJSONStringify(n *sitter.Node, src []byte) *sitter.Node {
	if inner := jsonStringifyInner(n, src); inner != nil {
		return inner
	}
	return n
}

// slotForExpr maps an expression inside a wrapper body onto the wrapper's
// call-site parameter slot.
func slotForExpr(expr *sitter.Node, params *jsFuncParams, src []byte, unwrapJSON bool) wrapperSlot {
	if expr == nil {
		return wrapperSlot{Kind: slotNone, Index: -1}
	}
	if jsType(expr) == "parenthesized_expression" {
		if kids := jsNamedChildren(expr); len(kids) > 0 {
			return slotForExpr(kids[0], params, src, unwrapJSON)
		}
	}
	if unwrapJSON {
		expr = unwrapJSONStringify(expr, src)
	}
	switch jsType(expr) {
	case "identifier", "shorthand_property_identifier":
		name := strings.TrimSpace(jsText(expr, src))
		if params.Style == "options_object" {
			if opt, ok := params.optionByLocal(name); ok {
				return wrapperSlot{Kind: slotOpt, Index: -1, Key: opt.Key}
			}
		}
		if pos, ok := params.positionalByName(name); ok {
			return wrapperSlot{Kind: slotParam, Index: pos.Index}
		}
		if idx, opt, ok := params.bagOptionByLocal(name); ok {
			return wrapperSlot{Kind: slotBag, Index: idx, Key: opt.Key}
		}
	case "member_expression":
		path, ok := jsMemberPath(expr, src)
		if !ok {
			return wrapperSlot{Kind: slotNone, Index: -1}
		}
		bits := strings.Split(path, ".")
		if len(bits) < 2 {
			return wrapperSlot{Kind: slotNone, Index: -1}
		}
		root := bits[0]
		key := bits[len(bits)-1]
		if pos, ok := params.positionalByName(root); ok {
			return wrapperSlot{Kind: slotBag, Index: pos.Index, Key: key}
		}
		if _, ok := params.optionByLocal(root); ok {
			return wrapperSlot{Kind: slotOpt, Index: -1, Key: key}
		}
	}
	return wrapperSlot{Kind: slotNone, Index: -1}
}

func slotDefaultValue(slot wrapperSlot, params *jsFuncParams) string {
	switch slot.Kind {
	case slotOpt:
		if opt, ok := params.optionByKey(slot.Key); ok {
			return opt.Default
		}
	case slotParam:
		for _, p := range params.Pos {
			if p.Index == slot.Index {
				return p.Default
			}
		}
	case slotBag:
		if opt, ok := params.bagOptionByKey(slot.Index, slot.Key); ok {
			return opt.Default
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// Param markers used to split a wrapper URL template into base + suffix
// ---------------------------------------------------------------------------

type urlMarkerKind string

const (
	markerParam urlMarkerKind = "P"
	markerOpt   urlMarkerKind = "O"
	markerBag   urlMarkerKind = "G"
)

type urlMarker struct {
	Kind  urlMarkerKind
	Index int
	Key   string
	Start int
	End   int
}

func markerString(m urlMarker) string {
	switch m.Kind {
	case markerParam:
		return fmt.Sprintf("\x01P:%d\x01", m.Index)
	case markerOpt:
		return fmt.Sprintf("\x01O:%s\x01", m.Key)
	default:
		return fmt.Sprintf("\x01G:%d:%s\x01", m.Index, m.Key)
	}
}

func parseURLMarkers(s string) []urlMarker {
	var out []urlMarker
	for i := 0; i < len(s); {
		start := strings.IndexByte(s[i:], '\x01')
		if start < 0 {
			break
		}
		start += i
		end := strings.IndexByte(s[start+1:], '\x01')
		if end < 0 {
			break
		}
		end += start + 1
		payload := s[start+1 : end]
		parts := strings.SplitN(payload, ":", 3)
		m := urlMarker{Start: start, End: end + 1}
		switch parts[0] {
		case string(markerParam):
			if len(parts) >= 2 {
				if v, err := strconv.Atoi(parts[1]); err == nil {
					m.Kind = markerParam
					m.Index = v
					out = append(out, m)
				}
			}
		case string(markerOpt):
			if len(parts) >= 2 {
				m.Kind = markerOpt
				m.Key = parts[1]
				out = append(out, m)
			}
		case string(markerBag):
			if len(parts) >= 3 {
				if v, err := strconv.Atoi(parts[1]); err == nil {
					m.Kind = markerBag
					m.Index = v
					m.Key = parts[2]
					out = append(out, m)
				}
			}
		}
		i = end + 1
	}
	return out
}

func markerToSlot(m urlMarker, params *jsFuncParams) wrapperSlot {
	switch m.Kind {
	case markerParam:
		return wrapperSlot{Kind: slotParam, Index: m.Index}
	case markerOpt:
		return wrapperSlot{Kind: slotOpt, Index: -1, Key: m.Key}
	}
	// Single options-like parameter passed as one identifier: convert to opt.
	if params.Style == "positional" && len(params.Pos) == 1 && len(params.Opts) == 0 && m.Index == 0 {
		return wrapperSlot{Kind: slotOpt, Index: -1, Key: m.Key}
	}
	return wrapperSlot{Kind: slotBag, Index: m.Index, Key: m.Key}
}

func pickURLMarker(markers []urlMarker) *urlMarker {
	if len(markers) == 0 {
		return nil
	}
	for i := range markers {
		if markers[i].Kind == markerParam {
			continue
		}
		for _, k := range defaultURLKeys {
			if markers[i].Key == k {
				return &markers[i]
			}
		}
	}
	for i := range markers {
		if markers[i].Kind == markerParam {
			return &markers[i]
		}
	}
	return &markers[0]
}

func markerPlaceholder(m urlMarker, params *jsFuncParams) string {
	switch m.Kind {
	case markerParam:
		for _, p := range params.Pos {
			if p.Index == m.Index && p.Name != "" {
				return "${" + p.Name + "}"
			}
		}
		return fmt.Sprintf("${arg%d}", m.Index)
	case markerOpt:
		if opt, ok := params.optionByKey(m.Key); ok && opt.Local != "" {
			return "${" + opt.Local + "}"
		}
		return "${" + m.Key + "}"
	default:
		return "${" + m.Key + "}"
	}
}

// ---------------------------------------------------------------------------
// Wrapper detection
// ---------------------------------------------------------------------------

// detectWrapperInFunction inspects fn for an HTTP sink whose URL references
// one of fn's own parameters and returns a WrapperSpec.
func detectWrapperInFunction(fn *sitter.Node, exportName, file string, src []byte, env *httpClientEnv, localConsts map[string]string, lines lineIndex) *WrapperSpec {
	if fn == nil {
		return nil
	}
	params, body, ok := parseJSFunction(fn, src, localConsts)
	if !ok || body == nil {
		return nil
	}
	shadowed := collectBodyShadowedBindings(body, src)
	var sink *httpSinkCall
	walkFnBody(body, func(n *sitter.Node) bool {
		if sink != nil {
			return false
		}
		if jsType(n) != "call_expression" {
			return true
		}
		if hit, ok := classifyHTTPCall(n, src, env); ok {
			if urlExprReferencesParam(hit, &params, src, localConsts, shadowed) {
				sink = hit
				return false
			}
		}
		return true
	})
	if sink == nil {
		return nil
	}
	spec := wrapperSpecFromSink(sink, &params, exportName, file, src, localConsts, lines, fn, shadowed)
	if spec == nil {
		return nil
	}
	finalizeWrapperSpec(spec, &params)
	return spec
}

// walkFnBody walks a function body while skipping nested function bodies.
func walkFnBody(body *sitter.Node, fn func(*sitter.Node) bool) {
	var walk func(*sitter.Node, bool)
	walk = func(n *sitter.Node, root bool) {
		if n == nil {
			return
		}
		if !fn(n) {
			return
		}
		if !root {
			switch jsType(n) {
			case "function_declaration", "function_expression", "arrow_function",
				"generator_function", "generator_function_declaration", "method_definition",
				"class_declaration", "class":
				return
			}
		}
		for i := 0; i < n.NamedChildCount(); i++ {
			walk(n.NamedChild(i), false)
		}
	}
	walk(body, true)
}

// urlExprReferencesParam checks that the sink's URL expression references one
// of the wrapper's parameters.
func urlExprReferencesParam(sink *httpSinkCall, params *jsFuncParams, src []byte, localConsts map[string]string, shadowed map[string]bool) bool {
	if sink == nil || sink.URLNode == nil {
		return false
	}
	res := wrapperMarkerResolvers(params, localConsts, shadowed)
	val := evalStringExpr(sink.URLNode, src, res)
	return strings.Contains(val, "\x01")
}

func wrapperMarkerResolvers(params *jsFuncParams, localConsts map[string]string, shadowed map[string]bool) jsExprResolvers {
	ident := func(name string) (string, bool) {
		if shadowed[name] {
			if localConsts != nil {
				if v, ok := localConsts[name]; ok {
					return v, true
				}
			}
			return "", false
		}
		if params.Style == "options_object" {
			if opt, ok := params.optionByLocal(name); ok {
				return markerString(urlMarker{Kind: markerOpt, Key: opt.Key}), true
			}
		}
		if pos, ok := params.positionalByName(name); ok {
			return markerString(urlMarker{Kind: markerParam, Index: pos.Index}), true
		}
		if idx, opt, ok := params.bagOptionByLocal(name); ok {
			return markerString(urlMarker{Kind: markerBag, Index: idx, Key: opt.Key}), true
		}
		if localConsts != nil {
			if v, ok := localConsts[name]; ok {
				return v, true
			}
		}
		return "", false
	}
	member := func(path string) (string, bool) {
		bits := strings.Split(path, ".")
		if len(bits) >= 2 {
			root := bits[0]
			if shadowed[root] {
				if localConsts != nil {
					if v, ok := localConsts[path]; ok {
						return v, true
					}
				}
				return "", false
			}
			key := bits[len(bits)-1]
			if pos, ok := params.positionalByName(root); ok {
				return markerString(urlMarker{Kind: markerBag, Index: pos.Index, Key: key}), true
			}
			if _, ok := params.optionByLocal(root); ok {
				return markerString(urlMarker{Kind: markerOpt, Key: key}), true
			}
		}
		if localConsts != nil {
			if v, ok := localConsts[path]; ok {
				return v, true
			}
		}
		return "", false
	}
	return jsExprResolvers{Ident: ident, Member: member}
}

// collectBodyShadowedBindings records names declared in the function's own
// scope (var/let/const/function declarations, catch params) so a local or
// hoisted variable that happens to share a parameter's name is never
// mistaken for the wrapper's parameter. Nested function bodies are skipped.
func collectBodyShadowedBindings(body *sitter.Node, src []byte) map[string]bool {
	out := make(map[string]bool)
	if body == nil {
		return out
	}
	var walk func(*sitter.Node, bool)
	walk = func(n *sitter.Node, root bool) {
		if n == nil {
			return
		}
		if !root {
			switch jsType(n) {
			case "function_declaration", "function_expression", "arrow_function",
				"generator_function", "generator_function_declaration", "method_definition",
				"class_declaration", "class":
				return
			}
		}
		switch jsType(n) {
		case "variable_declarator":
			if name := jsChild(n, "name"); name != nil && jsType(name) == "identifier" {
				out[strings.TrimSpace(jsText(name, src))] = true
			}
		case "function_declaration", "class_declaration":
			if name := jsChild(n, "name"); name != nil && jsType(name) == "identifier" {
				out[strings.TrimSpace(jsText(name, src))] = true
			}
		case "catch_clause":
			if param := jsChild(n, "parameter"); param != nil {
				if jsType(param) == "identifier" {
					out[strings.TrimSpace(jsText(param, src))] = true
				}
			}
		}
		for i := 0; i < n.NamedChildCount(); i++ {
			walk(n.NamedChild(i), false)
		}
	}
	walk(body, true)
	return out
}

func wrapperSpecFromSink(sink *httpSinkCall, params *jsFuncParams, exportName, file string, src []byte, localConsts map[string]string, lines lineIndex, fn *sitter.Node, shadowed map[string]bool) *WrapperSpec {
	res := wrapperMarkerResolvers(params, localConsts, shadowed)
	urlVal := evalStringExpr(sink.URLNode, src, res)
	markers := parseURLMarkers(urlVal)
	picked := pickURLMarker(markers)
	if picked == nil {
		return nil
	}
	urlSlot := markerToSlot(*picked, params)
	if !urlSlot.valid() {
		return nil
	}
	prefix := urlVal[:picked.Start]
	suffix := urlVal[picked.End:]
	replMarkers := func(s string) string {
		for _, m := range parseURLMarkers(s) {
			s = s[:m.Start] + markerPlaceholder(m, params) + s[m.End:]
		}
		return s
	}
	prefix = replMarkers(prefix)
	suffix = replMarkers(suffix)

	base := prefix
	if sink.BaseURL != "" {
		if prefix != "" {
			base = joinURLBase(sink.BaseURL, prefix)
		} else {
			base = sink.BaseURL
		}
	}

	spec := &WrapperSpec{
		File:                 file,
		ExportName:           exportName,
		ParamStyle:           "positional",
		URLParamIndex:        -1,
		BodyParamIndex:       -1,
		MethodParamIndex:     -1,
		Line:                 nodeLine(lines, fn),
		BaseURL:              base,
		URLSuffix:            suffix,
		Sink:                 sink.Kind,
		URLSlot:              urlSlot,
		MethodSlot:           wrapperSlot{Kind: slotNone, Index: -1},
		BodySlot:             wrapperSlot{Kind: slotNone, Index: -1},
		QuerySlot:            wrapperSlot{Kind: slotNone, Index: -1},
		MethodConfigArgIndex: -1,
		MethodConfigKey:      "",
		BodyConfigArgIndex:   -1,
		BodyConfigKey:        "",
		QueryConfigArgIndex:  -1,
		QueryConfigKey:       "",
	}
	if urlSlot.Kind == slotOpt {
		spec.ParamStyle = "options_object"
	}

	// ---- Method ---------------------------------------------------------
	methodLiteral := func(node *sitter.Node) string {
		if node == nil {
			return ""
		}
		if lit, ok := jsLiteralString(node, src, jsExprResolvers{
			Ident:  func(name string) (string, bool) { v, ok := localConsts[name]; return v, ok },
			Member: func(path string) (string, bool) { v, ok := localConsts[path]; return v, ok },
		}); ok {
			return normalizeMethod(lit)
		}
		return ""
	}
	if m := methodLiteral(sink.MethodNode); m != "" {
		spec.Method = m
	} else {
		slot := slotForExpr(sink.MethodNode, params, src, false)
		if slot.valid() {
			spec.Method = "DYNAMIC"
			spec.MethodSlot = slot
			if d := normalizeMethod(slotDefaultValue(slot, params)); d != "" {
				spec.DefaultMethod = d
			}
			// Where the call-site method value lives on the outgoing sink call.
			switch {
			case slot.Kind == slotOpt && sink.MethodConfigArg >= 0:
				spec.MethodConfigArgIndex = sink.MethodConfigArg
				spec.MethodConfigKey = sink.MethodConfigKey
			case slot.Kind == slotBag && slot.Index == sink.MethodConfigArg:
				spec.MethodConfigArgIndex = slot.Index
				spec.MethodConfigKey = slot.Key
			case slot.Kind == slotParam && slot.Index == sink.MethodArgIndex:
				spec.MethodConfigArgIndex = slot.Index
				spec.MethodConfigKey = ""
			}
		}
	}

	if spec.Method == "" && sink.OptionsBagArg >= 0 {
		// fetch(url, opts) / axios(cfg): the options bag may carry method.
		spec.Method = "DYNAMIC"
		spec.MethodSlot = wrapperSlot{Kind: slotBag, Index: sink.OptionsBagArg, Key: "method"}
		if sink.DefaultMethod != "" {
			spec.DefaultMethod = sink.DefaultMethod
		}
	}
	if spec.Method == "" {
		if sink.MethodFixed != "" {
			spec.Method = sink.MethodFixed
		} else if sink.DefaultMethod != "" {
			spec.Method = sink.DefaultMethod
		} else {
			spec.Method = "GET"
		}
	}

	// ---- Body -----------------------------------------------------------
	bodySlot := slotForExpr(sink.BodyNode, params, src, true)
	if bodySlot.valid() {
		spec.BodySlot = bodySlot
	} else if sink.BodyNode != nil && jsType(sink.BodyNode) == "object" && sink.BodyArgIndex >= 0 {
		// Static body object at the sink: remember it as the outgoing body site
		// so options-object call-site bodies can still be extracted by key.
	}

	if sink.OptionsBagArg >= 0 && !spec.BodySlot.valid() {
		spec.BodySlot = wrapperSlot{Kind: slotBag, Index: sink.OptionsBagArg, Key: "body"}
	}
	if sink.OptionsObject != nil && !spec.BodySlot.valid() {
		if spread := jsObjectContainsSpread(sink.OptionsObject, src); spread != nil {
			if conv := unwrapJSONStringify(spread, src); conv != nil && jsType(conv) == "identifier" {
				name := strings.TrimSpace(jsText(conv, src))
				if pos, ok := params.positionalByName(name); ok {
					spec.BodySlot = wrapperSlot{Kind: slotBag, Index: pos.Index, Key: "body"}
					if spec.MethodSlot.Kind == slotNone && sink.MethodNode == nil {
						spec.Method = "DYNAMIC"
						spec.MethodSlot = wrapperSlot{Kind: slotBag, Index: pos.Index, Key: "method"}
						if sink.DefaultMethod != "" {
							spec.DefaultMethod = sink.DefaultMethod
						}
					}
				}
			}
		}
	}

	// Where body extraction should look on the outgoing sink call.
	switch {
	case spec.BodySlot.Kind == slotOpt && sink.BodyConfigArg >= 0:
		spec.BodyConfigArgIndex = sink.BodyConfigArg
		spec.BodyConfigKey = sink.BodyConfigKey
	case spec.BodySlot.Kind == slotBag && spec.BodySlot.Index == sink.BodyConfigArg:
		spec.BodyConfigArgIndex = spec.BodySlot.Index
		spec.BodyConfigKey = spec.BodySlot.Key
	case spec.BodySlot.Kind == slotParam && spec.BodySlot.Index == sink.BodyArgIndex:
		spec.BodyConfigArgIndex = spec.BodySlot.Index
		spec.BodyConfigKey = ""
	}

	// ---- Query ----------------------------------------------------------
	qSlot := slotForExpr(sink.QueryNode, params, src, false)
	if qSlot.valid() {
		spec.QuerySlot = qSlot
	}
	if !spec.QuerySlot.valid() && sink.QueryArgIndex >= 0 && sink.QueryArgIndex < len(sink.Args) {
		spec.QuerySlot = slotForExpr(sink.Args[sink.QueryArgIndex], params, src, false)
	}
	if !spec.QuerySlot.valid() {
		for _, key := range defaultQueryKeys {
			if params.Style == "options_object" {
				if _, ok := params.optionByKey(key); ok {
					spec.QuerySlot = wrapperSlot{Kind: slotOpt, Index: -1, Key: key}
					break
				}
			}
			for _, pos := range params.Pos {
				if !pos.IsBag {
					continue
				}
				for _, opt := range pos.BagOpts {
					if opt.Key == key {
						spec.QuerySlot = wrapperSlot{Kind: slotBag, Index: pos.Index, Key: key}
						break
					}
				}
				if spec.QuerySlot.valid() {
					break
				}
			}
			if spec.QuerySlot.valid() {
				break
			}
		}
	}
	switch {
	case spec.QuerySlot.Kind == slotOpt && sink.QueryConfigArg >= 0:
		spec.QueryConfigArgIndex = sink.QueryConfigArg
		spec.QueryConfigKey = sink.QueryConfigKey
	case spec.QuerySlot.Kind == slotBag && spec.QuerySlot.Index == sink.QueryConfigArg:
		spec.QueryConfigArgIndex = spec.QuerySlot.Index
		spec.QueryConfigKey = spec.QuerySlot.Key
	case spec.QuerySlot.Kind == slotParam && spec.QuerySlot.Index == sink.QueryArgIndex:
		spec.QueryConfigArgIndex = spec.QuerySlot.Index
		spec.QueryConfigKey = ""
	}

	if !spec.URLSlot.valid() {
		return nil
	}
	return spec
}

func finalizeWrapperSpec(spec *WrapperSpec, params *jsFuncParams) {
	if params.Style == "positional" && len(params.Pos) == 1 && len(params.Opts) == 0 {
		convert := func(s wrapperSlot) wrapperSlot {
			if s.Kind == slotBag && s.Index == 0 {
				return wrapperSlot{Kind: slotOpt, Index: -1, Key: s.Key}
			}
			return s
		}
		spec.URLSlot = convert(spec.URLSlot)
		spec.MethodSlot = convert(spec.MethodSlot)
		spec.BodySlot = convert(spec.BodySlot)
		spec.QuerySlot = convert(spec.QuerySlot)
	}
	spec.ParamStyle = "positional"
	if spec.URLSlot.Kind == slotOpt {
		spec.ParamStyle = "options_object"
	}
	fillPublicFields(spec)
}

func fillPublicFields(spec *WrapperSpec) {
	spec.URLParamIndex = -1
	spec.URLOptionKey = ""
	spec.BodyParamIndex = -1
	spec.BodyOptionKey = ""
	spec.QueryOptionKey = ""
	spec.MethodParamIndex = -1
	spec.MethodOptionKey = ""
	switch spec.URLSlot.Kind {
	case slotParam:
		spec.URLParamIndex = spec.URLSlot.Index
	case slotOpt:
		spec.URLOptionKey = spec.URLSlot.Key
	case slotBag:
		spec.URLParamIndex = spec.URLSlot.Index
		spec.URLOptionKey = spec.URLSlot.Key
	}
	switch spec.BodySlot.Kind {
	case slotParam:
		spec.BodyParamIndex = spec.BodySlot.Index
	case slotOpt:
		spec.BodyOptionKey = spec.BodySlot.Key
	case slotBag:
		spec.BodyParamIndex = spec.BodySlot.Index
		spec.BodyOptionKey = spec.BodySlot.Key
	}
	if spec.QuerySlot.Kind == slotOpt || spec.QuerySlot.Kind == slotBag {
		spec.QueryOptionKey = spec.QuerySlot.Key
	}
	if spec.MethodSlot.Kind == slotParam {
		spec.MethodParamIndex = spec.MethodSlot.Index
	}
	if spec.MethodSlot.Kind == slotOpt || spec.MethodSlot.Kind == slotBag {
		spec.MethodOptionKey = spec.MethodSlot.Key
	}
	if spec.MethodSlot.Kind == slotBag {
		spec.MethodParamIndex = spec.MethodSlot.Index
	}
}

// ---------------------------------------------------------------------------
// 1-hop wrapper chaining hint
// ---------------------------------------------------------------------------

type chainValue struct {
	Slot    wrapperSlot
	Literal string
	HasLit  bool
	Props   map[string]chainValue
}

type wrapperChainHint struct {
	File         string
	ExportName   string
	Line         int
	Params       jsFuncParams
	CalleeObject string // namespace/default/require local name, empty for direct identifier
	CalleeLocal  string // direct identifier callee
	CalleeProp   string // member property
	Args         []chainValue
}

func (h *wrapperChainHint) calleeIsMember() bool { return h.CalleeObject != "" && h.CalleeProp != "" }

// describeChainArg converts a call argument expression into a description of
// which caller parameter slots it forwards.
func describeChainArg(expr *sitter.Node, params *jsFuncParams, src []byte, localConsts map[string]string) chainValue {
	if expr == nil {
		return chainValue{Slot: wrapperSlot{Kind: slotNone, Index: -1}}
	}
	if jsType(expr) == "parenthesized_expression" {
		if kids := jsNamedChildren(expr); len(kids) > 0 {
			return describeChainArg(kids[0], params, src, localConsts)
		}
	}
	if inner := jsonStringifyInner(expr, src); inner != nil {
		return describeChainArg(inner, params, src, localConsts)
	}
	switch jsType(expr) {
	case "identifier", "shorthand_property_identifier":
		name := strings.TrimSpace(jsText(expr, src))
		if params.Style == "options_object" {
			if opt, ok := params.optionByLocal(name); ok {
				return chainValue{Slot: wrapperSlot{Kind: slotOpt, Index: -1, Key: opt.Key}}
			}
		}
		if pos, ok := params.positionalByName(name); ok {
			return chainValue{Slot: wrapperSlot{Kind: slotParam, Index: pos.Index}}
		}
		if idx, opt, ok := params.bagOptionByLocal(name); ok {
			return chainValue{Slot: wrapperSlot{Kind: slotBag, Index: idx, Key: opt.Key}}
		}
		if localConsts != nil {
			if v, ok := localConsts[name]; ok {
				return chainValue{Literal: v, HasLit: true}
			}
		}
	case "string", "template_string", "binary_expression":
		if v, ok := jsDecodedString(expr, src); ok {
			return chainValue{Literal: v, HasLit: true}
		}
		if localConsts != nil {
			if v, ok := jsLiteralString(expr, src, jsExprResolvers{
				Ident:  func(name string) (string, bool) { v, ok := localConsts[name]; return v, ok },
				Member: func(path string) (string, bool) { v, ok := localConsts[path]; return v, ok },
			}); ok {
				return chainValue{Literal: v, HasLit: true}
			}
		}
	case "member_expression":
		if path, ok := jsMemberPath(expr, src); ok {
			bits := strings.Split(path, ".")
			if len(bits) >= 2 {
				root := bits[0]
				key := bits[len(bits)-1]
				if pos, ok := params.positionalByName(root); ok {
					return chainValue{Slot: wrapperSlot{Kind: slotBag, Index: pos.Index, Key: key}}
				}
				if _, ok := params.optionByLocal(root); ok {
					return chainValue{Slot: wrapperSlot{Kind: slotOpt, Index: -1, Key: key}}
				}
			}
			if localConsts != nil {
				if v, ok := localConsts[path]; ok {
					return chainValue{Literal: v, HasLit: true}
				}
			}
		}
	case "object":
		props := make(map[string]chainValue)
		for _, p := range jsObjectProperties(expr, src) {
			if p.Spread || p.Key == "" || p.Value == nil {
				continue
			}
			props[p.Key] = describeChainArg(p.Value, params, src, localConsts)
		}
		return chainValue{Slot: wrapperSlot{Kind: slotNone, Index: -1}, Props: props}
	}
	return chainValue{Slot: wrapperSlot{Kind: slotNone, Index: -1}}
}

// chainValueAtSlot resolves a target wrapper's parameter slot against the
// caller's actual call arguments.
func chainValueAtSlot(argVals []chainValue, slot wrapperSlot) chainValue {
	none := chainValue{Slot: wrapperSlot{Kind: slotNone, Index: -1}}
	if !slot.valid() {
		return none
	}
	switch slot.Kind {
	case slotParam:
		if slot.Index >= 0 && slot.Index < len(argVals) {
			return argVals[slot.Index]
		}
	case slotOpt:
		if len(argVals) > 0 && argVals[0].Props != nil {
			if v, ok := argVals[0].Props[slot.Key]; ok {
				return v
			}
		}
	case slotBag:
		if slot.Index >= 0 && slot.Index < len(argVals) {
			base := argVals[slot.Index]
			if base.Props != nil {
				if v, ok := base.Props[slot.Key]; ok {
					return v
				}
			}
			if base.Slot.valid() {
				return base
			}
		}
	}
	return none
}

// detectWrapperChainHint checks fn for a call to an imported binding whose
// arguments forward the function's own parameters.
func detectWrapperChainHint(fn *sitter.Node, exportName, file string, src []byte, env *httpClientEnv, localConsts map[string]string, imports map[string]importBinding, lines lineIndex) *wrapperChainHint {
	if fn == nil {
		return nil
	}
	params, body, ok := parseJSFunction(fn, src, localConsts)
	if !ok || body == nil {
		return nil
	}
	var hint *wrapperChainHint
	walkFnBody(body, func(n *sitter.Node) bool {
		if hint != nil {
			return false
		}
		if jsType(n) != "call_expression" {
			return true
		}
		fnNode := jsChild(n, "function")
		if fnNode == nil {
			return true
		}
		calleeObj, calleeLocal, calleeProp, ok := resolveImportedCallee(fnNode, src, imports)
		if !ok {
			return true
		}
		argNodes := jsArguments(n)
		if len(argNodes) == 0 {
			return true
		}
		args := make([]chainValue, 0, len(argNodes))
		anyParam := false
		for _, a := range argNodes {
			cv := describeChainArg(a, &params, src, localConsts)
			if chainValueHasParam(cv) {
				anyParam = true
			}
			args = append(args, cv)
		}
		if !anyParam {
			return true
		}
		hint = &wrapperChainHint{
			File:         file,
			ExportName:   exportName,
			Line:         nodeLine(lines, fn),
			Params:       params,
			CalleeObject: calleeObj,
			CalleeLocal:  calleeLocal,
			CalleeProp:   calleeProp,
			Args:         args,
		}
		return false
	})
	return hint
}

func chainValueHasParam(v chainValue) bool {
	if v.Slot.valid() {
		return true
	}
	for _, p := range v.Props {
		if chainValueHasParam(p) {
			return true
		}
	}
	return false
}

// resolveImportedCallee recognizes calls to local bindings created by
// import/require and returns (objectLocal, directLocal, property).
func resolveImportedCallee(fnNode *sitter.Node, src []byte, imports map[string]importBinding) (objectLocal, local, prop string, ok bool) {
	switch jsType(fnNode) {
	case "identifier":
		name := strings.TrimSpace(jsText(fnNode, src))
		if _, exists := imports[name]; exists {
			return "", name, "", true
		}
	case "member_expression":
		path, ok := jsMemberPath(fnNode, src)
		if !ok {
			return "", "", "", false
		}
		bits := strings.Split(path, ".")
		if len(bits) >= 2 {
			root := bits[0]
			if _, exists := imports[root]; exists {
				return root, "", bits[len(bits)-1], true
			}
		}
	}
	return "", "", "", false
}

// ---------------------------------------------------------------------------
// Indirect (React Context / hook) wrapper detection
// ---------------------------------------------------------------------------

func isCreateContextCall(n *sitter.Node, src []byte) bool {
	if jsType(n) != "call_expression" {
		return false
	}
	name := jsCallName(n, src)
	last := name
	if i := strings.LastIndex(last, "."); i >= 0 {
		last = last[i+1:]
	}
	return last == "createContext"
}

func functionCallsContext(fn *sitter.Node, src []byte) (useCtx, createCtx bool) {
	if fn == nil {
		return
	}
	jsWalk(fn, func(n *sitter.Node) bool {
		if jsType(n) == "call_expression" {
			name := jsCallName(n, src)
			last := name
			if i := strings.LastIndex(last, "."); i >= 0 {
				last = last[i+1:]
			}
			switch last {
			case "useContext":
				useCtx = true
			case "createContext":
				createCtx = true
			}
		}
		return true
	})
	return
}

func functionCreatesHTTPClient(fn *sitter.Node, src []byte) bool {
	if fn == nil {
		return false
	}
	found := false
	jsWalk(fn, func(n *sitter.Node) bool {
		if found {
			return false
		}
		if jsType(n) != "call_expression" {
			return true
		}
		name := jsCallName(n, src)
		switch {
		case strings.HasSuffix(name, "axios.create"),
			strings.HasSuffix(name, "ky.create"),
			strings.HasSuffix(name, "ofetch.create"),
			strings.HasSuffix(name, "$fetch.create"):
			found = true
			return false
		}
		return true
	})
	return found
}

func boundedSnippet(src []byte, start, end int, maxChars int) string {
	if start < 0 {
		start = 0
	}
	if end > len(src) {
		end = len(src)
	}
	if end <= start {
		return ""
	}
	s := string(src[start:end])
	s = strings.Join(strings.Fields(s), " ")
	if maxChars > 0 && len(s) > maxChars {
		s = s[:maxChars]
	}
	return s
}

func detectIndirectForExport(exportName string, valueNode *sitter.Node, src []byte, file string, lines lineIndex, hasWrapper bool) *IndirectWrapperHit {
	if valueNode == nil {
		return nil
	}
	line := nodeLine(lines, valueNode)
	if jsType(valueNode) == "call_expression" && isCreateContextCall(valueNode, src) {
		return &IndirectWrapperHit{
			File:       file,
			ExportName: exportName,
			Kind:       "react_context_hook",
			Line:       line,
			Context:    boundedSnippet(src, int(valueNode.StartByte()), int(valueNode.EndByte()), 160),
		}
	}
	switch jsType(valueNode) {
	case "arrow_function", "function_declaration", "function_expression",
		"generator_function", "generator_function_declaration", "method_definition":
	default:
		return nil
	}
	useCtx, createCtx := functionCallsContext(valueNode, src)
	if !useCtx && !createCtx {
		return nil
	}
	lower := strings.ToLower(exportName)
	looksHook := strings.HasPrefix(exportName, "use")
	looksProvider := strings.Contains(lower, "context") || strings.Contains(lower, "provider")
	if looksHook || looksProvider || hasWrapper || functionCreatesHTTPClient(valueNode, src) {
		return &IndirectWrapperHit{
			File:       file,
			ExportName: exportName,
			Kind:       "react_context_hook",
			Line:       line,
			Context:    boundedSnippet(src, int(valueNode.StartByte()), int(valueNode.EndByte()), 200),
		}
	}
	return nil
}
