package scanner

import (
	"sort"
	"strings"

	sitter "github.com/odvcencio/gotreesitter"
)

// resolveCrossFileCalls walks call expressions in the current file and
// resolves calls to wrappers registered in the cross-file index. It returns
// byte spans of the call sites whose string/template nodes were consumed so
// the regex leftovers pass can avoid classifying them as AMBIGUOUS.
func resolveCrossFileCalls(bodyStr string, opts ASTOptions, accs *apiMergeSet) []byteSpan {
	idx := opts.CrossFile
	if idx == nil || accs == nil {
		return nil
	}
	src := []byte(bodyStr)
	lines := accs.lines
	var tree *sitter.Tree
	var root *sitter.Node
	func() {
		defer func() { _ = recover() }()
		parsed, err := sitter.NewParser(jsLang).Parse(src)
		if err == nil && parsed != nil {
			tree = parsed
			root = parsed.RootNode()
		}
	}()
	if tree == nil || root == nil {
		return nil
	}
	defer tree.Release()

	fileKey := opts.FileKey
	if fileKey != "" {
		if idx.fileFor(fileKey) == nil {
			// Try matching by basename/suffix (e.g. absolute paths or a
			// different working directory).
			if k, ok2 := idx.matchFileKey(fileKey); ok2 {
				fileKey = k
			}
		}
	}
	imports := extractImportBindings(root, src)
	localConsts := collectLocalConsts(root, src)

	resolvers := crossFileResolvers(idx, fileKey, imports, localConsts.Values)
	var consumed []byteSpan
	// Import module specifiers are not endpoints; classify their nodes too
	// so multi-file scans don't surface them as AMBIGUOUS.
	for _, ch := range rootNamedChildren(root) {
		if jsType(ch) != "import_statement" {
			continue
		}
		if srcNode := jsChild(ch, "source"); srcNode != nil {
			consumed = append(consumed, byteSpan{Start: int(srcNode.StartByte()), End: int(srcNode.EndByte())})
		}
	}

	// Inline Webpack/Next.js chunk modules each have their own require-style
	// import bindings and constants. Resolve calls inside them with a
	// per-module context (non-Wakaru bundles).
	scopes := collectWebpackModuleScopes(root, src, lines, fileKey)
	sort.SliceStable(scopes, func(i, j int) bool { return scopes[i].Start < scopes[j].Start })
	scopeResolvers := make([]jsExprResolvers, len(scopes))
	for i, sc := range scopes {
		scopeResolvers[i] = crossFileResolvers(idx, sc.Key, sc.Imports, sc.Consts)
	}
	scopeAt := func(pos int) (int, *webpackModuleScope) {
		if len(scopes) == 0 {
			return -1, nil
		}
		i := sort.Search(len(scopes), func(i int) bool { return scopes[i].Start > pos }) - 1
		if i >= 0 && pos >= scopes[i].Start && pos < scopes[i].End {
			return i, scopes[i]
		}
		return -1, nil
	}

	jsWalk(root, func(n *sitter.Node) bool {
		if jsType(n) != "call_expression" {
			return true
		}
		ctxImports := imports
		ctxResolvers := resolvers
		ctxKey := fileKey
		reqParam := ""
		if si, sc := scopeAt(int(n.StartByte())); sc != nil {
			ctxImports = sc.Imports
			ctxResolvers = scopeResolvers[si]
			ctxKey = sc.Key
			reqParam = sc.RequireParam
		}
		spec, targetFile := idx.resolveWrapperCall(n, src, ctxKey, ctxImports, reqParam)
		if spec == nil || targetFile == "" {
			return true
		}
		args := jsArguments(n)
		urlNode := slotCallNode(spec.URLSlot, args, src)
		if urlNode == nil {
			return true
		}
		// A forwarded options/array object is a wrapper-to-wrapper call inside
		// an exported wrapper definition, not a call site with a concrete URL.
		switch jsType(urlNode) {
		case "string", "template_string", "binary_expression", "identifier",
			"member_expression", "call_expression", "parenthesized_expression":
		default:
			return true
		}
		urlVal := evalStringExpr(urlNode, src, ctxResolvers)
		if urlVal == "" {
			return true
		}
		// Skip forwarding calls inside a wrapper body (pure enclosing-param URL).
		if isPureParamPlaceholder(urlVal) && isEnclosingFunctionParam(n, src, urlVal[2:len(urlVal)-1]) {
			return true
		}
		fullURL := joinURLBase(spec.BaseURL, urlVal)
		if spec.URLSuffix != "" {
			fullURL = appendURLSuffix(fullURL, spec.URLSuffix)
		}
		method := resolveCallMethod(spec, args, src, ctxResolvers)
		bodyParams := resolveCallBodyParams(spec, args, src)
		queryParams := resolveCallQueryParams(spec, args, src, ctxResolvers, fullURL)
		contentType := ""
		if len(bodyParams) > 0 {
			switch method {
			case "POST", "PUT", "PATCH", "DELETE":
				contentType = "application/json"
			}
		}
		start := int(n.StartByte())
		end := int(n.EndByte())
		targetDisplay := targetFile
		if i := strings.IndexByte(targetDisplay, '#'); i >= 0 {
			targetDisplay = targetDisplay[:i]
		}
		ep := APIEndpoint{
			URL:         fullURL,
			Method:      method,
			QueryParams: queryParams,
			BodyParams:  bodyParams,
			ContentType: contentType,
			SourceType:  "wrapper:" + targetDisplay + "#" + spec.ExportName,
			Line:        lines.lineAt(start),
			Context:     extractBoundedContext(bodyStr, start, end, opts.MaxLines, opts.MaxChars),
		}
		accs.addWithSpan(ep, jsText(n, src), start, end)
		consumed = append(consumed, byteSpan{Start: start, End: end})
		return true
	})
	return consumed
}

func isPureParamPlaceholder(s string) bool {
	if !strings.HasPrefix(s, "${") || !strings.HasSuffix(s, "}") {
		return false
	}
	inner := s[2 : len(s)-1]
	if inner == "" || strings.Contains(inner, "${") {
		return false
	}
	return true
}

// isEnclosingFunctionParam reports whether name is a parameter of any
// function enclosing call.
func isEnclosingFunctionParam(call *sitter.Node, src []byte, name string) bool {
	if call == nil || name == "" {
		return false
	}
	for cur := call.Parent(); cur != nil; cur = cur.Parent() {
		switch jsType(cur) {
		case "arrow_function", "function_declaration", "function_expression",
			"generator_function", "generator_function_declaration", "method_definition":
			params, _, ok := parseJSFunction(cur, src, nil)
			if !ok {
				continue
			}
			if params.Style == "options_object" {
				if _, ok := params.optionByLocal(name); ok {
					return true
				}
			}
			if _, ok := params.positionalByName(name); ok {
				return true
			}
			if _, _, ok := params.bagOptionByLocal(name); ok {
				return true
			}
		}
	}
	return false
}

func (idx *CrossFileIndex) matchFileKey(key string) (string, bool) {
	if _, ok := idx.Files[key]; ok {
		return key, true
	}
	base := key
	if i := strings.LastIndex(base, "/"); i >= 0 {
		base = base[i+1:]
	}
	if keys := idx.ByBase[base]; len(keys) == 1 {
		return keys[0], true
	}
	norm := NormalizeModulePath(key)
	if _, ok := idx.Files[norm]; ok {
		return norm, true
	}
	return "", false
}

func crossFileResolvers(idx *CrossFileIndex, fileKey string, imports map[string]importBinding, localConsts map[string]string) jsExprResolvers {
	ident := func(name string) (string, bool) {
		if localConsts != nil {
			if v, ok := localConsts[name]; ok {
				return v, true
			}
		}
		b, ok := imports[name]
		if !ok {
			return "", false
		}
		target, ok := idx.resolveModuleRef(fileKey, b.Raw)
		if !ok {
			return "", false
		}
		if b.Namespace {
			if v, ok := idx.lookupConst(target, "default"); ok {
				return v, true
			}
			return "", false
		}
		if b.Export == "default" {
			if v, ok := idx.lookupConst(target, "default"); ok {
				return v, true
			}
			return "", false
		}
		if v, ok := idx.lookupConst(target, b.Export); ok {
			return v, true
		}
		return "", false
	}
	member := func(path string) (string, bool) {
		if localConsts != nil {
			if v, ok := localConsts[path]; ok {
				return v, true
			}
		}
		root, rest := splitFirstDot(path)
		if root == "" || rest == "" {
			return "", false
		}
		b, ok := imports[root]
		if !ok {
			return "", false
		}
		target, ok := idx.resolveModuleRef(fileKey, b.Raw)
		if !ok {
			return "", false
		}
		switch {
		case b.Namespace:
			if v, ok := idx.lookupConst(target, rest); ok {
				return v, true
			}
			if v, ok := idx.lookupConst(target, "default."+rest); ok {
				return v, true
			}
		case b.Export == "default":
			if v, ok := idx.lookupConst(target, "default."+rest); ok {
				return v, true
			}
			if v, ok := idx.lookupConst(target, rest); ok {
				return v, true
			}
		default:
			if v, ok := idx.lookupConst(target, b.Export+"."+rest); ok {
				return v, true
			}
			if v, ok := idx.lookupConst(target, rest); ok {
				return v, true
			}
		}
		return "", false
	}
	return jsExprResolvers{Ident: ident, Member: member}
}

func splitFirstDot(path string) (string, string) {
	i := strings.IndexByte(path, '.')
	if i <= 0 || i+1 >= len(path) {
		return path, ""
	}
	return path[:i], path[i+1:]
}

// resolveWrapperCall matches a call expression against imported wrappers.
func (idx *CrossFileIndex) resolveWrapperCall(call *sitter.Node, src []byte, fileKey string, imports map[string]importBinding, reqParam string) (*WrapperSpec, string) {
	if call == nil {
		return nil, ""
	}
	fn := unwrapCalleeExpr(jsChild(call, "function"), src)
	if fn == nil {
		return nil, ""
	}
	switch jsType(fn) {
	case "identifier":
		name := strings.TrimSpace(jsText(fn, src))
		// Direct call of an imported namespace/default binding.
		b, ok := imports[name]
		if !ok {
			return nil, ""
		}
		target, ok := idx.resolveModuleRef(fileKey, b.Raw)
		if !ok {
			return nil, ""
		}
		exportName := b.Export
		if b.Namespace || exportName == "" || exportName == "*" {
			exportName = "default"
		}
		if spec := idx.lookupWrapper(target, exportName); spec != nil {
			return spec, target
		}
		return nil, ""
	case "call_expression":
		// Direct Webpack require call: n(43215)(...) or n(43215).A handled below.
		if raw, ok := webpackRequireCall(fn, reqParam, src); ok {
			target, ok := idx.resolveModuleRef(fileKey, raw)
			if !ok {
				return nil, ""
			}
			if spec := idx.lookupWrapper(target, "default"); spec != nil {
				return spec, target
			}
		}
		return nil, ""
	case "member_expression":
		// Direct n(43215).aG(...) / n(43215).default(...)
		if obj := jsChild(fn, "object"); obj != nil && reqParam != "" {
			if raw, ok := webpackRequireCall(obj, reqParam, src); ok {
				prop := jsPropertyKey(jsChild(fn, "property"), src)
				if prop != "" {
					target, ok := idx.resolveModuleRef(fileKey, raw)
					if ok {
						if spec := idx.lookupWrapper(target, prop); spec != nil {
							return spec, target
						}
					}
				}
			}
		}
		path, ok := jsMemberPath(fn, src)
		if !ok {
			return nil, ""
		}
		root, rest := splitFirstDot(path)
		if root == "" || rest == "" {
			return nil, ""
		}
		b, ok := imports[root]
		if !ok {
			return nil, ""
		}
		target, ok := idx.resolveModuleRef(fileKey, b.Raw)
		if !ok {
			return nil, ""
		}
		var exportName string
		switch {
		case b.Namespace:
			exportName = rest
		case b.Export == "default":
			exportName = "default." + rest
		default:
			exportName = b.Export + "." + rest
		}
		if spec := idx.lookupWrapper(target, exportName); spec != nil {
			return spec, target
		}
		// Named import of an object whose wrapper lives under a default object.
		if b.Namespace || b.Export == "default" {
			if spec := idx.lookupWrapper(target, "default."+rest); spec != nil {
				return spec, target
			}
		}
		return nil, ""
	}
	return nil, ""
}

// slotCallNode resolves a wrapper slot against the wrapper call's arguments.
func slotCallNode(slot wrapperSlot, args []*sitter.Node, src []byte) *sitter.Node {
	switch slot.Kind {
	case slotParam:
		if slot.Index >= 0 && slot.Index < len(args) {
			return args[slot.Index]
		}
	case slotOpt:
		if len(args) > 0 && jsType(args[0]) == "object" {
			return jsObjectPropertyValue(args[0], slot.Key, src)
		}
	case slotBag:
		if slot.Index >= 0 && slot.Index < len(args) {
			arg := args[slot.Index]
			if jsType(arg) == "object" {
				return jsObjectPropertyValue(arg, slot.Key, src)
			}
			if arg != nil && slot.Key == "" {
				return arg
			}
		}
	}
	return nil
}

func resolveCallMethod(spec *WrapperSpec, args []*sitter.Node, src []byte, res jsExprResolvers) string {
	if spec == nil {
		return "UNKNOWN"
	}
	if spec.Method != "" && spec.Method != "DYNAMIC" {
		if m := normalizeMethod(spec.Method); m != "" {
			return m
		}
		return spec.Method
	}
	method := ""
	if spec.MethodSlot.valid() {
		if node := slotCallNode(spec.MethodSlot, args, src); node != nil {
			if lit, ok := jsLiteralString(node, src, res); ok {
				method = normalizeMethod(lit)
			}
		}
	} else {
		if spec.MethodParamIndex >= 0 && spec.MethodParamIndex < len(args) {
			if lit, ok := jsLiteralString(args[spec.MethodParamIndex], src, res); ok {
				method = normalizeMethod(lit)
			}
		} else if spec.MethodOptionKey != "" && len(args) > 0 && jsType(args[0]) == "object" {
			if node := jsObjectPropertyValue(args[0], spec.MethodOptionKey, src); node != nil {
				if lit, ok := jsLiteralString(node, src, res); ok {
					method = normalizeMethod(lit)
				}
			}
		}
	}
	if method == "" {
		if def := normalizeMethod(spec.DefaultMethod); def != "" {
			return def
		}
		return "UNKNOWN"
	}
	return method
}

func resolveCallBodyParams(spec *WrapperSpec, args []*sitter.Node, src []byte) []string {
	if spec == nil || !spec.BodySlot.valid() {
		return nil
	}
	node := slotCallNode(spec.BodySlot, args, src)
	if node == nil {
		return nil
	}
	return sitterObjectKeysFromExpr(node, src)
}

func resolveCallQueryParams(spec *WrapperSpec, args []*sitter.Node, src []byte, res jsExprResolvers, fullURL string) []string {
	var out []string
	if spec != nil && spec.QuerySlot.valid() {
		if node := slotCallNode(spec.QuerySlot, args, src); node != nil {
			switch jsType(node) {
			case "object":
				out = append(out, jsObjectKeysAll(node, src)...)
			case "call_expression":
				if inner := jsonStringifyInner(node, src); inner != nil {
					out = append(out, jsObjectKeysAll(inner, src)...)
				} else if q := evalStringExpr(node, src, res); q != "" {
					out = append(out, jsObjectKeysFromQueryString(q)...)
				}
			case "string", "template_string", "binary_expression":
				q := evalStringExpr(node, src, res)
				if q != "" {
					out = append(out, queryKeysFromQueryString(q)...)
				}
			}
		}
	}
	for _, k := range queryKeysFromURL(fullURL) {
		out = append(out, k)
	}
	return dedupeStrings(out)
}

func queryKeysFromURL(raw string) []string {
	i := strings.IndexByte(raw, '?')
	if i < 0 {
		return nil
	}
	q := raw[i+1:]
	if j := strings.IndexByte(q, '#'); j >= 0 {
		q = q[:j]
	}
	return jsObjectKeysFromQueryString(q)
}

func queryKeysFromQueryString(q string) []string {
	q = strings.TrimPrefix(q, "?")
	return jsObjectKeysFromQueryString(q)
}

func dedupeStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func appendURLSuffix(base, suffix string) string {
	if suffix == "" {
		return base
	}
	if base == "" {
		return suffix
	}
	if strings.HasSuffix(base, "/") && strings.HasPrefix(suffix, "/") {
		return base + strings.TrimLeft(suffix, "/")
	}
	return base + suffix
}
