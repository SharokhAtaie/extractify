package scanner

import (
	"strings"

	sitter "github.com/odvcencio/gotreesitter"
)

// webpackExport is one export mapping discovered in an inline Webpack module
// factory (n.d(t, { A: () => local }) / exports.A = ...).
type webpackExport struct {
	Name  string
	Local string
	Value *sitter.Node
}

// webpackModuleScope is a lightweight, transient view of one inline Webpack
// module factory inside a chunk file. It is built per file and discarded after
// pass 1/2, never retained in the index.
type webpackModuleScope struct {
	ID           string
	File         string
	Key          string
	Func         *sitter.Node
	Body         *sitter.Node
	ModuleParam  string
	ExportsParam string
	RequireParam string
	Params       jsFuncParams
	Consts       map[string]string
	Locals       map[string]localDef
	Imports      map[string]importBinding
	Exports      []webpackExport
	Start        int
	End          int
}

// webpackModuleMapProps returns the module properties if obj looks like a
// Webpack module map: an object literal whose properties are all numeric keys
// mapped to function/arrow factories. Returns nil otherwise.
func webpackModuleMapProps(obj *sitter.Node, src []byte) []jsObjectProperty {
	if obj == nil || jsType(obj) != "object" {
		return nil
	}
	var props []jsObjectProperty
	for i := 0; i < obj.NamedChildCount(); i++ {
		ch := obj.NamedChild(i)
		if ch == nil || jsType(ch) == "comment" {
			continue
		}
		if jsType(ch) != "pair" {
			return nil
		}
		keyNode := jsChild(ch, "key")
		valNode := jsChild(ch, "value")
		if keyNode == nil || valNode == nil {
			return nil
		}
		key := jsPropertyKey(keyNode, src)
		if key == "" || !isDigits(key) {
			return nil
		}
		vt := jsType(valNode)
		if vt != "arrow_function" && vt != "function_expression" && vt != "function_declaration" {
			return nil
		}
		props = append(props, jsObjectProperty{Key: key, Value: valNode})
	}
	return props
}

// collectWebpackModuleScopes finds inline Webpack module maps in root and
// extracts each module factory's params, locals, constants, imports, and
// exports. It does not descend into detected module bodies.
func collectWebpackModuleScopes(root *sitter.Node, src []byte, lines lineIndex, file string) []*webpackModuleScope {
	var out []*webpackModuleScope
	if root == nil {
		return out
	}
	var walk func(*sitter.Node)
	walk = func(n *sitter.Node) {
		if n == nil {
			return
		}
		if jsType(n) == "object" {
			if props := webpackModuleMapProps(n, src); len(props) > 0 {
				for _, p := range props {
					if sc := buildWebpackModuleScope(p.Key, p.Value, src, lines, file); sc != nil {
						out = append(out, sc)
					}
				}
				return
			}
		}
		for i := 0; i < n.NamedChildCount(); i++ {
			walk(n.NamedChild(i))
		}
	}
	walk(root)
	return out
}

func buildWebpackModuleScope(id string, fn *sitter.Node, src []byte, lines lineIndex, file string) *webpackModuleScope {
	params, body, ok := parseJSFunction(fn, src, nil)
	if !ok || body == nil {
		return nil
	}
	sc := &webpackModuleScope{
		ID:     id,
		File:   file,
		Key:    file + "#" + id,
		Func:   fn,
		Body:   body,
		Params: params,
		Start:  int(fn.StartByte()),
		End:    int(fn.EndByte()),
	}
	for _, p := range params.Pos {
		if p.IsBag {
			continue
		}
		switch p.Index {
		case 0:
			sc.ModuleParam = p.Name
		case 1:
			sc.ExportsParam = p.Name
		case 2:
			sc.RequireParam = p.Name
		}
	}
	sc.Consts = collectLocalConsts(fn, src).Values
	if sc.Consts == nil {
		sc.Consts = make(map[string]string)
	}
	sc.Locals = collectLocalDefs(body, src, lines)
	sc.Imports = extractWebpackImports(body, sc.RequireParam, src)
	sc.Exports = extractWebpackExports(body, sc.ModuleParam, sc.ExportsParam, sc.RequireParam, src)
	return sc
}

// walkModuleBody walks a module factory body while skipping nested function
// bodies (imports/exports live at the module body level).
func walkModuleBody(body *sitter.Node, fn func(*sitter.Node) bool) {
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

// webpackRequireCall recognizes n(12345) where reqParam is the factory's
// __webpack_require__ parameter.
func webpackRequireCall(n *sitter.Node, reqParam string, src []byte) (string, bool) {
	if n == nil || reqParam == "" || jsType(n) != "call_expression" {
		return "", false
	}
	fn := unwrapCalleeExpr(jsChild(n, "function"), src)
	if fn == nil || jsType(fn) != "identifier" {
		return "", false
	}
	if strings.TrimSpace(jsText(fn, src)) != reqParam {
		return "", false
	}
	args := jsArguments(n)
	if len(args) == 0 {
		return "", false
	}
	arg := args[0]
	switch jsType(arg) {
	case "number":
		id := strings.TrimSpace(jsText(arg, src))
		if isDigits(id) {
			return id, true
		}
	case "string":
		if v, ok := jsDecodedString(arg, src); ok && isDigits(strings.TrimSpace(v)) {
			return strings.TrimSpace(v), true
		}
	}
	return "", false
}

// webpackRequireSpec recognizes n(123) (namespace) and n(123).A (named).
func webpackRequireSpec(expr *sitter.Node, reqParam string, src []byte) (raw, exportName string, ok bool) {
	if expr == nil || reqParam == "" {
		return "", "", false
	}
	if raw, ok := webpackRequireCall(expr, reqParam, src); ok {
		return raw, "", true
	}
	if jsType(expr) == "member_expression" {
		obj := jsChild(expr, "object")
		prop := jsChild(expr, "property")
		if obj != nil && prop != nil {
			if raw, ok := webpackRequireCall(obj, reqParam, src); ok {
				if key := jsPropertyKey(prop, src); key != "" {
					return raw, key, true
				}
			}
		}
	}
	return "", "", false
}

// extractWebpackImports builds the local-name -> module binding map from
// `var r = n(12345)` and destructured `const { A } = n(12345)` declarations.
func extractWebpackImports(body *sitter.Node, reqParam string, src []byte) map[string]importBinding {
	out := make(map[string]importBinding)
	if body == nil || reqParam == "" {
		return out
	}
	walkModuleBody(body, func(n *sitter.Node) bool {
		if jsType(n) != "variable_declarator" {
			return true
		}
		name := jsChild(n, "name")
		value := jsChild(n, "value")
		if name == nil || value == nil {
			return true
		}
		// n.n(r) default-interop alias: mirror r's module binding.
		if jsType(value) == "call_expression" {
			if path, ok := jsMemberPath(jsChild(value, "function"), src); ok && path == reqParam+".n" {
				args := jsArguments(value)
				if len(args) > 0 && jsType(args[0]) == "identifier" && jsType(name) == "identifier" {
					if b, ok := out[strings.TrimSpace(jsText(args[0], src))]; ok {
						out[strings.TrimSpace(jsText(name, src))] = b
					}
				}
				return true
			}
		}
		raw, exportName, ok := webpackRequireSpec(value, reqParam, src)
		if !ok {
			return true
		}
		switch jsType(name) {
		case "identifier":
			local := strings.TrimSpace(jsText(name, src))
			if local == "" {
				return true
			}
			if exportName == "" {
				out[local] = importBinding{Raw: raw, Export: "*", Namespace: true}
			} else {
				out[local] = importBinding{Raw: raw, Export: exportName}
			}
		case "object_pattern":
			for _, pat := range jsNamedChildren(name) {
				switch jsType(pat) {
				case "shorthand_property_identifier_pattern":
					local := strings.TrimSpace(jsText(pat, src))
					out[local] = importBinding{Raw: raw, Export: local}
				case "pair_pattern":
					key := jsPropertyKey(jsChild(pat, "key"), src)
					val := jsChild(pat, "value")
					if key != "" && val != nil {
						local := strings.TrimSpace(jsText(val, src))
						if local != "" {
							out[local] = importBinding{Raw: raw, Export: key}
						}
					}
				}
			}
		}
		return true
	})
	return out
}

// webpackReturnIdentifier resolves a getter body (() => x or function(){return x})
// to the local symbol it returns.
func webpackReturnIdentifier(body *sitter.Node, src []byte) string {
	if body == nil {
		return ""
	}
	switch jsType(body) {
	case "identifier":
		return strings.TrimSpace(jsText(body, src))
	case "parenthesized_expression":
		kids := jsNamedChildren(body)
		if len(kids) == 1 {
			return webpackReturnIdentifier(kids[0], src)
		}
	case "statement_block":
		for _, ch := range jsNamedChildren(body) {
			if jsType(ch) != "return_statement" {
				continue
			}
			kids := jsNamedChildren(ch)
			if len(kids) > 0 {
				return webpackReturnIdentifier(kids[0], src)
			}
		}
	}
	return ""
}

// webpackExportTarget interprets the value of an n.d export entry. Getters
// (() => x / function(){ return x }) resolve to a local symbol; everything
// else is preserved as a direct value node for wrapper/const extraction.
func webpackExportTarget(val *sitter.Node, src []byte) (local string, direct *sitter.Node) {
	if val == nil {
		return "", nil
	}
	switch jsType(val) {
	case "identifier":
		return strings.TrimSpace(jsText(val, src)), nil
	case "arrow_function":
		params, body, ok := parseJSFunction(val, src, nil)
		if ok && len(params.Pos) == 0 && len(params.Opts) == 0 {
			if body != nil {
				if id := webpackReturnIdentifier(body, src); id != "" {
					return id, nil
				}
				// (() => ({...})) or (() => fetch(...)) — direct value.
				return "", body
			}
		}
		return "", val
	case "function_expression", "generator_function":
		params, body, ok := parseJSFunction(val, src, nil)
		if ok && len(params.Pos) == 0 && len(params.Opts) == 0 {
			if body != nil {
				if id := webpackReturnIdentifier(body, src); id != "" {
					return id, nil
				}
			}
		}
		return "", val
	}
	return "", val
}

// extractWebpackExports discovers export maps from n.d(...) calls and direct
// exports assignments inside a module factory.
func extractWebpackExports(body *sitter.Node, moduleParam, exportsParam, reqParam string, src []byte) []webpackExport {
	var out []webpackExport
	if body == nil {
		return out
	}
	seen := make(map[string]struct{})
	add := func(name, local string, val *sitter.Node) {
		if name == "" {
			return
		}
		if local == "" && val == nil {
			return
		}
		if _, dup := seen[name]; dup {
			return
		}
		seen[name] = struct{}{}
		out = append(out, webpackExport{Name: name, Local: local, Value: val})
	}
	walkModuleBody(body, func(n *sitter.Node) bool {
		switch jsType(n) {
		case "call_expression":
			if reqParam == "" {
				return true
			}
			fn := unwrapCalleeExpr(jsChild(n, "function"), src)
			if fn == nil || jsType(fn) != "member_expression" {
				return true
			}
			obj := jsChild(fn, "object")
			prop := jsChild(fn, "property")
			if obj == nil || prop == nil || strings.TrimSpace(jsText(obj, src)) != reqParam ||
				jsPropertyKey(prop, src) != "d" {
				return true
			}
			args := jsArguments(n)
			if len(args) < 2 {
				return true
			}
			if exportsParam != "" && jsType(args[0]) == "identifier" &&
				strings.TrimSpace(jsText(args[0], src)) != exportsParam {
				return true
			}
			for _, a := range args[1:] {
				if jsType(a) != "object" {
					continue
				}
				for _, p := range jsObjectProperties(a, src) {
					if p.Spread || p.Key == "" || p.Value == nil {
						continue
					}
					local, direct := webpackExportTarget(p.Value, src)
					add(p.Key, local, direct)
				}
			}
		case "assignment_expression":
			left := jsChild(n, "left")
			right := jsChild(n, "right")
			if left == nil || right == nil {
				return true
			}
			lp, ok := jsMemberPath(left, src)
			if !ok {
				return true
			}
			if moduleParam != "" && lp == moduleParam+".exports" {
				local, direct := webpackExportTarget(right, src)
				add("default", local, direct)
				return true
			}
			if exportsParam != "" && strings.HasPrefix(lp, exportsParam+".") {
				key := strings.TrimPrefix(lp, exportsParam+".")
				if key != "" && !strings.Contains(key, ".") {
					local, direct := webpackExportTarget(right, src)
					add(key, local, direct)
				}
			}
		}
		return true
	})
	return out
}
