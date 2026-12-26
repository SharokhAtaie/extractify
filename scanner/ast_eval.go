package scanner

import (
	"strings"

	sitter "github.com/odvcencio/gotreesitter"
	"github.com/odvcencio/gotreesitter/grammars/javascript"
	"github.com/praetorian-inc/jsluice"
)

// jsLang is the tree-sitter JavaScript grammar shared by the AST index and
// resolver passes. It is read-only after init and safe for concurrent use.
var jsLang = javascript.Language()

// jsExprResolvers plugs constant/environment lookups into the expression
// evaluator. Returning ok=false leaves the expression as an unresolved
// ${placeholder} so dynamic path parameters stay visible.
type jsExprResolvers struct {
	Ident  func(name string) (string, bool)
	Member func(path string) (string, bool)
}

// jsChild returns the child assigned to a field, or nil.
func jsChild(n *sitter.Node, field string) *sitter.Node {
	if n == nil {
		return nil
	}
	return n.ChildByFieldName(field, jsLang)
}

// jsNamedChildren returns named children, skipping comments.
func jsNamedChildren(n *sitter.Node) []*sitter.Node {
	if n == nil || n.NamedChildCount() == 0 {
		return nil
	}
	out := make([]*sitter.Node, 0, n.NamedChildCount())
	for i := 0; i < n.NamedChildCount(); i++ {
		c := n.NamedChild(i)
		if c == nil || c.Type(jsLang) == "comment" {
			continue
		}
		out = append(out, c)
	}
	return out
}

// jsType returns the node's grammar type.
func jsType(n *sitter.Node) string {
	if n == nil {
		return ""
	}
	return n.Type(jsLang)
}

// jsText returns the node's source text.
func jsText(n *sitter.Node, src []byte) string {
	if n == nil {
		return ""
	}
	return n.Text(src)
}

// jsWalk visits n and its descendants in source order. When fn returns false
// the children of that node are skipped.
func jsWalk(n *sitter.Node, fn func(*sitter.Node) bool) {
	if n == nil {
		return
	}
	if !fn(n) {
		return
	}
	for i := 0; i < n.NamedChildCount(); i++ {
		jsWalk(n.NamedChild(i), fn)
	}
}

// jsDecodedString decodes a plain string or a substitution-free template
// literal.
func jsDecodedString(n *sitter.Node, src []byte) (string, bool) {
	if n == nil {
		return "", false
	}
	switch jsType(n) {
	case "string":
		return jsluice.DecodeString(jsText(n, src)), true
	case "template_string":
		for _, c := range jsNamedChildren(n) {
			if jsType(c) == "template_substitution" {
				return "", false
			}
		}
		return jsluice.DecodeString(jsText(n, src)), true
	}
	return "", false
}

// jsLiteralString returns a literal string/template value or resolves an
// identifier through the supplied resolver.
func jsLiteralString(n *sitter.Node, src []byte, r jsExprResolvers) (string, bool) {
	if n == nil {
		return "", false
	}
	if v, ok := jsDecodedString(n, src); ok {
		return v, true
	}
	switch jsType(n) {
	case "identifier", "shorthand_property_identifier":
		if r.Ident != nil {
			name := strings.TrimSpace(jsText(n, src))
			if v, ok := r.Ident(name); ok {
				return v, true
			}
		}
	case "member_expression":
		if p, ok := jsMemberPath(n, src); ok && r.Member != nil {
			if v, ok := r.Member(p); ok {
				return v, true
			}
		}
	}
	return "", false
}

// jsMemberPath converts a simple dotted member chain (obj.a.b) into its
// textual path. Computed or call expressions return ok=false.
func jsMemberPath(n *sitter.Node, src []byte) (string, bool) {
	if n == nil {
		return "", false
	}
	switch jsType(n) {
	case "identifier", "this":
		return strings.TrimSpace(jsText(n, src)), true
	case "member_expression":
		obj := jsChild(n, "object")
		prop := jsChild(n, "property")
		if obj == nil || prop == nil {
			return "", false
		}
		base, ok := jsMemberPath(obj, src)
		if !ok {
			return "", false
		}
		key := jsPropertyKey(prop, src)
		if key == "" {
			return "", false
		}
		return base + "." + key, true
	}
	return "", false
}

// jsPropertyKey extracts a property/identifier key from a node.
func jsPropertyKey(n *sitter.Node, src []byte) string {
	if n == nil {
		return ""
	}
	switch jsType(n) {
	case "property_identifier", "shorthand_property_identifier",
		"shorthand_property_identifier_pattern", "private_property_identifier":
		return strings.TrimSpace(jsText(n, src))
	case "string":
		if v, ok := jsDecodedString(n, src); ok {
			return v
		}
	case "number":
		return strings.TrimSpace(jsText(n, src))
	case "computed_property_name":
		if ch := jsNamedChildren(n); len(ch) == 1 {
			return jsPropertyKey(ch[0], src)
		}
	}
	t := strings.TrimSpace(jsText(n, src))
	if len(t) >= 2 && (t[0] == '"' || t[0] == '\'' || t[0] == '`') {
		return jsluice.DecodeString(t)
	}
	return t
}

// jsObjectProperty is one key/value entry in an object literal. Spread
// entries have Spread=true and an empty Key.
type jsObjectProperty struct {
	Key    string
	Value  *sitter.Node
	Spread bool
	Method *sitter.Node
}

// jsObjectProperties lists the properties of an object literal.
func jsObjectProperties(obj *sitter.Node, src []byte) []jsObjectProperty {
	if obj == nil {
		return nil
	}
	var out []jsObjectProperty
	for _, ch := range jsNamedChildren(obj) {
		switch jsType(ch) {
		case "pair":
			keyNode := jsChild(ch, "key")
			valNode := jsChild(ch, "value")
			key := jsPropertyKey(keyNode, src)
			if key == "" || valNode == nil {
				continue
			}
			out = append(out, jsObjectProperty{Key: key, Value: valNode})
		case "shorthand_property_identifier":
			key := strings.TrimSpace(jsText(ch, src))
			if key != "" {
				out = append(out, jsObjectProperty{Key: key, Value: ch})
			}
		case "spread_element":
			out = append(out, jsObjectProperty{Spread: true, Value: ch})
		case "method_definition":
			if name := jsChild(ch, "name"); name != nil {
				if key := jsPropertyKey(name, src); key != "" {
					out = append(out, jsObjectProperty{Key: key, Value: ch, Method: ch})
				}
			}
		}
	}
	return out
}

// jsObjectPropertyValue returns the value expression for key in an object
// literal.
func jsObjectPropertyValue(obj *sitter.Node, key string, src []byte) *sitter.Node {
	for _, p := range jsObjectProperties(obj, src) {
		if !p.Spread && p.Key == key {
			return p.Value
		}
	}
	return nil
}

// jsObjectContainsSpread reports whether an object literal spreads expr.
func jsObjectContainsSpread(obj *sitter.Node, src []byte) *sitter.Node {
	if obj == nil {
		return nil
	}
	for i := 0; i < obj.NamedChildCount(); i++ {
		ch := obj.NamedChild(i)
		if jsType(ch) != "spread_element" {
			continue
		}
		kids := jsNamedChildren(ch)
		if len(kids) > 0 {
			return kids[0]
		}
	}
	return nil
}

// jsArguments returns the expression arguments of a call expression.
func jsArguments(call *sitter.Node) []*sitter.Node {
	argsNode := jsChild(call, "arguments")
	if argsNode == nil {
		return nil
	}
	return jsNamedChildren(argsNode)
}

// unwrapCalleeExpr peels parenthesized/sequence callees such as
// (0, module.A)(args) down to the effective member expression.
func unwrapCalleeExpr(n *sitter.Node, src []byte) *sitter.Node {
	for n != nil {
		switch jsType(n) {
		case "parenthesized_expression":
			kids := jsNamedChildren(n)
			if len(kids) != 1 {
				return n
			}
			n = kids[0]
		case "sequence_expression":
			kids := jsNamedChildren(n)
			if len(kids) == 0 {
				return n
			}
			n = kids[len(kids)-1]
		default:
			return n
		}
	}
	return nil
}

// jsCallName returns the textual callee (identifier or dotted member chain).
func jsCallName(call *sitter.Node, src []byte) string {
	fn := unwrapCalleeExpr(jsChild(call, "function"), src)
	if fn == nil {
		return ""
	}
	if p, ok := jsMemberPath(fn, src); ok {
		return p
	}
	return strings.TrimSpace(jsText(fn, src))
}

// jsonStringifyInner unwraps JSON.stringify({...}) to the object node.
func jsonStringifyInner(n *sitter.Node, src []byte) *sitter.Node {
	if n == nil || jsType(n) != "call_expression" {
		return nil
	}
	fn := jsChild(n, "function")
	if fn == nil {
		return nil
	}
	if path, ok := jsMemberPath(fn, src); !ok || !strings.HasSuffix(path, "JSON.stringify") {
		return nil
	}
	args := jsArguments(n)
	if len(args) == 0 {
		return nil
	}
	return args[0]
}

// sitterObjectKeysFromExpr extracts object keys from an expression, unwrapping
// JSON.stringify(...). Returns nil when the expression is not an object.
func sitterObjectKeysFromExpr(n *sitter.Node, src []byte) []string {
	if n == nil {
		return nil
	}
	if jsType(n) == "call_expression" {
		if inner := jsonStringifyInner(n, src); inner != nil {
			n = inner
		}
	}
	if jsType(n) != "object" {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	for _, p := range jsObjectProperties(n, src) {
		if p.Spread || p.Key == "" {
			continue
		}
		if _, dup := seen[p.Key]; dup {
			continue
		}
		seen[p.Key] = struct{}{}
		out = append(out, p.Key)
	}
	return out
}

// jsObjectKeysAll extracts every non-spread key from an object literal.
func jsObjectKeysAll(n *sitter.Node, src []byte) []string {
	if n == nil || jsType(n) != "object" {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	for _, p := range jsObjectProperties(n, src) {
		if p.Spread || p.Key == "" {
			continue
		}
		if _, dup := seen[p.Key]; dup {
			continue
		}
		seen[p.Key] = struct{}{}
		out = append(out, p.Key)
	}
	return out
}

// jsObjectKeysFromQueryString extracts keys from a query-string literal such
// as "a=1&b=${x}".
func jsObjectKeysFromQueryString(s string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, pair := range strings.Split(s, "&") {
		if i := strings.IndexByte(pair, '='); i > 0 {
			pair = pair[:i]
		}
		pair = strings.TrimSpace(pair)
		if pair == "" || strings.Contains(pair, "${") {
			continue
		}
		if _, dup := seen[pair]; dup {
			continue
		}
		seen[pair] = struct{}{}
		out = append(out, pair)
	}
	return out
}

// evalStringExpr evaluates string, template, concat, and array.join
// expressions. Unresolved identifiers stay as ${name}.
func evalStringExpr(n *sitter.Node, src []byte, r jsExprResolvers) string {
	return evalStringExprDepth(n, src, r, 0)
}

func evalStringExprDepth(n *sitter.Node, src []byte, r jsExprResolvers, depth int) string {
	if n == nil || depth > 24 {
		return ""
	}
	switch jsType(n) {
	case "string":
		if v, ok := jsDecodedString(n, src); ok {
			return v
		}
	case "template_string":
		var b strings.Builder
		for _, c := range jsNamedChildren(n) {
			switch jsType(c) {
			case "string_fragment":
				b.WriteString(jsluice.Unescape(jsText(c, src)))
			case "template_substitution":
				kids := jsNamedChildren(c)
				if len(kids) > 0 {
					b.WriteString(evalStringExprDepth(kids[0], src, r, depth+1))
				}
			}
		}
		return b.String()
	case "binary_expression":
		op := strings.TrimSpace(jsText(jsChild(n, "operator"), src))
		left := evalStringExprDepth(jsChild(n, "left"), src, r, depth+1)
		right := evalStringExprDepth(jsChild(n, "right"), src, r, depth+1)
		if op == "+" {
			return left + right
		}
		return unresolvedExpr(n, src)
	case "parenthesized_expression":
		kids := jsNamedChildren(n)
		if len(kids) > 0 {
			return evalStringExprDepth(kids[0], src, r, depth+1)
		}
	case "identifier", "shorthand_property_identifier":
		name := strings.TrimSpace(jsText(n, src))
		if r.Ident != nil {
			if v, ok := r.Ident(name); ok {
				return v
			}
		}
		return "${" + name + "}"
	case "member_expression":
		if path, ok := jsMemberPath(n, src); ok {
			if r.Member != nil {
				if v, ok := r.Member(path); ok {
					return v
				}
			}
			return "${" + path + "}"
		}
	case "call_expression":
		fn := jsChild(n, "function")
		if fn != nil && jsType(fn) == "member_expression" {
			prop := jsChild(fn, "property")
			if prop != nil && strings.TrimSpace(jsText(prop, src)) == "join" {
				obj := jsChild(fn, "object")
				if obj != nil && jsType(obj) == "array" {
					args := jsArguments(n)
					sep := ""
					if len(args) > 0 {
						sep = evalStringExprDepth(args[0], src, r, depth+1)
					}
					elems := jsNamedChildren(obj)
					parts := make([]string, 0, len(elems))
					for _, el := range elems {
						parts = append(parts, evalStringExprDepth(el, src, r, depth+1))
					}
					return strings.Join(parts, sep)
				}
			}
		}
		return unresolvedExpr(n, src)
	case "array":
		elems := jsNamedChildren(n)
		parts := make([]string, 0, len(elems))
		for _, el := range elems {
			parts = append(parts, evalStringExprDepth(el, src, r, depth+1))
		}
		return strings.Join(parts, "")
	}
	return unresolvedExpr(n, src)
}

func unresolvedExpr(n *sitter.Node, src []byte) string {
	if n == nil {
		return ""
	}
	t := strings.Join(strings.Fields(jsText(n, src)), " ")
	if len(t) > 160 {
		t = t[:160]
	}
	if t == "" {
		return ""
	}
	return "${" + t + "}"
}

// joinURLBase joins a wrapper base URL with a resolved call-site URL while
// preserving schemes and avoiding duplicate slashes.
func joinURLBase(base, url string) string {
	base = strings.TrimSpace(base)
	url = strings.TrimSpace(url)
	switch {
	case base == "":
		return url
	case url == "":
		return base
	case hasURLScheme(url):
		return url
	case strings.HasPrefix(url, "//"):
		if hasURLScheme(base) {
			return base[:strings.Index(base, "//")] + url
		}
		return url
	}
	// Relative/absolute path: collapse exactly one boundary slash.
	if strings.HasSuffix(base, "/") && strings.HasPrefix(url, "/") {
		return base + strings.TrimLeft(url, "/")
	}
	if strings.HasSuffix(base, "/") || strings.HasPrefix(url, "/") {
		return base + url
	}
	return base + "/" + url
}

func hasURLScheme(s string) bool {
	i := strings.Index(s, "://")
	if i <= 0 {
		return false
	}
	for j := 0; j < i; j++ {
		c := s[j]
		if j == 0 {
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
				return false
			}
			continue
		}
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

// nodeLine returns the 1-based line number at the node's start byte.
func nodeLine(lines lineIndex, n *sitter.Node) int {
	if n == nil {
		return 0
	}
	return lines.lineAt(int(n.StartByte()))
}
