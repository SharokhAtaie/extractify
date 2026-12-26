package scanner

import (
	"regexp"
	"sort"
	"strings"

	sitter "github.com/odvcencio/gotreesitter"
)

// RPCHit is a deterministically extracted GraphQL/RPC operation or persisted
// query. Existing fields are kept stable; v2.3 adds optional variable,
// root-field, and persisted-query hash metadata.
type RPCHit struct {
	Kind       string   `json:"kind"`
	Operation  string   `json:"operation"`
	NameOrURL  string   `json:"name_or_url"`
	Method     string   `json:"method,omitempty"`
	Variables  []string `json:"variables,omitempty"`
	RootFields []string `json:"root_fields,omitempty"`
	SHA256Hash string   `json:"sha256_hash,omitempty"`
	Line       int      `json:"line"`
	Context    string   `json:"context,omitempty"`
}

var hexHashRe = regexp.MustCompile(`^[0-9a-fA-F]{32,64}$`)

var rpcMutationVerbs = []string{
	"create", "update", "delete", "remove", "complete", "register",
	"add", "save", "submit", "verify", "upload", "edit", "insert",
	"patch", "reset", "revoke", "enable", "disable", "unlink",
	"bind", "send", "set",
}

// extractRPCHits parses body once for compiled GraphQL DocumentNode objects,
// Apollo/urql persisted-query payloads, and standalone persistedQuery
// descriptors. It returns the deduplicated hits and the byte spans of matched
// objects so regex leftovers don't re-classify them as AMBIGUOUS.
func extractRPCHits(bodyStr string, opts ASTOptions, lines lineIndex) ([]RPCHit, []byteSpan) {
	if bodyStr == "" {
		return nil, nil
	}
	if !strings.Contains(bodyStr, "OperationDefinition") &&
		!strings.Contains(bodyStr, "operationName") &&
		!strings.Contains(bodyStr, "persistedQuery") &&
		!strings.Contains(bodyStr, "sha256Hash") &&
		!strings.Contains(bodyStr, "documentId") {
		return nil, nil
	}
	src := []byte(bodyStr)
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
		return nil, nil
	}
	defer tree.Release()

	acc := newRPCMergeSet()
	var spans []byteSpan
	var walk func(n, parent *sitter.Node)
	walk = func(n, parent *sitter.Node) {
		if n == nil {
			return
		}
		if jsType(n) == "object" {
			if hits, span, matched := extractRPCFromObject(n, parent, src, bodyStr, opts, lines); matched {
				for _, h := range hits {
					acc.add(h)
				}
				if span.End > span.Start {
					spans = append(spans, span)
				}
				return
			}
		}
		for i := 0; i < n.NamedChildCount(); i++ {
			walk(n.NamedChild(i), n)
		}
	}
	walk(root, nil)
	return acc.list(), spans
}

// extractRPCFromObject inspects one object literal and returns every hit that
// exclusively belongs to it (OperationDefinition, persisted payload, or
// standalone persistedQuery descriptor).
func extractRPCFromObject(obj, parent *sitter.Node, src []byte, bodyStr string, opts ASTOptions, lines lineIndex) ([]RPCHit, byteSpan, bool) {
	props := jsObjectProperties(obj, src)
	if len(props) == 0 {
		return nil, byteSpan{}, false
	}
	if rpcPropString(props, "kind", src) == "OperationDefinition" {
		if h, ok := rpcFromOperationDefinition(obj, props, src, bodyStr, opts, lines); ok {
			return []RPCHit{h}, byteSpan{Start: int(obj.StartByte()), End: int(obj.EndByte())}, true
		}
	}
	if h, ok := rpcFromPersistedPayload(obj, props, src, bodyStr, opts, lines); ok {
		return []RPCHit{h}, byteSpan{Start: int(obj.StartByte()), End: int(obj.EndByte())}, true
	}
	if h, ok := rpcFromStandalonePersistedQuery(obj, parent, props, src, bodyStr, opts, lines); ok {
		return []RPCHit{h}, byteSpan{Start: int(obj.StartByte()), End: int(obj.EndByte())}, true
	}
	// Recurse into non-matched objects (Document definitions, arrays holding
	// payload objects, etc.) is handled by the caller; an object that didn't
	// match returns false so the caller descends into its children.
	return nil, byteSpan{}, false
}

func rpcFromOperationDefinition(obj *sitter.Node, props []jsObjectProperty, src []byte, bodyStr string, opts ASTOptions, lines lineIndex) (RPCHit, bool) {
	op := strings.ToLower(strings.TrimSpace(rpcPropString(props, "operation", src)))
	if op == "" {
		op = "query"
	}
	variables := rpcExtractVariables(rpcPropValue(props, "variableDefinitions"), src)
	rootFields := rpcExtractRootFields(rpcPropValue(props, "selectionSet"), src)
	name := rpcNameValue(rpcPropValue(props, "name"), src)
	if name == "" {
		if len(rootFields) > 0 {
			name = "anonymous:" + rootFields[0]
		} else {
			// Anonymous operations with only fragment spreads carry no
			// deterministic operation identity; skip to avoid noise.
			return RPCHit{}, false
		}
	}
	anchor := rpcPropValue(props, "name")
	if anchor == nil {
		anchor = rpcPropValue(props, "kind")
	}
	if anchor == nil {
		anchor = obj
	}
	line := lines.lineAt(int(obj.StartByte()))
	ctx := extractBoundedContext(bodyStr, int(anchor.StartByte()), int(anchor.EndByte()), opts.MaxLines, opts.MaxChars)
	return RPCHit{
		Kind:       "graphql_ast",
		Operation:  op,
		NameOrURL:  name,
		Method:     "POST",
		Variables:  variables,
		RootFields: rootFields,
		Line:       line,
		Context:    ctx,
	}, true
}

func rpcFromPersistedPayload(obj *sitter.Node, props []jsObjectProperty, src []byte, bodyStr string, opts ASTOptions, lines lineIndex) (RPCHit, bool) {
	opName := rpcPropString(props, "operationName", src)
	if opName == "" {
		return RPCHit{}, false
	}
	// Guard against telemetry/logging objects that only happen to carry an
	// operationName key.
	hasSibling := false
	for _, key := range []string{"query", "variables", "extensions", "persistedQuery", "sha256Hash", "documentId"} {
		if rpcPropValue(props, key) != nil {
			hasSibling = true
			break
		}
	}
	if !hasSibling {
		return RPCHit{}, false
	}
	sha := rpcExtractSHA(props, src)
	vars := rpcExtractVariables(rpcPropValue(props, "variables"), src)
	queryStr := rpcPropString(props, "query", src)
	op := inferRPCOperation(queryStr, opName)
	kind := "graphql_operation"
	if sha != "" {
		kind = "graphql_persisted"
	}
	anchor := rpcPropValue(props, "operationName")
	if anchor == nil {
		anchor = obj
	}
	line := lines.lineAt(int(obj.StartByte()))
	ctx := extractBoundedContext(bodyStr, int(anchor.StartByte()), int(anchor.EndByte()), opts.MaxLines, opts.MaxChars)
	return RPCHit{
		Kind:       kind,
		Operation:  op,
		NameOrURL:  opName,
		Method:     "POST",
		Variables:  vars,
		SHA256Hash: sha,
		Line:       line,
		Context:    ctx,
	}, true
}

// rpcFromStandalonePersistedQuery matches { sha256Hash: "<hex>" } paired with
// name/operationName/id in the same object or its parent object.
func rpcFromStandalonePersistedQuery(obj, parent *sitter.Node, props []jsObjectProperty, src []byte, bodyStr string, opts ASTOptions, lines lineIndex) (RPCHit, bool) {
	shaNode := rpcPropValue(props, "sha256Hash")
	sha := rpcStringValue(shaNode, src)
	if sha == "" || !hexHashRe.MatchString(sha) {
		return RPCHit{}, false
	}
	var name string
	for _, key := range []string{"name", "operationName", "id"} {
		if v := rpcPropValue(props, key); v != nil {
			if n := rpcNameValue(v, src); n != "" {
				name = n
				break
			}
		}
	}
	var parentProps []jsObjectProperty
	if parent != nil && jsType(parent) == "object" {
		parentProps = jsObjectProperties(parent, src)
	}
	if name == "" && len(parentProps) > 0 {
		for _, key := range []string{"operationName", "name", "id"} {
			if v := rpcPropValue(parentProps, key); v != nil {
				if n := rpcNameValue(v, src); n != "" {
					name = n
					break
				}
			}
		}
	}
	if name == "" {
		return RPCHit{}, false
	}
	var vars []string
	if v := rpcPropValue(props, "variables"); v != nil && jsType(v) == "object" {
		vars = jsObjectKeysAll(v, src)
	} else if len(parentProps) > 0 {
		if v := rpcPropValue(parentProps, "variables"); v != nil && jsType(v) == "object" {
			vars = jsObjectKeysAll(v, src)
		}
	}
	queryStr := rpcPropString(props, "query", src)
	if queryStr == "" && len(parentProps) > 0 {
		queryStr = rpcPropString(parentProps, "query", src)
	}
	op := inferRPCOperation(queryStr, name)
	line := lines.lineAt(int(obj.StartByte()))
	ctx := extractBoundedContext(bodyStr, int(shaNode.StartByte()), int(shaNode.EndByte()), opts.MaxLines, opts.MaxChars)
	return RPCHit{
		Kind:       "graphql_persisted",
		Operation:  op,
		NameOrURL:  name,
		Method:     "POST",
		Variables:  vars,
		SHA256Hash: sha,
		Line:       line,
		Context:    ctx,
	}, true
}

func inferRPCOperation(queryStr, opName string) string {
	q := strings.ToLower(strings.TrimSpace(queryStr))
	switch {
	case strings.HasPrefix(q, "mutation"):
		return "mutation"
	case strings.HasPrefix(q, "subscription"):
		return "subscription"
	case strings.HasPrefix(q, "query"):
		return "query"
	}
	lower := strings.ToLower(opName)
	if strings.Contains(lower, "mutation") {
		return "mutation"
	}
	for _, verb := range rpcMutationVerbs {
		if strings.HasPrefix(lower, verb) {
			return "mutation"
		}
	}
	return "unknown"
}

func rpcPropValue(props []jsObjectProperty, key string) *sitter.Node {
	for _, p := range props {
		if !p.Spread && p.Key == key && p.Value != nil {
			return p.Value
		}
	}
	return nil
}

func rpcPropString(props []jsObjectProperty, key string, src []byte) string {
	v := rpcPropValue(props, key)
	if v == nil {
		return ""
	}
	if s, ok := jsDecodedString(v, src); ok {
		return s
	}
	return ""
}

func rpcStringValue(n *sitter.Node, src []byte) string {
	if n == nil {
		return ""
	}
	if s, ok := jsDecodedString(n, src); ok {
		return s
	}
	return ""
}

// rpcNameValue handles both { kind: "Name", value: "Op" } and a direct string.
func rpcNameValue(n *sitter.Node, src []byte) string {
	if n == nil {
		return ""
	}
	if s := rpcStringValue(n, src); s != "" {
		return s
	}
	if jsType(n) == "object" {
		props := jsObjectProperties(n, src)
		if s := rpcPropString(props, "value", src); s != "" {
			return s
		}
	}
	return ""
}

func rpcExtractSHA(props []jsObjectProperty, src []byte) string {
	for _, key := range []string{"sha256Hash", "documentId"} {
		if v := rpcPropString(props, key, src); v != "" {
			return v
		}
	}
	if v := rpcPropValue(props, "persistedQuery"); v != nil && jsType(v) == "object" {
		if s := rpcPropString(jsObjectProperties(v, src), "sha256Hash", src); s != "" {
			return s
		}
	}
	if ext := rpcPropValue(props, "extensions"); ext != nil && jsType(ext) == "object" {
		extProps := jsObjectProperties(ext, src)
		if pq := rpcPropValue(extProps, "persistedQuery"); pq != nil && jsType(pq) == "object" {
			if s := rpcPropString(jsObjectProperties(pq, src), "sha256Hash", src); s != "" {
				return s
			}
		}
		if s := rpcPropString(extProps, "sha256Hash", src); s != "" {
			return s
		}
	}
	return ""
}

func rpcExtractVariables(n *sitter.Node, src []byte) []string {
	if n == nil {
		return nil
	}
	if jsType(n) == "object" {
		return jsObjectKeysAll(n, src)
	}
	if jsType(n) != "array" {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" {
			return
		}
		if _, dup := seen[v]; dup {
			return
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	for _, el := range jsNamedChildren(n) {
		if jsType(el) != "object" {
			continue
		}
		elProps := jsObjectProperties(el, src)
		var nameNode *sitter.Node
		if v := rpcPropValue(elProps, "variable"); v != nil && jsType(v) == "object" {
			vProps := jsObjectProperties(v, src)
			if name := rpcPropValue(vProps, "name"); name != nil {
				nameNode = name
			}
		}
		if nameNode == nil {
			nameNode = rpcPropValue(elProps, "name")
		}
		if nameNode != nil {
			if nm := rpcNameValue(nameNode, src); nm != "" {
				add(nm)
			}
		}
	}
	return out
}

func rpcExtractRootFields(selectionSet *sitter.Node, src []byte) []string {
	if selectionSet == nil || jsType(selectionSet) != "object" {
		return nil
	}
	ssProps := jsObjectProperties(selectionSet, src)
	selections := rpcPropValue(ssProps, "selections")
	if selections == nil || jsType(selections) != "array" {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	for _, el := range jsNamedChildren(selections) {
		if jsType(el) != "object" {
			continue
		}
		elProps := jsObjectProperties(el, src)
		kind := rpcPropString(elProps, "kind", src)
		if kind != "" && kind != "Field" {
			continue
		}
		nameNode := rpcPropValue(elProps, "name")
		if nameNode == nil {
			continue
		}
		name := rpcNameValue(nameNode, src)
		if name == "" || name == "__typename" {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	return out
}

// rpcMergeSet deduplicates per file by (operation, name_or_url), merging
// variables, root_fields, and sha256_hash metadata.
type rpcMergeSet struct {
	order []string
	byKey map[string]*RPCHit
}

func newRPCMergeSet() *rpcMergeSet {
	return &rpcMergeSet{byKey: make(map[string]*RPCHit)}
}

func rpcKindRank(kind string) int {
	switch kind {
	case "graphql_ast":
		return 3
	case "graphql_persisted":
		return 2
	case "graphql_operation":
		return 1
	}
	return 0
}

func (s *rpcMergeSet) add(h RPCHit) {
	if h.NameOrURL == "" {
		return
	}
	// A persisted-query payload whose operation cannot be inferred ("unknown")
	// still merges with an AST operation of the same name.
	key := rpcDedupKey(h.Operation, h.NameOrURL)
	cur := s.byKey[key]
	if cur == nil {
		cur, key = s.findMergeTarget(key, h)
	}
	if cur == nil {
		cp := h
		cp.Variables = dedupeStrings(cp.Variables)
		cp.RootFields = dedupeStrings(cp.RootFields)
		s.byKey[key] = &cp
		s.order = append(s.order, key)
		return
	}
	cur.Variables = dedupeStrings(append(cur.Variables, h.Variables...))
	cur.RootFields = dedupeStrings(append(cur.RootFields, h.RootFields...))
	if cur.SHA256Hash == "" && h.SHA256Hash != "" {
		cur.SHA256Hash = h.SHA256Hash
	}
	if rpcKindRank(h.Kind) > rpcKindRank(cur.Kind) {
		cur.Kind = h.Kind
		if h.Line > 0 {
			cur.Line = h.Line
		}
		cur.Context = h.Context
		if h.Method != "" {
			cur.Method = h.Method
		}
	} else if cur.Context == "" {
		cur.Context = h.Context
	}
	if cur.Method == "" {
		cur.Method = h.Method
	}
}

func (s *rpcMergeSet) list() []RPCHit {
	out := make([]RPCHit, 0, len(s.order))
	for _, key := range s.order {
		if h := s.byKey[key]; h != nil {
			out = append(out, *h)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		if out[i].Operation != out[j].Operation {
			return out[i].Operation < out[j].Operation
		}
		return out[i].NameOrURL < out[j].NameOrURL
	})
	return out
}

func rpcDedupKey(operation, name string) string {
	return operation + "\x00" + name
}

// findMergeTarget locates an existing entry that differs only by an
// unresolved ("unknown") operation name, in either insertion order.
func (s *rpcMergeSet) findMergeTarget(key string, h RPCHit) (*RPCHit, string) {
	if cur := s.byKey[key]; cur != nil {
		return cur, key
	}
	if h.Operation == "unknown" {
		for _, op := range []string{"query", "mutation", "subscription"} {
			if existing := s.byKey[rpcDedupKey(op, h.NameOrURL)]; existing != nil {
				return existing, rpcDedupKey(op, h.NameOrURL)
			}
		}
		return nil, key
	}
	// Concrete operation: promote an existing unknown placeholder for the
	// same name.
	unknownKey := rpcDedupKey("unknown", h.NameOrURL)
	if existing := s.byKey[unknownKey]; existing != nil {
		delete(s.byKey, unknownKey)
		for i, k := range s.order {
			if k == unknownKey {
				s.order[i] = key
				break
			}
		}
		existing.Operation = h.Operation
		s.byKey[key] = existing
		return existing, key
	}
	return nil, key
}
