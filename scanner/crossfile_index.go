package scanner

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	sitter "github.com/odvcencio/gotreesitter"
)

// WrapperSummary is the public, JSON-serializable description of an exported
// HTTP wrapper discovered in pass 1.
type WrapperSummary struct {
	File       string `json:"file"`
	ExportName string `json:"export_name"`
	Method     string `json:"method"`
	BaseURL    string `json:"base_url"`
	ParamStyle string `json:"param_style"`
	Line       int    `json:"line"`
}

// IndirectWrapperHit records an exported React Context / hook-based HTTP
// client that cannot be resolved statically.
type IndirectWrapperHit struct {
	File       string `json:"file"`
	ExportName string `json:"export_name"`
	Kind       string `json:"kind"`
	Line       int    `json:"line"`
	Context    string `json:"context,omitempty"`
}

// WrapperSpec is the full cross-file wrapper descriptor kept in the index.
type WrapperSpec struct {
	File       string
	ExportName string
	Method     string // fixed verb or "DYNAMIC"
	BaseURL    string
	ParamStyle string // "positional" or "options_object"
	Line       int
	Sink       string

	URLParamIndex  int
	URLOptionKey   string
	BodyParamIndex int
	BodyOptionKey  string
	QueryOptionKey string

	MethodParamIndex int
	MethodOptionKey  string
	DefaultMethod    string

	URLSuffix string

	// Internal slot model (more expressive than the public ints/strings).
	URLSlot    wrapperSlot
	MethodSlot wrapperSlot
	BodySlot   wrapperSlot
	QuerySlot  wrapperSlot

	// Where the wrapper forwards method/body/query onto its outgoing sink
	// call; used by 1-hop chaining.
	MethodConfigArgIndex int
	MethodConfigKey      string
	BodyConfigArgIndex   int
	BodyConfigKey        string
	QueryConfigArgIndex  int
	QueryConfigKey       string
}

func (w *WrapperSpec) Summary() WrapperSummary {
	if w == nil {
		return WrapperSummary{}
	}
	return WrapperSummary{
		File:       w.File,
		ExportName: w.ExportName,
		Method:     w.Method,
		BaseURL:    w.BaseURL,
		ParamStyle: w.ParamStyle,
		Line:       w.Line,
	}
}

// importBinding describes how a local identifier maps to another module.
type importBinding struct {
	Raw       string // raw module specifier (or numeric module ID)
	Export    string // "default", "*", or a named export
	Namespace bool
}

type reexportSpec struct {
	Local    string
	Exported string
	Source   string
	Line     int
}

type fileIndex struct {
	Key        string
	Path       string
	BaseFile   string
	ModuleID   string
	ModuleKeys []string
	Consts     map[string]string
	Wrappers   map[string]*WrapperSpec
	Indirect   []IndirectWrapperHit
	ChainHints []*wrapperChainHint
	Imports    map[string]importBinding
	Reexports  []reexportSpec
	// ConsumedSpans are string/template nodes already classified during pass
	// 1 (exported constants, client base URLs) so pass 2 can suppress them
	// from AMBIGUOUS.
	ConsumedSpans []byteSpan
}

// CrossFileIndex is the lightweight pass-1 index over all JS/TS files in the
// scanned directory. It holds only extracted strings/structs, never ASTs.
type CrossFileIndex struct {
	Files       map[string]*fileIndex
	Modules     map[string]*fileIndex // inline Webpack modules, keyed file#moduleID
	Order       []string
	ByModuleID  map[string]string
	ByWebpackID map[string][]string
	ByBase      map[string][]string
}

var webpackModuleIDRe = regexp.MustCompile(`^module-(\d+)(?:_\d+)?\.js$`)

var jsSourceExts = map[string]struct{}{
	".js": {}, ".mjs": {}, ".cjs": {}, ".jsx": {},
	".ts": {}, ".tsx": {}, ".mts": {}, ".cts": {},
}

// IsJSSourceFile reports whether path has a JavaScript/TypeScript extension
// eligible for cross-file indexing.
func IsJSSourceFile(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	_, ok := jsSourceExts[ext]
	return ok
}

// NormalizeModulePath returns a slash-separated, cleaned relative path.
func NormalizeModulePath(p string) string {
	p = filepath.ToSlash(filepath.Clean(p))
	p = strings.TrimPrefix(p, "./")
	return p
}

// ModuleKeyForPath returns the index key used for a scanned file: its path
// relative to baseDir.
func ModuleKeyForPath(baseDir, filePath string) string {
	rel, err := filepath.Rel(baseDir, filePath)
	if err != nil {
		return NormalizeModulePath(filepath.Base(filePath))
	}
	return NormalizeModulePath(rel)
}

// NewCrossFileIndex creates an empty index.
func NewCrossFileIndex() *CrossFileIndex {
	return &CrossFileIndex{
		Files:       make(map[string]*fileIndex),
		Modules:     make(map[string]*fileIndex),
		ByWebpackID: make(map[string][]string),
		ByModuleID:  make(map[string]string),
		ByBase:      make(map[string][]string),
	}
}

// BuildCrossFileIndex performs pass 1: parse each JS/TS file in paths (paths
// may be absolute or relative to baseDir), extract lightweight constants,
// wrappers, indirect wrappers, and import metadata, and release each syntax
// tree before reading the next file.
func BuildCrossFileIndex(baseDir string, paths []string, maxFileBytes int) *CrossFileIndex {
	idx := NewCrossFileIndex()
	if maxFileBytes <= 0 {
		maxFileBytes = DefaultASTMaxFileBytes
	}
	keys := make([]string, 0, len(paths))
	absByKey := make(map[string]string, len(paths))
	for _, p := range paths {
		clean := filepath.Clean(p)
		key := ""
		if baseDir != "" {
			if rel, err := filepath.Rel(filepath.Clean(baseDir), clean); err == nil &&
				rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				key = NormalizeModulePath(rel)
			}
		}
		if key == "" {
			if !filepath.IsAbs(clean) && baseDir != "" {
				clean = filepath.Join(baseDir, clean)
			}
			key = ModuleKeyForPath(baseDir, clean)
		}
		if key == "" || key == "." {
			key = filepath.Base(clean)
		}
		if _, dup := absByKey[key]; dup {
			continue
		}
		absByKey[key] = clean
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, p := range keys {
		if !IsJSSourceFile(p) {
			continue
		}
		if info, err := os.Stat(absByKey[p]); err != nil || info.IsDir() || info.Size() > int64(maxFileBytes) {
			continue
		}
		idx.indexFile(p, absByKey[p], maxFileBytes)
	}
	idx.IndexFileKeys(sortedFileKeys(idx.Files))
	idx.resolveReexports()
	idx.resolveWrapperTemplates()
	idx.resolveChainedWrappers()
	return idx
}

func sortedFileKeys(m map[string]*fileIndex) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func (fi *fileIndex) resolveKey() string {
	if fi == nil {
		return ""
	}
	if fi.Key != "" {
		return fi.Key
	}
	return fi.Path
}

// allUnits returns fileIndexes for both top-level files and inline Webpack
// modules, deterministically ordered by their keys.
func (idx *CrossFileIndex) allUnits() []*fileIndex {
	keys := make([]string, 0, len(idx.Files)+len(idx.Modules))
	for k := range idx.Files {
		keys = append(keys, k)
	}
	for k := range idx.Modules {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]*fileIndex, 0, len(keys))
	for _, k := range keys {
		if fi := idx.fileFor(k); fi != nil {
			out = append(out, fi)
		}
	}
	return out
}

// IndexFileKeys populates the numeric module ID and basename lookup tables.
// It is called automatically by BuildCrossFileIndex.
func (idx *CrossFileIndex) IndexFileKeys(keys []string) {
	for _, key := range keys {
		base := path.Base(key)
		idx.ByBase[base] = append(idx.ByBase[base], key)
		if m := webpackModuleIDRe.FindStringSubmatch(base); m != nil {
			// First match wins for deterministic module IDs.
			if _, exists := idx.ByModuleID[m[1]]; !exists {
				idx.ByModuleID[m[1]] = key
			}
		}
	}
}

func (idx *CrossFileIndex) indexFile(key, absPath string, maxFileBytes int) {
	data, err := os.ReadFile(absPath)
	if err != nil || len(data) == 0 || len(data) > maxFileBytes {
		return
	}
	if IsBinaryContent(data) {
		return
	}
	fi := &fileIndex{
		Key:      key,
		Path:     key,
		Consts:   make(map[string]string),
		Wrappers: make(map[string]*WrapperSpec),
		Imports:  make(map[string]importBinding),
	}
	idx.Files[key] = fi
	idx.Order = append(idx.Order, key)
	idx.parseFileInto(fi, data)
}

func (idx *CrossFileIndex) parseFileInto(fi *fileIndex, data []byte) {
	func() {
		defer func() { _ = recover() }()
		tree, err := sitter.NewParser(jsLang).Parse(data)
		if err != nil || tree == nil {
			return
		}
		defer tree.Release()
		root := tree.RootNode()
		if root == nil {
			return
		}
		lines := newLineIndex(string(data))
		idx.extractFile(fi, root, data, lines)
	}()
}

type localDef struct {
	kind      string // "func", "object", "string", "class", "client", "other"
	funcNode  *sitter.Node
	objNode   *sitter.Node
	classNode *sitter.Node
	strVal    string
	constVal  string
	rawValue  *sitter.Node
	line      int
}

func (idx *CrossFileIndex) extractFile(fi *fileIndex, root *sitter.Node, src []byte, lines lineIndex) {
	fi.Imports = extractImportBindings(root, src)

	locals := collectLocalDefs(root, src, lines)
	localConsts := collectLocalConsts(root, src).Values
	fileConsts := make(map[string]string, len(localConsts)+len(locals))
	for k, v := range localConsts {
		fileConsts[k] = v
	}
	for name, d := range locals {
		if d.kind == "string" {
			fileConsts[name] = d.strVal
		}
	}
	env := collectHTTPEnv(root, src, localConsts)
	fi.ConsumedSpans = append(fi.ConsumedSpans, env.BaseSpans...)

	// Process explicit export statements.
	for _, ch := range rootNamedChildren(root) {
		if jsType(ch) != "export_statement" {
			continue
		}
		idx.processExportStatement(fi, ch, locals, fileConsts, src, &env, lines)
	}
	// CommonJS exports.
	idx.processCJSExports(fi, root, locals, fileConsts, src, &env, lines)
	// Inline Webpack/Next.js chunk modules (non-Wakaru bundles).
	idx.indexWebpackModules(fi, root, src, lines)
}

// indexWebpackModules indexes inline Webpack/Next.js module factories
// (non-Wakaru bundles) without retaining their syntax trees. Each module is
// stored under key "file#moduleID" and registered by numeric ID.
func (idx *CrossFileIndex) indexWebpackModules(fi *fileIndex, root *sitter.Node, src []byte, lines lineIndex) {
	scopes := collectWebpackModuleScopes(root, src, lines, fi.Path)
	for _, sc := range scopes {
		key := fi.Path + "#" + sc.ID
		mi := &fileIndex{
			Key:      key,
			Path:     fi.Path,
			BaseFile: fi.Path,
			ModuleID: sc.ID,
			Consts:   make(map[string]string),
			Wrappers: make(map[string]*WrapperSpec),
			Imports:  sc.Imports,
		}
		fileConsts := make(map[string]string, len(sc.Consts)+len(sc.Locals))
		for k, v := range sc.Consts {
			fileConsts[k] = v
		}
		for name, d := range sc.Locals {
			if d.kind == "string" {
				fileConsts[name] = d.strVal
			}
		}
		env := collectHTTPEnv(sc.Func, src, sc.Consts)
		mi.ConsumedSpans = append(mi.ConsumedSpans, env.BaseSpans...)

		for _, exp := range sc.Exports {
			if exp.Local != "" {
				if def, ok := sc.Locals[exp.Local]; ok {
					idx.exportLocalDef(mi, exp.Name, def, sc.Locals, fileConsts, src, &env, lines, def.line)
					continue
				}
				if v, ok := sc.Consts[exp.Local]; ok {
					mi.Consts[exp.Name] = v
					continue
				}
				// Local imported symbol re-exported from another module.
				if b, ok := sc.Imports[exp.Local]; ok && !b.Namespace {
					mi.Reexports = append(mi.Reexports, reexportSpec{
						Local:    b.Export,
						Exported: exp.Name,
						Source:   b.Raw,
						Line:     nodeLine(lines, sc.Func),
					})
				}
				continue
			}
			if exp.Value != nil {
				idx.exportValueNode(mi, exp.Name, exp.Value, sc.Locals, fileConsts, src, &env, lines, nodeLine(lines, exp.Value))
			}
		}
		for _, w := range mi.Wrappers {
			if w != nil && w.ExportName != "" && !strings.HasPrefix(w.ExportName, sc.ID+".") {
				w.ExportName = sc.ID + "." + w.ExportName
			}
		}
		for i := range mi.Indirect {
			if mi.Indirect[i].ExportName != "" && !strings.HasPrefix(mi.Indirect[i].ExportName, sc.ID+".") {
				mi.Indirect[i].ExportName = sc.ID + "." + mi.Indirect[i].ExportName
			}
		}

		// Index module-level assignments onto the exports object that were not
		// captured as variable definitions (e.g. exports.A = (u, d) => ...).
		if len(mi.Wrappers) > 0 || len(mi.Consts) > 0 || len(mi.Indirect) > 0 ||
			len(mi.ChainHints) > 0 || len(mi.Reexports) > 0 {
			idx.Modules[key] = mi
			fi.ModuleKeys = append(fi.ModuleKeys, key)
			idx.ByWebpackID[sc.ID] = append(idx.ByWebpackID[sc.ID], key)
		}
	}
}

func rootNamedChildren(n *sitter.Node) []*sitter.Node {
	if n == nil {
		return nil
	}
	var out []*sitter.Node
	for i := 0; i < n.NamedChildCount(); i++ {
		c := n.NamedChild(i)
		if c == nil || jsType(c) == "comment" {
			continue
		}
		out = append(out, c)
	}
	return out
}

func collectLocalDefs(root *sitter.Node, src []byte, lines lineIndex) map[string]localDef {
	out := make(map[string]localDef)
	consts := collectLocalConsts(root, src)
	var processDecl func(*sitter.Node)
	processDecl = func(n *sitter.Node) {
		if n == nil {
			return
		}
		switch jsType(n) {
		case "export_statement":
			processDecl(jsChild(n, "declaration"))
			return
		case "variable_declarator":
			name := jsChild(n, "name")
			value := jsChild(n, "value")
			if name == nil || value == nil || jsType(name) != "identifier" {
				return
			}
			local := strings.TrimSpace(jsText(name, src))
			if local == "" {
				return
			}
			switch jsType(value) {
			case "arrow_function", "function_expression", "generator_function":
				out[local] = localDef{kind: "func", funcNode: value, rawValue: value, line: nodeLine(lines, n)}
			case "object":
				out[local] = localDef{kind: "object", objNode: value, rawValue: value, line: nodeLine(lines, n)}
			case "class":
				out[local] = localDef{kind: "class", classNode: value, rawValue: value, line: nodeLine(lines, n)}
			case "call_expression":
				cn := jsCallName(value, src)
				switch {
				case strings.HasSuffix(cn, "createContext"):
					out[local] = localDef{kind: "context", rawValue: value, line: nodeLine(lines, n)}
				case strings.HasSuffix(cn, "axios.create"), strings.HasSuffix(cn, "ky.create"),
					strings.HasSuffix(cn, "ofetch.create"), strings.HasSuffix(cn, "$fetch.create"):
					out[local] = localDef{kind: "client", rawValue: value, line: nodeLine(lines, n)}
				default:
					if v, ok := consts.Values[local]; ok {
						out[local] = localDef{kind: "string", strVal: v, rawValue: value, line: nodeLine(lines, n)}
					} else {
						out[local] = localDef{kind: "other", rawValue: value, line: nodeLine(lines, n)}
					}
				}
			case "string", "template_string", "binary_expression":
				if v, ok := consts.Values[local]; ok {
					out[local] = localDef{kind: "string", strVal: v, rawValue: value, line: nodeLine(lines, n)}
				} else if v, ok := jsDecodedString(value, src); ok {
					out[local] = localDef{kind: "string", strVal: v, rawValue: value, line: nodeLine(lines, n)}
				} else {
					out[local] = localDef{kind: "other", rawValue: value, line: nodeLine(lines, n)}
				}
			default:
				if v, ok := consts.Values[local]; ok {
					out[local] = localDef{kind: "string", strVal: v, rawValue: value, line: nodeLine(lines, n)}
				} else {
					out[local] = localDef{kind: "other", rawValue: value, line: nodeLine(lines, n)}
				}
			}
			return
		case "function_declaration", "generator_function_declaration":
			name := jsChild(n, "name")
			if name == nil || jsType(name) != "identifier" {
				return
			}
			local := strings.TrimSpace(jsText(name, src))
			out[local] = localDef{kind: "func", funcNode: n, rawValue: n, line: nodeLine(lines, n)}
			return
		case "class_declaration":
			name := jsChild(n, "name")
			if name == nil || jsType(name) != "identifier" {
				return
			}
			local := strings.TrimSpace(jsText(name, src))
			out[local] = localDef{kind: "class", classNode: n, rawValue: n, line: nodeLine(lines, n)}
			return
		case "lexical_declaration", "variable_declaration":
			for _, d := range jsNamedChildren(n) {
				if jsType(d) == "variable_declarator" {
					processDecl(d)
				}
			}
			return
		}
	}
	for _, ch := range rootNamedChildren(root) {
		switch jsType(ch) {
		case "lexical_declaration", "variable_declaration", "function_declaration",
			"generator_function_declaration", "class_declaration", "export_statement":
			processDecl(ch)
		}
	}
	return out
}

func (idx *CrossFileIndex) processExportStatement(fi *fileIndex, stmt *sitter.Node, locals map[string]localDef, fileConsts map[string]string, src []byte, env *httpClientEnv, lines lineIndex) {
	// export ... from "./module-Y.js"
	if srcNode := jsChild(stmt, "source"); srcNode != nil {
		source, ok := jsDecodedString(srcNode, src)
		if !ok {
			return
		}
		if clause := findChildType(stmt, "export_clause"); clause != nil {
			for _, sp := range jsNamedChildren(clause) {
				if jsType(sp) != "export_specifier" {
					continue
				}
				localName := strings.TrimSpace(jsText(jsChild(sp, "name"), src))
				exported := ""
				if alias := jsChild(sp, "alias"); alias != nil {
					exported = strings.TrimSpace(jsText(alias, src))
				}
				if exported == "" {
					exported = localName
				}
				if localName != "" && exported != "" {
					fi.Reexports = append(fi.Reexports, reexportSpec{
						Local:    localName,
						Exported: exported,
						Source:   source,
						Line:     nodeLine(lines, sp),
					})
				}
			}
		}
		return
	}

	// export { local as NAME } / export { local }
	if clause := findChildType(stmt, "export_clause"); clause != nil {
		for _, sp := range jsNamedChildren(clause) {
			if jsType(sp) != "export_specifier" {
				continue
			}
			localName := strings.TrimSpace(jsText(jsChild(sp, "name"), src))
			exported := ""
			if alias := jsChild(sp, "alias"); alias != nil {
				exported = strings.TrimSpace(jsText(alias, src))
			}
			if exported == "" {
				exported = localName
			}
			if localName == "" || exported == "" {
				continue
			}
			if def, ok := locals[localName]; ok {
				idx.exportLocalDef(fi, exported, def, locals, fileConsts, src, env, lines, nodeLine(lines, sp))
			} else if v, ok := fi.Consts[localName]; ok {
				fi.Consts[exported] = v
			}
		}
		return
	}

	// export default ...
	if hasDefaultExportKeyword(stmt, src) {
		val := jsChild(stmt, "value")
		if val == nil {
			val = jsChild(stmt, "declaration")
		}
		if val == nil {
			return
		}
		idx.exportValueNode(fi, "default", val, locals, fileConsts, src, env, lines, nodeLine(lines, stmt))
		return
	}

	// export declaration
	decl := jsChild(stmt, "declaration")
	if decl == nil {
		return
	}
	switch jsType(decl) {
	case "lexical_declaration", "variable_declaration":
		for _, d := range jsNamedChildren(decl) {
			if jsType(d) != "variable_declarator" {
				continue
			}
			name := jsChild(d, "name")
			value := jsChild(d, "value")
			if name == nil || value == nil || jsType(name) != "identifier" {
				continue
			}
			exportName := strings.TrimSpace(jsText(name, src))
			idx.exportValueNode(fi, exportName, value, locals, fileConsts, src, env, lines, nodeLine(lines, d))
		}
	case "function_declaration", "generator_function_declaration":
		name := jsChild(decl, "name")
		if name == nil {
			return
		}
		idx.exportFunctionNode(fi, strings.TrimSpace(jsText(name, src)), decl, fileConsts, src, env, lines)
	case "class_declaration", "class":
		name := jsChild(decl, "name")
		if name == nil {
			return
		}
		idx.exportClassNode(fi, strings.TrimSpace(jsText(name, src)), decl, fileConsts, src, env, lines)
	}
}

func hasDefaultExportKeyword(stmt *sitter.Node, src []byte) bool {
	for i := 0; i < stmt.ChildCount(); i++ {
		ch := stmt.Child(i)
		if ch != nil && jsType(ch) == "default" {
			return true
		}
	}
	// Fallback: textual check for the default keyword after export.
	t := strings.Fields(jsText(stmt, src))
	return len(t) >= 2 && t[0] == "export" && t[1] == "default"
}

func findChildType(n *sitter.Node, typ string) *sitter.Node {
	if n == nil {
		return nil
	}
	for i := 0; i < n.NamedChildCount(); i++ {
		ch := n.NamedChild(i)
		if jsType(ch) == typ {
			return ch
		}
	}
	return nil
}

func (idx *CrossFileIndex) exportLocalDef(fi *fileIndex, exportName string, def localDef, locals map[string]localDef, fileConsts map[string]string, src []byte, env *httpClientEnv, lines lineIndex, line int) {
	switch def.kind {
	case "func":
		idx.exportFunctionNode(fi, exportName, def.funcNode, fileConsts, src, env, lines)
	case "class":
		idx.exportClassNode(fi, exportName, def.classNode, fileConsts, src, env, lines)
	case "object":
		idx.exportObjectNode(fi, exportName, def.objNode, locals, fileConsts, src, env, lines)
	case "context":
		if def.rawValue != nil {
			fi.Indirect = append(fi.Indirect, IndirectWrapperHit{
				File:       fi.Path,
				ExportName: exportName,
				Kind:       "react_context_hook",
				Line:       nodeLine(lines, def.rawValue),
				Context:    boundedSnippet(src, int(def.rawValue.StartByte()), int(def.rawValue.EndByte()), 160),
			})
		}
	case "string":
		if def.strVal != "" {
			fi.Consts[exportName] = def.strVal
		}
		if def.rawValue != nil {
			fi.ConsumedSpans = append(fi.ConsumedSpans, byteSpan{Start: int(def.rawValue.StartByte()), End: int(def.rawValue.EndByte())})
		}
		// Exported context object held in a string? no-op.
	default:
		_ = line
	}
}

func (idx *CrossFileIndex) exportValueNode(fi *fileIndex, exportName string, value *sitter.Node, locals map[string]localDef, fileConsts map[string]string, src []byte, env *httpClientEnv, lines lineIndex, line int) {
	if value == nil {
		return
	}
	switch jsType(value) {
	case "arrow_function", "function_expression", "function_declaration",
		"generator_function", "generator_function_declaration":
		idx.exportFunctionNode(fi, exportName, value, fileConsts, src, env, lines)
	case "class", "class_declaration":
		idx.exportClassNode(fi, exportName, value, fileConsts, src, env, lines)
	case "object":
		idx.exportObjectNode(fi, exportName, value, locals, fileConsts, src, env, lines)
	case "string", "template_string", "binary_expression":
		if v, ok := jsDecodedString(value, src); ok {
			if v != "" {
				fi.Consts[exportName] = v
				fi.ConsumedSpans = append(fi.ConsumedSpans, byteSpan{Start: int(value.StartByte()), End: int(value.EndByte())})
			}
			return
		}
		val := evalStringExpr(value, src, jsExprResolvers{
			Ident:  func(name string) (string, bool) { v, ok := fileConsts[name]; return v, ok },
			Member: func(path string) (string, bool) { v, ok := fi.Consts[path]; return v, ok },
		})
		if val != "" && !strings.Contains(val, "${") {
			fi.Consts[exportName] = val
			fi.ConsumedSpans = append(fi.ConsumedSpans, byteSpan{Start: int(value.StartByte()), End: int(value.EndByte())})
		}
	case "identifier":
		name := strings.TrimSpace(jsText(value, src))
		if def, ok := locals[name]; ok {
			idx.exportLocalDef(fi, exportName, def, locals, fileConsts, src, env, lines, line)
			return
		}
		if v, ok := fi.Consts[name]; ok {
			fi.Consts[exportName] = v
			return
		}
		// Re-export of an import binding via default export.
		if b, ok := fi.Imports[name]; ok && !b.Namespace {
			fi.Reexports = append(fi.Reexports, reexportSpec{Local: b.Export, Exported: exportName, Source: b.Raw, Line: line})
		}
	case "call_expression":
		if isCreateContextCall(value, src) {
			fi.Indirect = append(fi.Indirect, IndirectWrapperHit{
				File:       fi.Path,
				ExportName: exportName,
				Kind:       "react_context_hook",
				Line:       nodeLine(lines, value),
				Context:    boundedSnippet(src, int(value.StartByte()), int(value.EndByte()), 160),
			})
			return
		}
		// Exported require/import expression: nothing static to index here.
	case "member_expression":
		if path, ok := jsMemberPath(value, src); ok {
			if v, ok := fi.Consts[path]; ok {
				fi.Consts[exportName] = v
			}
		}
	}
}

func (idx *CrossFileIndex) exportFunctionNode(fi *fileIndex, exportName string, fn *sitter.Node, fileConsts map[string]string, src []byte, env *httpClientEnv, lines lineIndex) {
	if fn == nil || exportName == "" {
		return
	}
	spec := detectWrapperInFunction(fn, exportName, fi.Path, src, env, fileConsts, lines)
	if spec != nil {
		fi.Wrappers[exportName] = spec
	}
	if hit := detectIndirectForExport(exportName, fn, src, fi.Path, lines, spec != nil); hit != nil {
		fi.Indirect = append(fi.Indirect, *hit)
	}
	if spec == nil {
		// Could be a wrapper that calls another imported wrapper: save a hint.
		if hint := detectWrapperChainHint(fn, exportName, fi.Path, src, env, fileConsts, fi.Imports, lines); hint != nil {
			fi.ChainHints = append(fi.ChainHints, hint)
		}
	}
}

func (idx *CrossFileIndex) exportObjectNode(fi *fileIndex, exportName string, obj *sitter.Node, locals map[string]localDef, fileConsts map[string]string, src []byte, env *httpClientEnv, lines lineIndex) {
	if obj == nil {
		return
	}
	for _, prop := range jsObjectProperties(obj, src) {
		if prop.Spread || prop.Key == "" {
			continue
		}
		name := exportName + "." + prop.Key
		val := prop.Value
		if prop.Method != nil {
			val = prop.Method
		}
		if val == nil {
			continue
		}
		switch jsType(val) {
		case "arrow_function", "function_expression", "method_definition", "function_declaration":
			spec := detectWrapperInFunction(val, name, fi.Path, src, env, fileConsts, lines)
			if spec != nil {
				fi.Wrappers[name] = spec
			}
			if hit := detectIndirectForExport(name, val, src, fi.Path, lines, spec != nil); hit != nil {
				fi.Indirect = append(fi.Indirect, *hit)
			}
			if spec == nil {
				if hint := detectWrapperChainHint(val, name, fi.Path, src, env, fileConsts, fi.Imports, lines); hint != nil {
					fi.ChainHints = append(fi.ChainHints, hint)
				}
			}
		case "object":
			idx.exportObjectNode(fi, name, val, locals, fileConsts, src, env, lines)
		case "string", "template_string", "binary_expression":
			if v, ok := jsDecodedString(val, src); ok && v != "" {
				fi.Consts[name] = v
				fi.ConsumedSpans = append(fi.ConsumedSpans, byteSpan{Start: int(val.StartByte()), End: int(val.EndByte())})
			} else if v := evalStringExpr(val, src, jsExprResolvers{
				Ident:  func(n string) (string, bool) { v, ok := fileConsts[n]; return v, ok },
				Member: func(p string) (string, bool) { v, ok := fileConsts[p]; return v, ok },
			}); v != "" && !strings.Contains(v, "${") {
				fi.Consts[name] = v
				fi.ConsumedSpans = append(fi.ConsumedSpans, byteSpan{Start: int(val.StartByte()), End: int(val.EndByte())})
			}
		case "identifier", "shorthand_property_identifier":
			localName := strings.TrimSpace(jsText(val, src))
			if locals != nil {
				if def, ok := locals[localName]; ok {
					idx.exportLocalDef(fi, name, def, locals, fileConsts, src, env, lines, nodeLine(lines, val))
					continue
				}
			}
			if v, ok := fileConsts[localName]; ok {
				fi.Consts[name] = v
			} else if v, ok := fi.Consts[localName]; ok {
				fi.Consts[name] = v
			}
		}
	}
}

func (idx *CrossFileIndex) exportClassNode(fi *fileIndex, exportName string, cls *sitter.Node, fileConsts map[string]string, src []byte, env *httpClientEnv, lines lineIndex) {
	if cls == nil {
		return
	}
	body := jsChild(cls, "body")
	if body == nil {
		return
	}
	for _, m := range rootNamedChildren(body) {
		if jsType(m) != "method_definition" {
			continue
		}
		nameNode := jsChild(m, "name")
		if nameNode == nil {
			continue
		}
		method := jsPropertyKey(nameNode, src)
		if method == "" || method == "constructor" {
			continue
		}
		fullName := exportName + "." + method
		spec := detectWrapperInFunction(m, fullName, fi.Path, src, env, fileConsts, lines)
		if spec != nil {
			fi.Wrappers[fullName] = spec
		}
		if hit := detectIndirectForExport(fullName, m, src, fi.Path, lines, spec != nil); hit != nil {
			fi.Indirect = append(fi.Indirect, *hit)
		}
	}
}

// processCJSExports indexes module.exports = {...} and exports.foo = ...
func (idx *CrossFileIndex) processCJSExports(fi *fileIndex, root *sitter.Node, locals map[string]localDef, fileConsts map[string]string, src []byte, env *httpClientEnv, lines lineIndex) {
	for _, ch := range rootNamedChildren(root) {
		if jsType(ch) != "expression_statement" {
			continue
		}
		expr := ch.NamedChild(0)
		if expr == nil || jsType(expr) != "assignment_expression" {
			continue
		}
		left := jsChild(expr, "left")
		right := jsChild(expr, "right")
		if left == nil || right == nil {
			continue
		}
		lp, ok := jsMemberPath(left, src)
		if !ok {
			continue
		}
		switch {
		case lp == "module.exports":
			switch jsType(right) {
			case "object":
				idx.exportObjectNode(fi, "default", right, locals, fileConsts, src, env, lines)
				// Also register property names directly for require() namespace
				// and destructured access.
				for _, prop := range jsObjectProperties(right, src) {
					if prop.Spread || prop.Key == "" {
						continue
					}
					if w, ok := fi.Wrappers["default."+prop.Key]; ok && fi.Wrappers[prop.Key] == nil {
						cp := *w
						cp.ExportName = prop.Key
						fi.Wrappers[prop.Key] = &cp
					}
					if v, ok := fi.Consts["default."+prop.Key]; ok {
						if _, exists := fi.Consts[prop.Key]; !exists {
							fi.Consts[prop.Key] = v
						}
					}
				}
			case "identifier":
				name := strings.TrimSpace(jsText(right, src))
				if def, ok := locals[name]; ok {
					idx.exportLocalDef(fi, "default", def, locals, fileConsts, src, env, lines, nodeLine(lines, ch))
				}
			case "arrow_function", "function_expression", "function_declaration":
				idx.exportFunctionNode(fi, "default", right, fileConsts, src, env, lines)
			}
		case strings.HasPrefix(lp, "exports.") || strings.HasPrefix(lp, "module.exports."):
			key := lp[strings.LastIndex(lp, ".")+1:]
			if key == "" {
				continue
			}
			idx.exportValueNode(fi, key, right, locals, fileConsts, src, env, lines, nodeLine(lines, ch))
		}
	}
}

// resolveReexports performs one pass resolving export { X } from "./module-Y.js".
func (idx *CrossFileIndex) resolveReexports() {
	for _, fi := range idx.allUnits() {
		key := fi.resolveKey()
		for _, re := range fi.Reexports {
			targetKey, ok := idx.resolveModuleRef(key, re.Source)
			if !ok {
				continue
			}
			target := idx.fileFor(targetKey)
			if target == nil {
				continue
			}
			if v, ok := target.Consts[re.Local]; ok {
				if _, exists := fi.Consts[re.Exported]; !exists {
					fi.Consts[re.Exported] = v
				}
				continue
			}
			if w, ok := target.Wrappers[re.Local]; ok {
				if _, exists := fi.Wrappers[re.Exported]; !exists {
					cp := *w
					cp.File = fi.Path
					cp.ExportName = re.Exported
					cp.Line = re.Line
					fi.Wrappers[re.Exported] = &cp
				}
				continue
			}
			if v, ok := target.Consts["default."+re.Local]; ok {
				if _, exists := fi.Consts[re.Exported]; !exists {
					fi.Consts[re.Exported] = v
				}
				continue
			}
			if w, ok := target.Wrappers["default."+re.Local]; ok {
				if _, exists := fi.Wrappers[re.Exported]; !exists {
					cp := *w
					cp.File = fi.Path
					cp.ExportName = re.Exported
					cp.Line = re.Line
					fi.Wrappers[re.Exported] = &cp
				}
			}
		}
	}
}

// resolveChainedWrappers performs the single post-pass sweep for exported
// functions that call an imported exported wrapper, forwarding their own
// parameters as the URL.
func (idx *CrossFileIndex) resolveChainedWrappers() {
	for _, fi := range idx.allUnits() {
		if len(fi.ChainHints) == 0 {
			continue
		}
		hints := append([]*wrapperChainHint(nil), fi.ChainHints...)
		for _, hint := range hints {
			if hint == nil {
				continue
			}
			targetSpec, targetFile := idx.lookupImportedWrapper(fi, hint)
			if targetSpec == nil {
				continue
			}
			spec := deriveChainedWrapperSpec(idx, targetFile, targetSpec, hint)
			if spec == nil {
				continue
			}
			if fi.ModuleID != "" {
				spec.ExportName = fi.ModuleID + "." + hint.ExportName
			}
			if _, exists := fi.Wrappers[hint.ExportName]; !exists {
				fi.Wrappers[hint.ExportName] = spec
				// Remove the now-superseded hint.
				for i, h := range fi.ChainHints {
					if h == hint {
						fi.ChainHints = append(fi.ChainHints[:i], fi.ChainHints[i+1:]...)
						break
					}
				}
			}
		}
	}
}

// resolveWrapperTemplates replaces ${IMPORTED_CONST} placeholders in wrapper
// base URLs and URL suffixes using the defining file's imports and the
// already-indexed exported constants (1 hop).
func (idx *CrossFileIndex) resolveWrapperTemplates() {
	placeholderRe := regexp.MustCompile(`\$\{([^}]+)\}`)
	for _, fi := range idx.allUnits() {
		key := fi.Key
		if key == "" {
			key = fi.Path
		}
		if len(fi.Wrappers) == 0 {
			continue
		}
		resolve := func(s string) string {
			if !strings.Contains(s, "${") {
				return s
			}
			lookup := func(expr string) (string, bool) {
				expr = strings.TrimSpace(expr)
				if expr == "" {
					return "", false
				}
				root, rest := splitFirstDot(expr)
				b, ok := fi.Imports[root]
				if !ok {
					return "", false
				}
				targetKey, ok := idx.resolveModuleRef(key, b.Raw)
				if !ok {
					return "", false
				}
				switch {
				case rest == "":
					if b.Namespace {
						return "", false
					}
					if b.Export == "default" {
						return idx.lookupConst(targetKey, "default")
					}
					return idx.lookupConst(targetKey, b.Export)
				case b.Namespace:
					if v, ok := idx.lookupConst(targetKey, rest); ok {
						return v, true
					}
					return idx.lookupConst(targetKey, "default."+rest)
				case b.Export == "default":
					if v, ok := idx.lookupConst(targetKey, "default."+rest); ok {
						return v, true
					}
					return idx.lookupConst(targetKey, rest)
				default:
					if v, ok := idx.lookupConst(targetKey, b.Export+"."+rest); ok {
						return v, true
					}
					return idx.lookupConst(targetKey, rest)
				}
			}
			return placeholderRe.ReplaceAllStringFunc(s, func(m string) string {
				inner := m[2 : len(m)-1]
				if v, ok := lookup(inner); ok {
					return v
				}
				return m
			})
		}
		for _, w := range fi.Wrappers {
			w.BaseURL = resolve(w.BaseURL)
			w.URLSuffix = resolve(w.URLSuffix)
		}
	}
}

func (idx *CrossFileIndex) lookupImportedWrapper(fi *fileIndex, hint *wrapperChainHint) (*WrapperSpec, string) {
	var raw, exportName string
	if hint.calleeIsMember() {
		b, ok := fi.Imports[hint.CalleeObject]
		if !ok {
			return nil, ""
		}
		raw = b.Raw
		if b.Namespace {
			if b.Export == "default" {
				exportName = "default." + hint.CalleeProp
			} else {
				exportName = hint.CalleeProp
			}
		} else {
			exportName = b.Export + "." + hint.CalleeProp
		}
	} else {
		b, ok := fi.Imports[hint.CalleeLocal]
		if !ok {
			return nil, ""
		}
		raw = b.Raw
		if b.Namespace {
			exportName = "default"
		} else {
			exportName = b.Export
		}
	}
	baseKey := fi.resolveKey()
	if fi.BaseFile != "" {
		baseKey = fi.BaseFile + "#" + fi.ModuleID
	}
	targetKey, ok := idx.resolveModuleRef(baseKey, raw)
	if !ok {
		return nil, ""
	}
	spec := idx.lookupWrapper(targetKey, exportName)
	return spec, targetKey
}

// deriveChainedWrapperSpec maps a caller wrapper's parameters through the
// target wrapper's slots.
func deriveChainedWrapperSpec(idx *CrossFileIndex, targetFile string, target *WrapperSpec, hint *wrapperChainHint) *WrapperSpec {
	if target == nil || hint == nil {
		return nil
	}
	none := wrapperSlot{Kind: slotNone, Index: -1}
	deriveSlot := func(targetSlot wrapperSlot) (wrapperSlot, bool) {
		if !targetSlot.valid() {
			return none, false
		}
		cv := chainValueAtSlot(hint.Args, targetSlot)
		if cv.Slot.valid() {
			return cv.Slot, true
		}
		if cv.HasLit {
			return none, false
		}
		for _, p := range cv.Props {
			if p.Slot.valid() {
				return none, false
			}
		}
		return none, false
	}

	urlSlot, ok := deriveSlot(target.URLSlot)
	if !ok || !urlSlot.valid() {
		return nil
	}

	spec := &WrapperSpec{
		File:                 hint.File,
		ExportName:           hint.ExportName,
		BaseURL:              target.BaseURL,
		URLSuffix:            target.URLSuffix,
		Line:                 hint.Line,
		Sink:                 target.Sink,
		ParamStyle:           "positional",
		URLSlot:              urlSlot,
		MethodSlot:           none,
		BodySlot:             none,
		QuerySlot:            none,
		MethodConfigArgIndex: -1,
		BodyConfigArgIndex:   -1,
		QueryConfigArgIndex:  -1,
		MethodParamIndex:     -1,
		BodyParamIndex:       -1,
		URLParamIndex:        -1,
	}

	// Method: fixed target method, call-site literal override, or dynamic.
	if target.Method == "DYNAMIC" {
		cv := chainValueAtSlot(hint.Args, target.MethodSlot)
		switch {
		case cv.HasLit:
			if m := normalizeMethod(cv.Literal); m != "" {
				spec.Method = m
			}
		case cv.Slot.valid():
			spec.Method = "DYNAMIC"
			spec.MethodSlot = cv.Slot
			spec.DefaultMethod = target.DefaultMethod
		}
		if spec.Method == "" {
			if target.DefaultMethod != "" {
				spec.Method = target.DefaultMethod
			} else {
				spec.Method = "GET"
			}
		}
	} else if target.Method != "" {
		spec.Method = target.Method
	} else {
		spec.Method = "GET"
	}

	if target.BodySlot.valid() {
		if slot, ok := deriveSlot(target.BodySlot); ok && slot.valid() {
			spec.BodySlot = slot
		}
	}
	if target.QuerySlot.valid() {
		if slot, ok := deriveSlot(target.QuerySlot); ok && slot.valid() {
			spec.QuerySlot = slot
		}
	}
	if spec.Method == "DYNAMIC" && spec.DefaultMethod == "" {
		spec.DefaultMethod = target.DefaultMethod
	}

	// Carry over outgoing config layout only when the slot shapes match.
	if target.MethodSlot.valid() && spec.MethodSlot.Kind == target.MethodSlot.Kind {
		spec.MethodConfigArgIndex = target.MethodConfigArgIndex
		spec.MethodConfigKey = target.MethodConfigKey
	}
	if target.BodySlot.valid() && spec.BodySlot.Kind == target.BodySlot.Kind {
		spec.BodyConfigArgIndex = target.BodyConfigArgIndex
		spec.BodyConfigKey = target.BodyConfigKey
	}
	if target.QuerySlot.valid() && spec.QuerySlot.Kind == target.QuerySlot.Kind {
		spec.QueryConfigArgIndex = target.QueryConfigArgIndex
		spec.QueryConfigKey = target.QueryConfigKey
	}
	spec.ParamStyle = "positional"
	if spec.URLSlot.Kind == slotOpt {
		spec.ParamStyle = "options_object"
	}
	fillPublicFields(spec)
	return spec
}

// ---------------------------------------------------------------------------
// Import parsing
// ---------------------------------------------------------------------------

// extractImportBindings parses ESM import declarations and CommonJS require
// calls into a local-name -> binding map. Relative specifiers are resolved
// later against the index.
func extractImportBindings(root *sitter.Node, src []byte) map[string]importBinding {
	out := make(map[string]importBinding)
	if root == nil {
		return out
	}
	// ESM imports.
	for _, ch := range rootNamedChildren(root) {
		if jsType(ch) != "import_statement" {
			continue
		}
		srcNode := jsChild(ch, "source")
		if srcNode == nil {
			continue
		}
		raw, ok := jsDecodedString(srcNode, src)
		if !ok {
			continue
		}
		clause := findChildType(ch, "import_clause")
		if clause == nil {
			continue
		}
		for _, c := range jsNamedChildren(clause) {
			switch jsType(c) {
			case "namespace_import":
				id := findChildType(c, "identifier")
				if id != nil {
					out[strings.TrimSpace(jsText(id, src))] = importBinding{
						Raw: raw, Export: "*", Namespace: true,
					}
				}
			case "named_imports":
				for _, sp := range jsNamedChildren(c) {
					if jsType(sp) != "import_specifier" {
						continue
					}
					imported := strings.TrimSpace(jsText(jsChild(sp, "name"), src))
					local := imported
					if alias := jsChild(sp, "alias"); alias != nil {
						local = strings.TrimSpace(jsText(alias, src))
					}
					if imported != "" && local != "" {
						out[local] = importBinding{Raw: raw, Export: imported}
					}
				}
			case "identifier":
				out[strings.TrimSpace(jsText(c, src))] = importBinding{Raw: raw, Export: "default"}
			}
		}
	}

	// CommonJS require(...) in variable declarators.
	jsWalk(root, func(n *sitter.Node) bool {
		if jsType(n) != "variable_declarator" {
			return true
		}
		name := jsChild(n, "name")
		value := jsChild(n, "value")
		if name == nil || value == nil {
			return true
		}
		raw, ok := requireSpecifier(value, src)
		if !ok {
			return true
		}
		switch jsType(name) {
		case "identifier":
			out[strings.TrimSpace(jsText(name, src))] = importBinding{
				Raw: raw, Export: "*", Namespace: true,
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

// requireSpecifier recognizes require("...") and Wakaru numeric require(200).
func requireSpecifier(call *sitter.Node, src []byte) (string, bool) {
	if jsType(call) != "call_expression" {
		return "", false
	}
	fn := jsChild(call, "function")
	if fn == nil || strings.TrimSpace(jsText(fn, src)) != "require" {
		return "", false
	}
	args := jsArguments(call)
	if len(args) == 0 {
		return "", false
	}
	arg := args[0]
	if jsType(arg) == "number" {
		return strings.TrimSpace(jsText(arg, src)), true
	}
	if s, ok := jsDecodedString(arg, src); ok && s != "" {
		return s, true
	}
	return "", false
}

// resolveImportTarget resolves a raw module specifier (relative path, numeric
// module ID, or basename) from fromKey to a file key in the index.
func (idx *CrossFileIndex) resolveImportTarget(fromKey, raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	raw = strings.TrimSpace(raw)
	// Wakaru numeric module IDs: require(200) or require("200").
	if isDigits(raw) {
		if k, ok := idx.ByModuleID[raw]; ok {
			return k, true
		}
	}
	// Strip webpack prefixes if present.
	cleanRaw := raw
	if i := strings.Index(cleanRaw, "?"); i >= 0 {
		cleanRaw = cleanRaw[:i]
	}
	if i := strings.Index(cleanRaw, "#"); i >= 0 {
		cleanRaw = cleanRaw[:i]
	}
	if strings.HasPrefix(cleanRaw, "./") || strings.HasPrefix(cleanRaw, "../") {
		baseDir := path.Dir(fromKey)
		if baseDir == "." || baseDir == "/" {
			baseDir = ""
		}
		joined := path.Clean(path.Join(baseDir, cleanRaw))
		if k, ok := idx.lookupFileKey(joined); ok {
			return k, true
		}
		return "", false
	}
	if cleanRaw == "." || cleanRaw == ".." {
		return "", false
	}
	// Direct index key, numeric ID as string, or basename (e.g. module-200.js).
	if k, ok := idx.lookupFileKey(NormalizeModulePath(cleanRaw)); ok {
		return k, true
	}
	if base := path.Base(cleanRaw); base != "" {
		if keys := idx.ByBase[base]; len(keys) == 1 {
			return keys[0], true
		}
		if base != cleanRaw {
			if k, ok := idx.lookupFileKey(NormalizeModulePath(cleanRaw)); ok {
				return k, true
			}
		}
	}
	// Try appending common extensions to a relative-looking bare specifier.
	for _, ext := range []string{".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx", "/index.js", "/index.ts"} {
		if k, ok := idx.lookupFileKey(NormalizeModulePath(cleanRaw + ext)); ok {
			return k, true
		}
	}
	return "", false
}

func (idx *CrossFileIndex) lookupFileKey(key string) (string, bool) {
	if key == "" {
		return "", false
	}
	if _, ok := idx.Modules[key]; ok {
		return key, true
	}
	if i := strings.IndexByte(key, '#'); i > 0 {
		if k, ok := idx.lookupInlineModule(key[:i], key[i+1:]); ok {
			return k, true
		}
	}
	if _, ok := idx.Files[key]; ok {
		return key, true
	}
	for _, ext := range []string{".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"} {
		if _, ok := idx.Files[key+ext]; ok {
			return key + ext, true
		}
	}
	if strings.HasSuffix(key, "/index") || key == "index" {
		return "", false
	}
	if _, ok := idx.Files[key+"/index.js"]; ok {
		return key + "/index.js", true
	}
	if _, ok := idx.Files[key+"/index.ts"]; ok {
		return key + "/index.ts", true
	}
	// Try stripping known extensions if specifier carried one.
	for _, ext := range []string{".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"} {
		if strings.HasSuffix(key, ext) {
			if _, ok := idx.Files[strings.TrimSuffix(key, ext)]; ok {
				return strings.TrimSuffix(key, ext), true
			}
		}
	}
	return "", false
}

// lookupInlineModule resolves a numeric Webpack module ID within (or across)
// indexed files to its inline module key file#moduleID.
func (idx *CrossFileIndex) lookupInlineModule(fileKey, moduleID string) (string, bool) {
	if fileKey != "" {
		key := fileKey + "#" + moduleID
		if _, ok := idx.Modules[key]; ok {
			return key, true
		}
		base := fileKey
		if fi := idx.Files[fileKey]; fi != nil && fi.BaseFile != "" {
			base = fi.BaseFile
		}
		if base != "" {
			key = base + "#" + moduleID
			if _, ok := idx.Modules[key]; ok {
				return key, true
			}
		}
	}
	if keys := idx.ByWebpackID[moduleID]; len(keys) > 0 {
		return keys[0], true
	}
	return "", false
}

// resolveModuleRef resolves a module reference — numeric ID (Wakaru or
// Webpack n(123)), string ID, or path — in the context of fromKey.
func (idx *CrossFileIndex) resolveModuleRef(fromKey, ref string) (string, bool) {
	if ref == "" {
		return "", false
	}
	ref = strings.TrimSpace(ref)
	baseFile := fromKey
	if i := strings.IndexByte(baseFile, '#'); i >= 0 {
		baseFile = baseFile[:i]
	}
	if isDigits(ref) {
		if k, ok := idx.lookupInlineModule(baseFile, ref); ok {
			return k, true
		}
		if k, ok := idx.ByModuleID[ref]; ok {
			return k, true
		}
		return "", false
	}
	// Inline module keys may carry a file#id form.
	if i := strings.IndexByte(ref, '#'); i > 0 {
		if k, ok := idx.lookupInlineModule(baseFile, ref[i+1:]); ok {
			return k, true
		}
	}
	return idx.resolveImportTarget(baseFile, ref)
}

// fileFor returns the fileIndex for either a real file or an inline Webpack
// module key (file#moduleID).
func (idx *CrossFileIndex) fileFor(key string) *fileIndex {
	if idx == nil {
		return nil
	}
	if fi, ok := idx.Files[key]; ok {
		return fi
	}
	return idx.Modules[key]
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// lookupWrapper finds a wrapper by export name with default-object fallbacks.
func (idx *CrossFileIndex) lookupWrapper(fileKey, exportName string) *WrapperSpec {
	fi := idx.fileFor(fileKey)
	if fi == nil {
		return nil
	}
	if w, ok := fi.Wrappers[exportName]; ok {
		return w
	}
	if strings.HasPrefix(exportName, "default.") {
		if w, ok := fi.Wrappers[strings.TrimPrefix(exportName, "default.")]; ok {
			return w
		}
	} else {
		if w, ok := fi.Wrappers["default."+exportName]; ok {
			return w
		}
	}
	return nil
}

// lookupConst finds a constant by export name with default-object fallbacks.
func (idx *CrossFileIndex) lookupConst(fileKey, name string) (string, bool) {
	fi := idx.fileFor(fileKey)
	if fi == nil {
		return "", false
	}
	if v, ok := fi.Consts[name]; ok {
		return v, true
	}
	if strings.HasPrefix(name, "default.") {
		if v, ok := fi.Consts[strings.TrimPrefix(name, "default.")]; ok {
			return v, true
		}
	} else if v, ok := fi.Consts["default."+name]; ok {
		return v, true
	}
	return "", false
}

// DetectedWrappers returns all wrapper summaries for a file, sorted by line
// and export name.
func (idx *CrossFileIndex) DetectedWrappers(fileKey string) []WrapperSummary {
	if idx == nil {
		return nil
	}
	fi := idx.fileFor(fileKey)
	if fi == nil {
		return nil
	}
	out := make([]WrapperSummary, 0, len(fi.Wrappers))
	for _, w := range fi.Wrappers {
		out = append(out, w.Summary())
	}
	for _, mk := range fi.ModuleKeys {
		if mi := idx.Modules[mk]; mi != nil {
			for _, w := range mi.Wrappers {
				out = append(out, w.Summary())
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		return out[i].ExportName < out[j].ExportName
	})
	return out
}

// IndirectWrappers returns indirect hits for a file in deterministic order.
func (idx *CrossFileIndex) IndirectWrappers(fileKey string) []IndirectWrapperHit {
	if idx == nil {
		return nil
	}
	fi := idx.fileFor(fileKey)
	if fi == nil {
		return nil
	}
	out := append([]IndirectWrapperHit(nil), fi.Indirect...)
	for _, mk := range fi.ModuleKeys {
		if mi := idx.Modules[mk]; mi != nil {
			out = append(out, mi.Indirect...)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		return out[i].ExportName < out[j].ExportName
	})
	return out
}

// AllDetectedWrappers flattens all wrapper summaries across the index.
func (idx *CrossFileIndex) AllDetectedWrappers() []WrapperSummary {
	if idx == nil {
		return nil
	}
	var out []WrapperSummary
	for _, key := range sortedFileKeys(idx.Files) {
		out = append(out, idx.DetectedWrappers(key)...)
	}
	return out
}

// AllIndirectWrappers flattens all indirect hits across the index.
func (idx *CrossFileIndex) AllIndirectWrappers() []IndirectWrapperHit {
	if idx == nil {
		return nil
	}
	var out []IndirectWrapperHit
	for _, key := range sortedFileKeys(idx.Files) {
		out = append(out, idx.IndirectWrappers(key)...)
	}
	return out
}
