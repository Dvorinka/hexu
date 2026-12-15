package ciscan

import (
	"bytes"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/dvorinka/hexu/internal/scanner/evidence"
)

const (
	maxReachabilityFiles     = 2000
	maxReachabilityFileBytes = 1 << 20
	maxGovulncheckBytes      = 16 << 20
)

// govulncheck stream objects emitted with `govulncheck -json`.
type govulncheckFinding struct {
	OSV   string `json:"osv"`
	Trace []struct {
		Module   string `json:"module"`
		Package  string `json:"package"`
		Function string `json:"function"`
	} `json:"trace"`
}

// ParseGovulncheckJSON classifies vulnerability ids from govulncheck JSON
// output (a stream of JSON objects, or a single document). A callstack frame
// with a function is reachable evidence; a package-level trace without a
// function is imported; an OSV entry with no finding object is unreachable.
func ParseGovulncheckJSON(data []byte) map[string]string {
	out := map[string]string{}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return out
	}
	type streamObj struct {
		OSV     json.RawMessage    `json:"osv"`
		Finding govulncheckFinding `json:"finding"`
	}
	// Single-object documents first.
	var doc streamObj
	if json.Unmarshal(trimmed, &doc) == nil && (len(doc.OSV) > 0 || doc.Finding.OSV != "") {
		if id := osvID(doc.OSV); id != "" || doc.Finding.OSV != "" {
			classifyGovulncheckObject(id, doc.Finding, out)
			return out
		}
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	for dec.More() {
		var obj streamObj
		if err := dec.Decode(&obj); err != nil {
			break
		}
		classifyGovulncheckObject(osvID(obj.OSV), obj.Finding, out)
	}
	return out
}

func osvID(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var asString string
	if json.Unmarshal(raw, &asString) == nil {
		return asString
	}
	var asObject struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(raw, &asObject) == nil {
		return asObject.ID
	}
	return ""
}

func classifyGovulncheckObject(osv string, f govulncheckFinding, out map[string]string) {
	id := f.OSV
	if id == "" {
		id = osv
	}
	if id == "" {
		return
	}
	if _, ok := out[id]; ok && f.OSV == "" {
		return
	}
	if f.OSV == "" {
		// OSV-only entry: no callgraph finding was emitted for it.
		if _, seen := out[id]; !seen {
			out[id] = evidence.ReachabilityUnreachable
		}
		return
	}
	hasCall := false
	hasTrace := false
	for _, t := range f.Trace {
		hasTrace = true
		if strings.TrimSpace(t.Function) != "" {
			hasCall = true
		}
	}
	switch {
	case hasCall:
		out[id] = evidence.ReachabilityReachable
	case hasTrace:
		out[id] = evidence.ReachabilityImported
	default:
		out[id] = evidence.ReachabilityUnreachable
	}
}

// LoadGovulncheckData reads a bounded govulncheck JSON artifact.
func LoadGovulncheckData(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxGovulncheckBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxGovulncheckBytes {
		return nil, errors.New("govulncheck output exceeds size limit")
	}
	return data, nil
}

var (
	jsImportRe = regexp.MustCompile(`(?:import\s+(?:[^'"]*?\sfrom\s*)?|export\s+[^'"]*?\sfrom\s*|require\s*\(|import\s*\()\s*['"]([^'"]+)['"]`)
	pyImportRe = regexp.MustCompile(`(?m)^[ \t]*(?:from\s+([\w.]+)\s+import\b|import\s+([^\n#;]+))`)
)

type workspaceImports struct {
	goImported     map[string]bool // import paths
	goCalled       map[string]bool // import paths with a selector call site
	goFilesScanned int
	jsModules      map[string]bool
	jsFilesScanned int
	pyModules      map[string]bool // root module names
	pyFilesScanned int
}

func (w *workspaceImports) scan(root string) {
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if d.IsDir() {
			parts := strings.Split(relSlash, "/")
			for _, seg := range parts {
				if defaultSkippedDirs[seg] || seg == ".git" || seg == "node_modules" || seg == "vendor" {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		isGo := ext == ".go"
		isJS := ext == ".js" || ext == ".ts" || ext == ".jsx" || ext == ".tsx" || ext == ".mjs" || ext == ".cjs"
		isPy := ext == ".py"
		// ponytail: test files excluded from Go evidence; upgrade only if test-only reachability matters.
		if isGo && strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		if !isGo && !isJS && !isPy {
			return nil
		}
		total := w.goFilesScanned + w.jsFilesScanned + w.pyFilesScanned
		if total >= maxReachabilityFiles {
			return filepath.SkipAll
		}
		info, ierr := d.Info()
		if ierr != nil || info.Size() > maxReachabilityFileBytes {
			return nil
		}
		raw, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil
		}
		switch {
		case isGo:
			w.goFilesScanned++
			scanGoFile(raw, w)
		case isJS:
			w.jsFilesScanned++
			for _, m := range jsImportRe.FindAllSubmatch(raw, -1) {
				w.jsModules[string(m[1])] = true
			}
		case isPy:
			w.pyFilesScanned++
			for _, m := range pyImportRe.FindAllSubmatch(raw, -1) {
				cand := string(m[1])
				if cand == "" {
					cand = string(m[2])
				}
				for _, part := range strings.Split(cand, ",") {
					part = strings.TrimSpace(part)
					if fields := strings.Fields(part); len(fields) > 0 {
						part = fields[0]
					}
					if part != "" {
						rootMod := strings.Split(part, ".")[0]
						w.pyModules[rootMod] = true
						w.pyModules[part] = true
					}
				}
			}
		}
		return nil
	})
}

func scanGoFile(raw []byte, w *workspaceImports) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "", raw, 0)
	if err != nil {
		return
	}
	aliasToPath := map[string]string{}
	for _, imp := range file.Imports {
		p := strings.Trim(imp.Path.Value, `"`)
		w.goImported[p] = true
		alias := ""
		if imp.Name != nil {
			alias = imp.Name.Name
		} else {
			parts := strings.Split(p, "/")
			alias = parts[len(parts)-1]
		}
		if alias != "." && alias != "_" {
			aliasToPath[alias] = p
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		ident, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		if p, ok := aliasToPath[ident.Name]; ok {
			w.goCalled[p] = true
		}
		return true
	})
}

func boolPtr(v bool) *bool { return &v }

func setReachability(f *Finding, reach, source string) {
	f.Reachability = reach
	f.ReachabilitySource = source
	switch reach {
	case evidence.ReachabilityReachable:
		f.Called = boolPtr(true)
	case evidence.ReachabilityUnreachable:
		f.Called = boolPtr(false)
	}
}

// AnnotateReachability classifies findings in place. govulncheck data (when
// supplied) wins; otherwise static import analysis over root is used. When no
// evidence is available findings stay "unknown" (fail-closed, never guessed).
func AnnotateReachability(root string, findings []Finding, govulncheckData []byte) []Finding {
	var gov map[string]string
	if len(govulncheckData) > 0 {
		gov = ParseGovulncheckJSON(govulncheckData)
	}
	ws := &workspaceImports{
		goImported: map[string]bool{}, goCalled: map[string]bool{},
		jsModules: map[string]bool{}, pyModules: map[string]bool{},
	}
	// Only walk when there are findings the AST could classify and no
	// complete govulncheck verdict? Walking is bounded and cheap enough;
	// govulncheck still takes precedence per finding.
	if root != "" && len(findings) > 0 {
		ws.scan(root)
	}
	for i := range findings {
		f := &findings[i]
		if gov != nil {
			if cls, ok := gov[f.VulnerabilityID]; ok {
				setReachability(f, cls, "govulncheck")
				continue
			}
		}
		eco := NormalizeEcosystemName(f.Ecosystem)
		switch eco {
		case "golang", "go":
			if ws.goFilesScanned == 0 {
				setReachability(f, evidence.ReachabilityUnknown, "")
				continue
			}
			matched, called := matchGoPackage(f.PackageName, ws)
			switch {
			case called:
				setReachability(f, evidence.ReachabilityReachable, "ast-go")
			case matched:
				setReachability(f, evidence.ReachabilityImported, "ast-go")
			default:
				setReachability(f, evidence.ReachabilityUnreachable, "ast-go")
			}
		case "npm":
			if ws.jsFilesScanned == 0 {
				setReachability(f, evidence.ReachabilityUnknown, "")
				continue
			}
			if matchJSModule(f.PackageName, ws.jsModules) {
				// Static import edges only: never claim reachable without a call.
				setReachability(f, evidence.ReachabilityImported, "ast-js")
			} else {
				setReachability(f, evidence.ReachabilityUnreachable, "ast-js")
			}
		case "pypi":
			if ws.pyFilesScanned == 0 {
				setReachability(f, evidence.ReachabilityUnknown, "")
				continue
			}
			if matchPyModule(f.PackageName, ws.pyModules) {
				setReachability(f, evidence.ReachabilityImported, "ast-py")
			} else {
				setReachability(f, evidence.ReachabilityUnreachable, "ast-py")
			}
		default:
			setReachability(f, evidence.ReachabilityUnknown, "")
		}
	}
	return findings
}

func matchGoPackage(pkg string, ws *workspaceImports) (matched, called bool) {
	pkg = strings.TrimSpace(pkg)
	if pkg == "" {
		return false, false
	}
	for p := range ws.goImported {
		if p == pkg || strings.HasPrefix(p, pkg+"/") || strings.HasPrefix(pkg, p+"/") {
			matched = true
			break
		}
	}
	if !matched {
		return false, false
	}
	for p := range ws.goCalled {
		if p == pkg || strings.HasPrefix(p, pkg+"/") || strings.HasPrefix(pkg, p+"/") {
			called = true
			break
		}
	}
	return matched, called
}

func matchJSModule(name string, mods map[string]bool) bool {
	name = strings.TrimSpace(name)
	if name == "" {
		return false
	}
	for m := range mods {
		if m == name || strings.HasPrefix(m, name+"/") {
			return true
		}
		// Scoped packages: @scope/name matched by full specifier above.
	}
	return false
}

func matchPyModule(name string, mods map[string]bool) bool {
	normalized := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(name)), "-", "_")
	if normalized == "" {
		return false
	}
	if mods[normalized] || mods[strings.Split(normalized, ".")[0]] {
		return true
	}
	for m := range mods {
		if m == name || strings.HasPrefix(m, normalized+".") {
			return true
		}
	}
	return false
}
