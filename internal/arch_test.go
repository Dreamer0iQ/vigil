package internal_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// enforcedArchPackages lists the internal/ subpackages currently audited by the
// architectural CI invariants below.
//
// Post-Wave-1 expansion: right after Wave 1 merges, add the remaining packages
// ("agent", "app", "cloud", "collector", "hub", "llm", "remote", "telegram",
// "updater", "web") to enforcedArchPackages so every package under internal/ is
// continuously enforced.
var enforcedArchPackages = []string{
	"tools",
	"policy",
	"netguard",
	"execsafe",
}

func TestArchNoRawHTTPClientOutsideNetguard(t *testing.T) {
	fset := token.NewFileSet()
	var violations []string

	for _, pkg := range enforcedArchPackages {
		if pkg == "netguard" {
			continue
		}
		files, err := collectNonTestGoFiles(pkg)
		if err != nil {
			t.Fatalf("collectNonTestGoFiles(%s): %v", pkg, err)
		}
		for _, path := range files {
			fileAST, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				t.Fatalf("parse %s: %v", path, err)
			}
			violations = append(violations, checkNoRawHTTPClient(fset, fileAST)...)
		}
	}

	if len(violations) > 0 {
		t.Fatalf("architectural violation: raw net/http client usage outside internal/netguard:\n%s", strings.Join(violations, "\n"))
	}
}

func TestArchNoDuplicatedSecurityListsOutsidePolicy(t *testing.T) {
	fset := token.NewFileSet()
	var violations []string

	for _, pkg := range enforcedArchPackages {
		if pkg == "policy" {
			continue
		}
		files, err := collectNonTestGoFiles(pkg)
		if err != nil {
			t.Fatalf("collectNonTestGoFiles(%s): %v", pkg, err)
		}
		for _, path := range files {
			fileAST, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				t.Fatalf("parse %s: %v", path, err)
			}
			violations = append(violations, checkNoDuplicatedSecurityLists(fset, fileAST)...)
		}
	}

	if len(violations) > 0 {
		t.Fatalf("architectural violation: duplicated security allowlist/denylist outside internal/policy:\n%s", strings.Join(violations, "\n"))
	}
}

// TestArchCheckersCatchSyntheticViolations proves the go/ast CI rules catch
// regressions instead of silently passing as no-ops.
func TestArchCheckersCatchSyntheticViolations(t *testing.T) {
	httpCases := []struct {
		name string
		src  string
	}{
		{
			name: "raw_http_client_literal",
			src:  `package p; import "net/http"; func f() { _ = &http.Client{} }`,
		},
		{
			name: "aliased_http_default_client",
			src:  `package p; import h "net/http"; func f() { _ = h.DefaultClient }`,
		},
		{
			name: "http_get_helper",
			src:  `package p; import "net/http"; func f() { _, _ = http.Get("http://127.0.0.1") }`,
		},
		{
			name: "new_http_client",
			src:  `package p; import "net/http"; func f() { _ = new(http.Client) }`,
		},
	}
	for _, tc := range httpCases {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, tc.name+".go", tc.src, 0)
			if err != nil {
				t.Fatal(err)
			}
			if got := checkNoRawHTTPClient(fset, f); len(got) == 0 {
				t.Fatalf("expected violation for %s, got none", tc.name)
			}
		})
	}

	listCases := []struct {
		name string
		src  string
	}{
		{
			name: "duplicated_cache_allowlist_name",
			src:  `package p; var allowedCacheSubdirs = map[string]struct{}{"pip": {}}`,
		},
		{
			name: "duplicated_secret_denylist_literal",
			src:  `package p; var bad = []string{".key", ".pem", ".p12", ".kdbx", "id_ed25519"}`,
		},
		{
			name: "duplicated_cache_subdirs_literal",
			src:  `package p; var dirs = []string{"pip", "uv", "go-build", "huggingface", "node-gyp"}`,
		},
		{
			name: "duplicated_kernel_prefixes_literal",
			src:  `package p; var k = []string{"linux-image", "linux-headers", "pve-kernel-", "linux-lts"}`,
		},
	}
	for _, tc := range listCases {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, tc.name+".go", tc.src, 0)
			if err != nil {
				t.Fatal(err)
			}
			if got := checkNoDuplicatedSecurityLists(fset, f); len(got) == 0 {
				t.Fatalf("expected violation for %s, got none", tc.name)
			}
		})
	}
}

func collectNonTestGoFiles(dir string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		name := d.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		files = append(files, path)
		return nil
	})
	return files, err
}

func httpImportAliases(f *ast.File) map[string]struct{} {
	aliases := make(map[string]struct{})
	for _, imp := range f.Imports {
		val, err := strconv.Unquote(imp.Path.Value)
		if err != nil || val != "net/http" {
			continue
		}
		if imp.Name == nil {
			aliases["http"] = struct{}{}
		} else if imp.Name.Name != "_" && imp.Name.Name != "." {
			aliases[imp.Name.Name] = struct{}{}
		}
	}
	return aliases
}

func isPkgSelector(expr ast.Expr, aliases map[string]struct{}, selName string) bool {
	se, ok := expr.(*ast.SelectorExpr)
	if !ok || se.Sel == nil || se.Sel.Name != selName {
		return false
	}
	id, ok := se.X.(*ast.Ident)
	if !ok {
		return false
	}
	_, match := aliases[id.Name]
	return match
}

func checkNoRawHTTPClient(fset *token.FileSet, f *ast.File) []string {
	aliases := httpImportAliases(f)
	if len(aliases) == 0 {
		return nil
	}
	var violations []string
	ast.Inspect(f, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CompositeLit:
			if isPkgSelector(node.Type, aliases, "Client") {
				pos := fset.Position(node.Pos())
				violations = append(violations, fmt.Sprintf("%s:%d: raw http.Client literal forbidden outside internal/netguard (use netguard.NewClient or netguard.NewLoopbackClient)", pos.Filename, pos.Line))
			}
		case *ast.SelectorExpr:
			if isPkgSelector(node, aliases, "DefaultClient") {
				pos := fset.Position(node.Pos())
				violations = append(violations, fmt.Sprintf("%s:%d: http.DefaultClient forbidden outside internal/netguard", pos.Filename, pos.Line))
			}
			if isPkgSelector(node, aliases, "DefaultTransport") {
				pos := fset.Position(node.Pos())
				violations = append(violations, fmt.Sprintf("%s:%d: http.DefaultTransport forbidden outside internal/netguard", pos.Filename, pos.Line))
			}
		case *ast.CallExpr:
			for _, fn := range []string{"Get", "Head", "Post", "PostForm"} {
				if isPkgSelector(node.Fun, aliases, fn) {
					pos := fset.Position(node.Pos())
					violations = append(violations, fmt.Sprintf("%s:%d: http.%s uses DefaultClient and is forbidden outside internal/netguard", pos.Filename, pos.Line, fn))
				}
			}
			if id, ok := node.Fun.(*ast.Ident); ok && id.Name == "new" && len(node.Args) == 1 {
				if isPkgSelector(node.Args[0], aliases, "Client") {
					pos := fset.Position(node.Pos())
					violations = append(violations, fmt.Sprintf("%s:%d: new(http.Client) forbidden outside internal/netguard", pos.Filename, pos.Line))
				}
			}
		}
		return true
	})
	return violations
}

var (
	forbiddenPolicyListNames = map[string]string{
		"allowedcachesubdirs":           "use policy.AllowedCacheSubdirs / policy.IsAllowedPkgCachePath",
		"protectedservices":             "use internal/policy Guard",
		"protectedpackages":             "use internal/policy Guard",
		"dangeroussystemdunits":         "use internal/policy Guard",
		"disallowedsystemdunitsuffixes": "use internal/policy Guard",
		"deniedsecretexts":              "use policy.IsDeniedSecretPath",
		"deniedsecretpaths":             "use policy.IsDeniedSecretPath",
		"kernelpackageprefixes":         "use policy.IsKernelPackageName",
	}

	secretDenylistMarkers = map[string]struct{}{
		"/etc/shadow":        {},
		"/etc/gshadow":       {},
		"/etc/master.passwd": {},
		".pgpass":            {},
		".netrc":             {},
		"htpasswd":           {},
		".htpasswd":          {},
		".key":               {},
		".pem":               {},
		".kdbx":              {},
		".p12":               {},
		".pfx":               {},
		".jks":               {},
		"id_rsa":             {},
		"id_ed25519":         {},
		"id_ecdsa":           {},
		"id_dsa":             {},
	}

	cacheSubdirMarkers = map[string]struct{}{
		"pip":         {},
		"uv":          {},
		"go-build":    {},
		"huggingface": {},
		"node-gyp":    {},
		"pnpm":        {},
		"yarn":        {},
	}

	kernelPrefixMarkers = map[string]struct{}{
		"linux-image":     {},
		"linux-headers":   {},
		"linux-generic":   {},
		"linux-lts":       {},
		"pve-kernel-":     {},
		"proxmox-kernel-": {},
		"kernel-":         {},
	}
)

func checkNoDuplicatedSecurityLists(fset *token.FileSet, f *ast.File) []string {
	var violations []string
	ast.Inspect(f, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.ValueSpec:
			for _, ident := range node.Names {
				if hint, bad := forbiddenPolicyListNames[strings.ToLower(ident.Name)]; bad {
					pos := fset.Position(ident.Pos())
					violations = append(violations, fmt.Sprintf("%s:%d: duplicated security list %q outside internal/policy (%s)", pos.Filename, pos.Line, ident.Name, hint))
				}
			}
		case *ast.CompositeLit:
			secretHits := 0
			cacheHits := 0
			kernelHits := 0
			seenSecret := make(map[string]struct{})
			seenCache := make(map[string]struct{})
			seenKernel := make(map[string]struct{})

			for _, elt := range node.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					elt = kv.Key
				}
				lit, ok := elt.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				val, err := strconv.Unquote(lit.Value)
				if err != nil {
					continue
				}
				lower := strings.ToLower(strings.TrimSpace(val))
				if _, ok := secretDenylistMarkers[lower]; ok {
					if _, dup := seenSecret[lower]; !dup {
						seenSecret[lower] = struct{}{}
						secretHits++
					}
				}
				if _, ok := cacheSubdirMarkers[lower]; ok {
					if _, dup := seenCache[lower]; !dup {
						seenCache[lower] = struct{}{}
						cacheHits++
					}
				}
				if _, ok := kernelPrefixMarkers[lower]; ok {
					if _, dup := seenKernel[lower]; !dup {
						seenKernel[lower] = struct{}{}
						kernelHits++
					}
				}
			}
			pos := fset.Position(node.Pos())
			if secretHits >= 3 {
				violations = append(violations, fmt.Sprintf("%s:%d: duplicated secret-path denylist literal (%d markers) outside internal/policy (use policy.IsDeniedSecretPath)", pos.Filename, pos.Line, secretHits))
			}
			if cacheHits >= 3 {
				violations = append(violations, fmt.Sprintf("%s:%d: duplicated package-cache allowlist literal (%d markers) outside internal/policy (use policy.AllowedCacheSubdirs / policy.IsAllowedPkgCachePath)", pos.Filename, pos.Line, cacheHits))
			}
			if kernelHits >= 3 {
				violations = append(violations, fmt.Sprintf("%s:%d: duplicated kernel-package prefix list (%d markers) outside internal/policy (use policy.IsKernelPackageName)", pos.Filename, pos.Line, kernelHits))
			}
		}
		return true
	})
	return violations
}
