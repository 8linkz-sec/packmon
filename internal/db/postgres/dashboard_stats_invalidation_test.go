package postgres

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

func TestDashboardStatsMutationMethodsInvalidateCache(t *testing.T) {
	t.Parallel()

	methodsByFile := map[string][]string{
		"vulnerabilities.go": {
			"UpsertVulnerability", "importVulnerabilityFeed", "DeleteVulnerability", "DeleteVulnerabilityForSource",
		},
		"malicious.go": {
			"UpsertMaliciousFinding", "importMaliciousFeed", "DeleteMaliciousFinding", "DeleteMaliciousFindingForSource",
			"DeleteMaliciousFindingsNotInSource", "PruneMaliciousFindingsForSourceUpdatedBefore",
		},
		"malicious_snapshot.go":       {"replaceMaliciousFindingsSnapshot"},
		"reputation.go":               {"UpsertPackageReputation"},
		"lifecycle.go":                {"ReplaceLifecycleProducts"},
		"manual_advisories.go":        {"UpsertManualAdvisory", "UpsertManualAdvisoryWithAudit", "DeleteManualAdvisory", "DeleteManualAdvisoryWithAudit"},
		"vulnerability_enrichment.go": {"PropagateSeverityViaAliases", "UpdateSeverityByCVE"},
		"package_name_repair.go":      {"RepairCaseInsensitivePackageNames", "RepairCaseInsensitivePackageNamesWithAudit"},
		"ghsa_repair.go":              {"RepairGHSAAffectedPackages"},
	}

	for filename, methods := range methodsByFile {
		filename, methods := filename, methods
		t.Run(filename, func(t *testing.T) {
			t.Parallel()
			assertDashboardStatsInvalidation(t, filename, methods)
		})
	}
}

func assertDashboardStatsInvalidation(t *testing.T, filename string, methods []string) {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), filename, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", filename, err)
	}
	found := dashboardInvalidatingMethods(file)
	for _, method := range methods {
		if !found[method] {
			t.Errorf("%s.%s does not invalidate dashboard stats after its successful mutation", filename, method)
		}
	}
}

func dashboardInvalidatingMethods(file *ast.File) map[string]bool {
	found := make(map[string]bool)
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv == nil || fn.Body == nil {
			continue
		}
		found[fn.Name.Name] = found[fn.Name.Name] || bodyInvalidatesDashboardStats(fn.Body)
	}
	return found
}

func bodyInvalidatesDashboardStats(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		selector, ok := call.Fun.(*ast.SelectorExpr)
		if ok && selector.Sel.Name == "invalidateDashboardStats" {
			found = true
		}
		return true
	})
	return found
}
