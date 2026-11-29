package ci

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuthPackageDoesNotExposeFieldEncryptorCompatibilityShim(t *testing.T) {
	t.Parallel()

	root := filepath.Join("..", "..")
	authRoot := filepath.Join(root, "internal", "auth")
	err := filepath.WalkDir(authRoot, func(path string, d os.DirEntry, err error) error {
		return inspectAuthSourcePath(t, root, path, d, err)
	})
	if err != nil {
		t.Fatalf("walk auth source: %v", err)
	}
}

func inspectAuthSourcePath(t *testing.T, root, path string, d os.DirEntry, err error) error {
	t.Helper()
	if err != nil {
		return err
	}
	if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
		return nil
	}
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		return err
	}
	rel, relErr := filepath.Rel(root, path)
	if relErr != nil {
		rel = path
	}
	assertNoAuthCompatibilityDeclarations(t, file, filepath.ToSlash(rel))
	return nil
}

func assertNoAuthCompatibilityDeclarations(t *testing.T, file *ast.File, rel string) {
	t.Helper()
	for _, declaration := range file.Decls {
		switch declaration := declaration.(type) {
		case *ast.FuncDecl:
			if declaration.Name.Name == "NewFieldEncryptor" {
				t.Fatalf("%s exposes auth.NewFieldEncryptor; use internal/secret directly", rel)
			}
		case *ast.GenDecl:
			assertNoAuthCompatibilitySpecs(t, declaration.Specs, rel)
		}
	}
}

func assertNoAuthCompatibilitySpecs(t *testing.T, specs []ast.Spec, rel string) {
	t.Helper()
	for _, declaration := range specs {
		switch declaration := declaration.(type) {
		case *ast.TypeSpec:
			if declaration.Name.Name == "FieldEncryptor" {
				t.Fatalf("%s exposes auth.FieldEncryptor; use internal/secret directly", rel)
			}
		case *ast.ValueSpec:
			for _, name := range declaration.Names {
				if name.Name == "encryptedPrefix" || name.Name == "EncryptedPrefix" {
					t.Fatalf("%s exposes field-encryption prefix compatibility; use internal/secret directly", rel)
				}
			}
		}
	}
}
