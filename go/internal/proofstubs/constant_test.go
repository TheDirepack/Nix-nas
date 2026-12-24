package proofstubs

import (
	"go/build"
	"go/constant"
	"go/importer"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestConstants compares every literal constant of the stubs with its package.
func TestConstants(t *testing.T) {
	const root = "../../verification"
	literal := regexp.MustCompile(`(?m)^(?:const |\t)([A-Z]\w*)(?: [\w.]+)? = ("[^"]*"|-?[0-9]\w*)\s*(?://.*)?$`)
	build.Default.CgoEnabled = false
	source := importer.ForCompiler(token.NewFileSet(), "source", nil)
	compared := 0
	err := filepath.WalkDir(root, func(name string, entry fs.DirEntry, err error) error {
		if err != nil || filepath.Ext(name) != ".gobra" {
			return err
		}
		text, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		relative, _ := filepath.Rel(root, filepath.Dir(name))
		_, importPath, _ := strings.Cut(relative, "/")
		var real *types.Package
		for _, match := range literal.FindAllStringSubmatch(string(text), -1) {
			if real == nil {
				if real, err = source.Import(importPath); err != nil {
					return err
				}
			}
			kind := token.INT
			if match[2][0] == '"' {
				kind = token.STRING
			}
			declared, ok := real.Scope().Lookup(match[1]).(*types.Const)
			stated := strings.TrimPrefix(match[2], "-")
			value := constant.MakeFromLiteral(stated, kind, 0)
			if stated != match[2] {
				value = constant.UnaryOp(token.SUB, value, 0)
			}
			if !ok || !constant.Compare(value, token.EQL, constant.ToInt(declared.Val())) && !constant.Compare(value, token.EQL, declared.Val()) {
				t.Errorf("%s: %s is not %s", name, match[1], match[2])
			}
			compared++
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if compared < 100 {
		t.Fatalf("compared only %d constants", compared)
	}
}
