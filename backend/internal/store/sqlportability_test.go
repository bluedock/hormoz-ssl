package store

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// forbiddenSQL holds the constructs that only PostgreSQL understands. The
// SQLite driver has no support for them, so a statement that uses one fails
// on the development database.
var forbiddenSQL = []struct {
	pattern *regexp.Regexp
	name    string
}{
	{regexp.MustCompile(`::\s*[a-zA-Z]`), "the PostgreSQL cast"},
	{regexp.MustCompile(`\bILIKE\b`), "ILIKE"},
	{regexp.MustCompile(`\binterval\b`), "an interval literal"},
	{regexp.MustCompile(`\bFOR\s+UPDATE\b`), "FOR UPDATE"},
	{regexp.MustCompile(`\bDISTINCT\s+ON\b`), "DISTINCT ON"},
	{regexp.MustCompile(`\bjsonb\b`), "the type jsonb"},
	{regexp.MustCompile(`\bjsonb_`), "a jsonb function"},
	{regexp.MustCompile(`\barray_agg\b`), "array_agg"},
	{regexp.MustCompile(`\bstring_agg\b`), "string_agg"},
	{regexp.MustCompile(`\bLATERAL\b`), "LATERAL"},
}

// placeholder finds the numbered parameters of a statement.
var placeholder = regexp.MustCompile(`\$(\d+)`)

// statement finds the SQL statements of a literal.
var statement = regexp.MustCompile(`(?is)^\s*(SELECT|INSERT|UPDATE|DELETE)\b`)

// TestSQLIsPortable checks the statements of the backend. The SQLite driver
// binds the numbered parameters in the order in which they appear, so a
// statement whose numbers do not rise would read the wrong values.
func TestSQLIsPortable(t *testing.T) {
	root := ".."
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			body := lit.Value
			if strings.HasPrefix(body, "`") {
				body = strings.Trim(body, "`")
			} else {
				unquoted, err := strconv.Unquote(lit.Value)
				if err != nil {
					return true
				}
				body = unquoted
			}
			if !statement.MatchString(body) {
				return true
			}
			position := fset.Position(lit.Pos())
			for _, forbidden := range forbiddenSQL {
				if forbidden.pattern.MatchString(body) {
					t.Errorf("%s: %s is not supported by SQLite: %s",
						position, forbidden.name, firstLine(body))
				}
			}
			// The driver numbers the distinct parameters in the order of
			// their first appearance, so that order must rise from one.
			var seen []int
			for _, match := range placeholder.FindAllStringSubmatch(body, -1) {
				value, err := strconv.Atoi(match[1])
				if err != nil {
					continue
				}
				if !containsInt(seen, value) {
					seen = append(seen, value)
				}
			}
			for i, value := range seen {
				if value != i+1 {
					t.Errorf("%s: the parameters must rise from one, got %v: %s",
						position, seen, firstLine(body))
					break
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
}

// firstLine shortens a statement for the report of a failure.
func firstLine(body string) string {
	body = strings.Join(strings.Fields(body), " ")
	if len(body) > 120 {
		return body[:120]
	}
	return body
}

// containsInt reports whether the list holds the value.
func containsInt(list []int, value int) bool {
	for _, v := range list {
		if v == value {
			return true
		}
	}
	return false
}
