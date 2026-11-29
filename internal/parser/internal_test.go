package parser

import (
	"testing"

	"github.com/cedar-policy/cedar-go/internal/scanner"
	"github.com/cedar-policy/cedar-go/internal/testutil"
	"github.com/cedar-policy/cedar-go/x/exp/ast"
)

func TestScopeToNode(t *testing.T) {
	t.Parallel()
	t.Run("all", func(t *testing.T) {
		t.Parallel()
		x := scopeToNode(ast.NodeTypeVariable{Name: "principal"}, ast.ScopeTypeAll{})
		testutil.Equals(t, x, ast.True())
	})
}

func TestAstNodeToMarshalNode(t *testing.T) {
	t.Parallel()
	t.Run("panic", func(t *testing.T) {
		t.Parallel()
		testutil.Panic(t, func() {
			astNodeToMarshalNode(nil)
		})
	})
}

func TestParseErrorFormat(t *testing.T) {
	t.Parallel()
	p := parser{tokens: []scanner.Token{
		{Type: scanner.TokenIdent, Pos: scanner.Position{Line: 1, Column: 1}, Text: "foo"},
	}}
	err := p.errorf("test message")
	testutil.Equals(t, err.Error(), `parse error at <input>:1:1 "foo": test message`)
}

func TestParseErrorsErrorEmpty(t *testing.T) {
	t.Parallel()
	testutil.Equals(t, ParseErrors(nil).Error(), "parse error")
}
