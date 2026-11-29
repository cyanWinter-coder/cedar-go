package eval

import (
	"strings"
	"testing"

	"github.com/cedar-policy/cedar-go/internal/extensions"
	"github.com/cedar-policy/cedar-go/internal/testutil"
	"github.com/cedar-policy/cedar-go/types"
	"github.com/cedar-policy/cedar-go/x/exp/ast"
)

func TestToEvalWithExtensions(t *testing.T) {
	// Not parallel: mutates the global extension registry.
	const newFn = types.Path("testOnlyEvalV2Fn")
	testutil.OK(t, extensions.Register(newFn, extensions.Info{Args: 1, IsMethod: true, Since: 2}))

	decimal := func(s string) ast.Node {
		return ast.ExtensionCall("decimal", ast.String(types.String(s)))
	}

	t.Run("enabled overload evaluates", func(t *testing.T) {
		snap := extensions.NewSnapshot(extensions.VersionBase)
		e := ToEvalWithExtensions(ast.ExtensionCall("lessThan", decimal("1.5"), decimal("2.5")).AsIsNode(), snap)
		v, err := e.Eval(Env{})
		testutil.OK(t, err)
		testutil.Equals(t, v, types.Value(types.True))
	})

	t.Run("disabled overload is a compatibility error", func(t *testing.T) {
		snap := extensions.NewSnapshot(extensions.VersionBase)
		e := ToEvalWithExtensions(ast.ExtensionCall(newFn, ast.Value(types.Long(1))).AsIsNode(), snap)
		_, err := e.Eval(Env{})
		testutil.Error(t, err)
		if !strings.Contains(err.Error(), "requires capability version 2, but only version 1 is enabled") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("unknown function is a clear error", func(t *testing.T) {
		snap := extensions.NewSnapshot(extensions.VersionBase)
		e := ToEvalWithExtensions(ast.ExtensionCall("noSuchFn", ast.Value(types.Long(1))).AsIsNode(), snap)
		_, err := e.Eval(Env{})
		testutil.ErrorIs(t, err, errUnknownExtensionFunction)
	})

	t.Run("unversioned snapshot keeps legacy semantics", func(t *testing.T) {
		snap := extensions.NewSnapshot(extensions.VersionUnversioned)
		e := ToEvalWithExtensions(ast.ExtensionCall("lessThan", decimal("1.5"), decimal("2.5")).AsIsNode(), snap)
		v, err := e.Eval(Env{})
		testutil.OK(t, err)
		testutil.Equals(t, v, types.Value(types.True))
	})

	t.Run("nil snapshot keeps legacy behavior", func(t *testing.T) {
		e := ToEval(ast.ExtensionCall("lessThan", decimal("1.5"), decimal("2.5")).AsIsNode())
		v, err := e.Eval(Env{})
		testutil.OK(t, err)
		testutil.Equals(t, v, types.Value(types.True))
	})
}
