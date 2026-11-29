package eval

import (
	"strings"
	"testing"

	"github.com/cedar-policy/cedar-go/internal/extensions"
	"github.com/cedar-policy/cedar-go/internal/testutil"
	"github.com/cedar-policy/cedar-go/types"
	"github.com/cedar-policy/cedar-go/x/exp/ast"
)

func TestEvalWithExtensions(t *testing.T) {
	// Not parallel: mutates the global extension registry.
	const newFn = types.Path("testOnlyExpEvalV2Fn")
	testutil.OK(t, extensions.Register(newFn, extensions.Info{Args: 1, IsMethod: true, Since: 2}))

	snap := extensions.NewSnapshot(extensions.VersionBase)

	call := ast.ExtensionCall("lessThan",
		ast.ExtensionCall("decimal", ast.String("1.5")),
		ast.ExtensionCall("decimal", ast.String("2.5")))
	v, err := EvalWithExtensions(call.AsIsNode(), Env{}, snap)
	testutil.OK(t, err)
	testutil.Equals(t, v, types.Value(types.True))

	// A call the snapshot does not enable is a compatibility error.
	blocked := ast.ExtensionCall(newFn, ast.Value(types.Long(1)))
	_, err = EvalWithExtensions(blocked.AsIsNode(), Env{}, snap)
	testutil.Error(t, err)
	if !strings.Contains(err.Error(), "requires capability version 2, but only version 1 is enabled") {
		t.Fatalf("unexpected error: %v", err)
	}
}
