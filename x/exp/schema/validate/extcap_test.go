package validate

import (
	"strings"
	"sync"
	"testing"

	"github.com/cedar-policy/cedar-go/internal/eval"
	"github.com/cedar-policy/cedar-go/internal/extensions"
	"github.com/cedar-policy/cedar-go/internal/testutil"
	"github.com/cedar-policy/cedar-go/types"
	"github.com/cedar-policy/cedar-go/x/exp/ast"
	"github.com/cedar-policy/cedar-go/x/exp/schema/resolved"
)

func extCapTestSchema() *resolved.Schema {
	return &resolved.Schema{
		Entities: map[types.EntityType]resolved.Entity{
			"User": {Name: "User", Shape: resolved.RecordType{}},
		},
		Actions: map[types.EntityUID]resolved.Action{
			{Type: "Action", ID: "view"}: {
				AppliesTo: &resolved.AppliesTo{
					Principals: []types.EntityType{"User"},
					Resources:  []types.EntityType{"User"},
					Context:    resolved.RecordType{},
				},
			},
		},
	}
}

func decimalCall(s string) ast.Node {
	return ast.ExtensionCall("decimal", ast.String(types.String(s)))
}

// registerV2TestFn registers a version-2 extension function in both the
// shared extensions registry and the validator's typed registry, the way a
// newer service build would. The registration is process-global, so it
// happens exactly once and is shared by all tests in this package.
var registerV2TestFnOnce sync.Once

func registerV2TestFn(t *testing.T) types.Path {
	t.Helper()
	const name = types.Path("testOnlyValidateV2Fn")
	registerV2TestFnOnce.Do(func() {
		testutil.OK(t, extensions.Register(name, extensions.Info{Args: 1, IsMethod: true, Since: 2}))
		registerExtFunc(name, extFuncSig{argTypes: []cedarType{typeLong{}}, returnType: typeBool{}})
	})
	return name
}

func TestExtensionCapabilityVersions(t *testing.T) {
	// Not parallel: mutates the global extension registries.
	newFn := registerV2TestFn(t)
	newFnCall := ast.ExtensionCall(newFn, ast.Value(types.Long(1)))

	t.Run("unversioned keeps legacy semantics", func(t *testing.T) {
		v := New(extCapTestSchema())
		testutil.OK(t, v.Policy("policy0", ast.Permit().When(newFnCall)))
		testutil.OK(t, v.Policy("policy0", ast.Permit().When(
			ast.ExtensionCall("lessThan", decimalCall("1.5"), decimalCall("2.5")))))
	})

	t.Run("unsupported version is a clear diagnostic", func(t *testing.T) {
		v := New(extCapTestSchema(), WithExtensionVersion(1))
		err := v.Policy("policy0", ast.Permit().When(newFnCall))
		testutil.Error(t, err)
		if !strings.Contains(err.Error(), "extension function `testOnlyValidateV2Fn` requires capability version 2, but only version 1 is enabled") {
			t.Fatalf("unexpected error: %v", err)
		}
		// Base functions still validate.
		testutil.OK(t, v.Policy("policy0", ast.Permit().When(
			ast.ExtensionCall("lessThan", decimalCall("1.5"), decimalCall("2.5")))))
	})

	t.Run("declaring a sufficient version enables the function", func(t *testing.T) {
		v := New(extCapTestSchema(), WithExtensionVersion(2))
		testutil.OK(t, v.Policy("policy0", ast.Permit().When(newFnCall)))
	})

	t.Run("schema merge enables only commonly supported versions", func(t *testing.T) {
		schema := extCapTestSchema()
		schema.ExtensionVersion = 2
		// The schema targets v2 but the service only supports v1: the merge
		// enables v1 and the policy gets a compatibility diagnostic.
		v := New(schema, WithExtensionVersion(1))
		err := v.Policy("policy0", ast.Permit().When(newFnCall))
		testutil.Error(t, err)
		if !strings.Contains(err.Error(), "requires capability version 2, but only version 1 is enabled") {
			t.Fatalf("unexpected error: %v", err)
		}
		// When both support v2, the policy validates.
		v = New(schema, WithExtensionVersion(2))
		testutil.OK(t, v.Policy("policy0", ast.Permit().When(newFnCall)))
		// An unversioned schema imposes no constraint.
		v = New(extCapTestSchema(), WithExtensionVersion(2))
		testutil.OK(t, v.Policy("policy0", ast.Permit().When(newFnCall)))
	})

	t.Run("unknown function is a clear diagnostic", func(t *testing.T) {
		v := New(extCapTestSchema())
		err := v.Policy("policy0", ast.Permit().When(ast.ExtensionCall("noSuchFn", ast.Value(types.Long(1)))))
		testutil.Error(t, err)
		if !strings.Contains(err.Error(), "unknown extension function `noSuchFn`") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("arity error message is preserved", func(t *testing.T) {
		v := New(extCapTestSchema())
		err := v.Policy("policy0", ast.Permit().When(ast.ExtensionCall("lessThan", decimalCall("1.5"))))
		testutil.Error(t, err)
		if !strings.Contains(err.Error(), "wrong number of arguments in extension function application. Expected 2, got 1") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestExtensionSnapshotShared(t *testing.T) {
	// Not parallel: mutates the global extension registries.
	newFn := registerV2TestFn(t)

	v := New(extCapTestSchema(), WithExtensionVersion(1))
	snap := v.ExtensionSnapshot()
	testutil.FatalIf(t, snap == nil, "validator has no extension snapshot")
	testutil.Equals(t, snap.Version(), extensions.Version(1))

	// Request environment construction captures the same snapshot.
	testutil.FatalIf(t, len(v.envs) == 0, "expected at least one request environment")
	for i := range v.envs {
		testutil.FatalIf(t, v.envs[i].extSnap != snap, "request environment %d does not share the validator's snapshot", i)
	}

	// Evaluation with the same snapshot rejects the same call.
	call := ast.ExtensionCall(newFn, ast.Value(types.Long(1)))
	e := eval.ToEvalWithExtensions(call.AsIsNode(), snap)
	_, err := e.Eval(eval.Env{})
	testutil.Error(t, err)
	if !strings.Contains(err.Error(), "requires capability version 2, but only version 1 is enabled") {
		t.Fatalf("unexpected error: %v", err)
	}

	// An explicit snapshot option takes precedence over the version option.
	v2snap := extensions.NewSnapshot(2)
	v = New(extCapTestSchema(), WithExtensionVersion(1), WithExtensionSnapshot(v2snap))
	testutil.FatalIf(t, v.ExtensionSnapshot() != v2snap, "WithExtensionSnapshot did not take precedence")
	testutil.OK(t, v.Policy("policy0", ast.Permit().When(call)))
}

func TestCommonExtensionVersion(t *testing.T) {
	t.Parallel()
	testutil.Equals(t, CommonExtensionVersion(ExtVersionUnversioned, ExtVersionUnversioned), ExtVersionUnversioned)
	testutil.Equals(t, CommonExtensionVersion(ExtVersionUnversioned, 2), ExtVersion(2))
	testutil.Equals(t, CommonExtensionVersion(2, ExtVersionUnversioned), ExtVersion(2))
	testutil.Equals(t, CommonExtensionVersion(1, 2), ExtVersionBase)
	testutil.Equals(t, CommonExtensionVersion(2, 1), ExtVersionBase)
}

func TestRegisterExtFuncDuplicatePanics(t *testing.T) {
	t.Parallel()
	// Re-registering the same overload (same name and argument types) is
	// ambiguous and must panic rather than overwrite.
	testutil.Panic(t, func() {
		registerExtFunc("lessThan", extFuncSig{
			argTypes:   []cedarType{typeExtension{"decimal"}, typeExtension{"decimal"}},
			returnType: typeBool{},
		})
	})
	// A different overload of the same name does not panic.
	registerExtFunc("testOnlyOverloadFn", extFuncSig{argTypes: []cedarType{typeLong{}}, returnType: typeBool{}})
	registerExtFunc("testOnlyOverloadFn", extFuncSig{argTypes: []cedarType{typeString{}}, returnType: typeBool{}})
	t.Cleanup(func() { delete(extFuncTypes, "testOnlyOverloadFn") })
	testutil.Equals(t, len(extFuncTypes["testOnlyOverloadFn"]), 2)
}
