package eval

import (
	"fmt"

	"github.com/cedar-policy/cedar-go/internal/consts"
	"github.com/cedar-policy/cedar-go/internal/extensions"
	"github.com/cedar-policy/cedar-go/types"
	"github.com/cedar-policy/cedar-go/x/exp/ast"
)

// ToEval compiles a policy node into an Evaler using the legacy,
// unversioned view of the extension functions.
func ToEval(n ast.IsNode) Evaler {
	return toEval(n, nil)
}

// ToEvalWithExtensions is like ToEval, but extension function calls are
// checked against snap: calls to overloads that are not enabled in snap
// evaluate to a compatibility error instead of being resolved against the
// global registry. Pass the same snapshot to schema validation and
// evaluation so both use one capability snapshot.
func ToEvalWithExtensions(n ast.IsNode, snap *extensions.Snapshot) Evaler {
	return toEval(n, snap)
}

func toEval(n ast.IsNode, snap *extensions.Snapshot) Evaler {
	switch v := n.(type) {
	case ast.NodeTypeAccess:
		return newAttributeAccessEval(toEval(v.Arg, snap), v.Value)
	case ast.NodeTypeHas:
		return newHasEval(toEval(v.Arg, snap), v.Value)
	case ast.NodeTypeGetTag:
		return newGetTagEval(toEval(v.Left, snap), toEval(v.Right, snap))
	case ast.NodeTypeHasTag:
		return newHasTagEval(toEval(v.Left, snap), toEval(v.Right, snap))
	case ast.NodeTypeLike:
		return newLikeEval(toEval(v.Arg, snap), v.Value)
	case ast.NodeTypeIfThenElse:
		return newIfThenElseEval(toEval(v.If, snap), toEval(v.Then, snap), toEval(v.Else, snap))
	case ast.NodeTypeIs:
		return newIsEval(toEval(v.Left, snap), v.EntityType)
	case ast.NodeTypeIsIn:
		return newIsInEval(toEval(v.Left, snap), v.EntityType, toEval(v.Entity, snap))
	case ast.NodeTypeExtensionCall:
		args := make([]Evaler, len(v.Args))
		for i, a := range v.Args {
			args[i] = toEval(a, snap)
		}
		return newExtensionEval(v.Name, args, snap)
	case ast.NodeValue:
		return newLiteralEval(v.Value)
	case ast.NodeTypeRecord:
		m := make(map[types.String]Evaler, len(v.Elements))
		for _, e := range v.Elements {
			m[e.Key] = toEval(e.Value, snap)
		}
		return newRecordLiteralEval(m)
	case ast.NodeTypeSet:
		s := make([]Evaler, len(v.Elements))
		for i, e := range v.Elements {
			s[i] = toEval(e, snap)
		}
		return newSetLiteralEval(s)
	case ast.NodeTypeNegate:
		return newNegateEval(toEval(v.Arg, snap))
	case ast.NodeTypeNot:
		return newNotEval(toEval(v.Arg, snap))
	case ast.NodeTypeVariable:
		switch v.Name {
		case consts.Principal, consts.Action, consts.Resource, consts.Context:
			return newVariableEval(v.Name)
		default:
			panic(fmt.Errorf("unknown variable: %v", v.Name))
		}
	case ast.NodeTypeIn:
		return newInEval(toEval(v.Left, snap), toEval(v.Right, snap))
	case ast.NodeTypeAnd:
		return newAndEval(toEval(v.Left, snap), toEval(v.Right, snap))
	case ast.NodeTypeOr:
		return newOrEval(toEval(v.Left, snap), toEval(v.Right, snap))
	case ast.NodeTypeEquals:
		return newEqualEval(toEval(v.Left, snap), toEval(v.Right, snap))
	case ast.NodeTypeNotEquals:
		return newNotEqualEval(toEval(v.Left, snap), toEval(v.Right, snap))
	case ast.NodeTypeGreaterThan:
		return newComparableValueGreaterThanEval(toEval(v.Left, snap), toEval(v.Right, snap))
	case ast.NodeTypeGreaterThanOrEqual:
		return newComparableValueGreaterThanOrEqualEval(toEval(v.Left, snap), toEval(v.Right, snap))
	case ast.NodeTypeLessThan:
		return newComparableValueLessThanEval(toEval(v.Left, snap), toEval(v.Right, snap))
	case ast.NodeTypeLessThanOrEqual:
		return newComparableValueLessThanOrEqualEval(toEval(v.Left, snap), toEval(v.Right, snap))
	case ast.NodeTypeSub:
		return newSubtractEval(toEval(v.Left, snap), toEval(v.Right, snap))
	case ast.NodeTypeAdd:
		return newAddEval(toEval(v.Left, snap), toEval(v.Right, snap))
	case ast.NodeTypeMult:
		return newMultiplyEval(toEval(v.Left, snap), toEval(v.Right, snap))
	case ast.NodeTypeContains:
		return newContainsEval(toEval(v.Left, snap), toEval(v.Right, snap))
	case ast.NodeTypeContainsAll:
		return newContainsAllEval(toEval(v.Left, snap), toEval(v.Right, snap))
	case ast.NodeTypeContainsAny:
		return newContainsAnyEval(toEval(v.Left, snap), toEval(v.Right, snap))
	case ast.NodeTypeIsEmpty:
		return newIsEmptyEval(toEval(v.Arg, snap))
	default:
		panic(fmt.Sprintf("unknown node type %T", v))
	}
}
