package cedar

import (
	"iter"

	"github.com/cedar-policy/cedar-go/internal/eval"
	"github.com/cedar-policy/cedar-go/types"
)

// PolicyIterator is an interface which abstracts an iterable set of policies.
type PolicyIterator interface {
	// All returns an iterator over all the policies in the set
	All() iter.Seq2[PolicyID, *Policy]
}

// Authorize uses the combination of the PolicySet and Entities to determine
// if the given Request to determine Decision and Diagnostic.
//
// The policies are snapshotted once before evaluation, so concurrent
// mutations of the backing store cannot interleave with the decision. This
// legacy API preserves the original Cedar semantics: every policy is run to
// completion (no cancellation, no short circuit), missing entities and other
// evaluation errors are flattened into Diagnostic.Errors, and an erroring or
// non-matching set resolves to [Deny]. New callers that need cancellation or
// distinguishable terminal states should use [AuthorizeContext].
func Authorize(policies PolicyIterator, entities types.EntityGetter, req Request) (Decision, Diagnostic) {
	if entities == nil {
		var zero types.EntityMap
		entities = zero
	}
	env := eval.Env{
		Entities:  entities,
		Principal: req.Principal,
		Action:    req.Action,
		Resource:  req.Resource,
		Context:   req.Context,
	}
	var diag Diagnostic
	var forbids []DiagnosticReason
	var permits []DiagnosticReason
	// Don't try to short circuit this.
	// - Even though single forbid means forbid
	// - All policy should be run to collect errors
	// - For permit, all permits must be run to collect annotations
	// - For forbid, forbids must be run to collect annotations
	for _, sp := range snapshotPolicies(policies) {
		id, po := sp.id, sp.policy
		result, err := po.eval.Eval(env)
		if err != nil {
			diag.Errors = append(diag.Errors, DiagnosticError{PolicyID: id, Position: po.Position(), Message: err.Error()})
			continue
		}
		if !result {
			continue
		}
		if po.Effect() == Forbid {
			forbids = append(forbids, DiagnosticReason{PolicyID: id, Position: po.Position()})
		} else {
			permits = append(permits, DiagnosticReason{PolicyID: id, Position: po.Position()})
		}
	}
	if len(forbids) > 0 {
		diag.Reasons = forbids
		return Deny, diag
	}
	if len(permits) > 0 {
		diag.Reasons = permits
		return Allow, diag
	}
	return Deny, diag
}
