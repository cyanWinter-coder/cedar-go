package cedar

import (
	"cmp"
	"context"
	"slices"

	"github.com/cedar-policy/cedar-go/internal/eval"
	"github.com/cedar-policy/cedar-go/types"
)

// Outcome is the terminal state of an [AuthorizeContext] call. Unlike the
// boolean [Decision], it keeps the four non-allow ways an authorization can
// end distinct from one another:
//
//   - [OutcomeDeny]: every in-scope policy was evaluated to completion and no
//     permit matched (or a forbid matched), so the deny is fully determined.
//   - [OutcomeCancelled]: the request's context ended before every policy had
//     been evaluated; the unevaluated policies are listed in
//     [AuthorizationDiagnostic.UnevaluatedPolicies].
//   - [OutcomeEntitiesMissing]: one or more evaluated policies referenced an
//     entity absent from the supplied entities; the missing entities and the
//     policies that needed them are reported in
//     [AuthorizationDiagnostic.MissingEntities].
//   - [OutcomeEvaluationError]: one or more evaluated policies failed for a
//     reason other than a missing entity, reported through
//     [AuthorizationDiagnostic.Errors].
type Outcome int

const (
	// OutcomeAllow means at least one permit policy matched and no forbid
	// policy matched.
	OutcomeAllow Outcome = iota

	// OutcomeDeny means all policies were evaluated and the deterministic
	// Cedar decision is deny.
	OutcomeDeny

	// OutcomeCancelled means the context ended before evaluation finished.
	// Policies not yet evaluated are reported as unevaluated, never as
	// permits or forbids.
	OutcomeCancelled

	// OutcomeEntitiesMissing means evaluation completed, but at least one
	// policy needed an entity that was not supplied.
	OutcomeEntitiesMissing

	// OutcomeEvaluationError means evaluation completed, but at least one
	// policy failed with an evaluation error other than a missing entity.
	OutcomeEvaluationError
)

// String returns a stable textual name for the outcome, suitable for logging.
func (o Outcome) String() string {
	switch o {
	case OutcomeAllow:
		return "allow"
	case OutcomeDeny:
		return "deny"
	case OutcomeCancelled:
		return "cancelled"
	case OutcomeEntitiesMissing:
		return "entities_missing"
	case OutcomeEvaluationError:
		return "evaluation_error"
	default:
		return "unknown"
	}
}

// A MissingEntity pairs an entity that could not be resolved with the ID of
// the policy whose evaluation needed it.
type MissingEntity struct {
	// Entity is the EntityUID that was absent from the supplied entities.
	Entity types.EntityUID `json:"entity"`

	// PolicyID identifies the policy whose evaluation referenced Entity.
	PolicyID PolicyID `json:"policy"`

	// Position is the position of the referencing policy within its source
	// document, when available.
	Position Position `json:"position"`
}

// AuthorizationDiagnostic details why an [AuthorizeContext] call reached its
// [Outcome]. Every slice only describes policies from the single fixed
// snapshot the authorization evaluated, so the diagnostic is consistent with
// the returned outcome.
type AuthorizationDiagnostic struct {
	// MatchedPolicies are the policies that evaluated to true. When the
	// outcome is OutcomeAllow these are the permit reasons; when a forbid
	// matched these are the forbid reasons. It is empty for every other
	// outcome.
	MatchedPolicies []DiagnosticReason `json:"matchedPolicies,omitempty"`

	// Errors holds the non-entity-missing evaluation errors, one per failed
	// policy. Entity-missing failures are reported separately in
	// MissingEntities.
	Errors []DiagnosticError `json:"errors,omitempty"`

	// MissingEntities holds one entry per policy that referenced an entity
	// absent from the supplied entities, including the offending EntityUID.
	MissingEntities []MissingEntity `json:"missingEntities,omitempty"`

	// UnevaluatedPolicies lists the snapshot policies that had not been
	// evaluated when the context ended. It is only populated for
	// OutcomeCancelled. An unevaluated policy is never counted as a permit,
	// a forbid, or an error.
	UnevaluatedPolicies []PolicyID `json:"unevaluatedPolicies,omitempty"`
}

// AuthorizeContext evaluates the policies against the entities and request,
// honoring ctx for cancellation.
//
// The policies are snapshotted exactly once before any policy runs, so
// concurrent mutations of a [PolicySet] during the call can neither change
// which policies are evaluated nor mix versions within the diagnostic.
//
// Evaluation follows these rules:
//
//   - If a forbid policy evaluates to true, the deny is deterministic and
//     OutcomeDeny is returned immediately; remaining policies are not
//     evaluated, but that is not reported as cancellation.
//   - ctx is checked between policies. If it has ended, evaluation stops and
//     OutcomeCancelled is returned with every not-yet-evaluated policy listed
//     as unevaluated. A policy already fully evaluated keeps what is known
//     about it: its evaluation errors and missing-entity records remain in the
//     diagnostic, but no permit or forbid is claimed as a decision.
//   - A policy whose evaluation references an entity not present in entities
//     is recorded under MissingEntities, never flattened into Errors or into
//     the decision.
//   - Any other evaluation error is recorded under Errors.
//   - Policies that evaluate to false contribute nothing.
//
// After every policy has run, the outcome is OutcomeAllow if a permit
// matched, otherwise OutcomeEntitiesMissing if any entity was missing,
// otherwise OutcomeEvaluationError if any evaluation error occurred, and
// otherwise OutcomeDeny.
//
// A nil ctx is treated as [context.Background]. A nil entities argument is
// treated as an empty [types.EntityMap].
func AuthorizeContext(ctx context.Context, policies PolicyIterator, entities types.EntityGetter, req Request) (Outcome, AuthorizationDiagnostic) {
	if ctx == nil {
		ctx = context.Background()
	}
	if entities == nil {
		var zero types.EntityMap
		entities = zero
	}

	snapshot := snapshotPolicies(policies)

	// A context already ended before evaluation starts means every policy is
	// unevaluated; nothing has been claimed as allow or deny.
	if err := ctx.Err(); err != nil {
		return OutcomeCancelled, AuthorizationDiagnostic{UnevaluatedPolicies: snapshotIDs(snapshot)}
	}

	env := eval.Env{
		Entities:  entities,
		Principal: req.Principal,
		Action:    req.Action,
		Resource:  req.Resource,
		Context:   req.Context,
	}

	var diag AuthorizationDiagnostic
	var permits []DiagnosticReason
	for i, sp := range snapshot {
		result, err := sp.policy.eval.Eval(env)
		switch err {
		case nil:
			if result {
				reason := DiagnosticReason{PolicyID: sp.id, Position: sp.policy.Position()}
				if sp.policy.Effect() == Forbid {
					// A matched forbid is a deterministic deny regardless of
					// anything still unevaluated: return it at once. Errors and
					// missing entities already encountered stay in the diagnostic.
					diag.MatchedPolicies = append(diag.MatchedPolicies, reason)
					return OutcomeDeny, diag
				}
				permits = append(permits, reason)
			}
		default:
			if missing, ok := eval.AsEntityNotExistError(err); ok {
				diag.MissingEntities = append(diag.MissingEntities, MissingEntity{
					Entity:   missing.Entity,
					PolicyID: sp.id,
					Position: sp.policy.Position(),
				})
				break
			}
			diag.Errors = append(diag.Errors, DiagnosticError{
				PolicyID: sp.id,
				Position: sp.policy.Position(),
				Message:  err.Error(),
			})
		}

		// Check for cancellation only between policies, so a policy that
		// started always finishes with an intact result.
		if ctx.Err() != nil {
			diag.UnevaluatedPolicies = snapshotIDs(snapshot[i+1:])
			return OutcomeCancelled, diag
		}
	}

	if len(permits) > 0 {
		diag.MatchedPolicies = permits
		return OutcomeAllow, diag
	}
	if len(diag.MissingEntities) > 0 {
		return OutcomeEntitiesMissing, diag
	}
	if len(diag.Errors) > 0 {
		return OutcomeEvaluationError, diag
	}
	return OutcomeDeny, diag
}

// snapshotPolicy is one entry of the immutable view an authorization runs
// against, in deterministic ID order.
type snapshotPolicy struct {
	id     PolicyID
	policy *Policy
}

// snapshotPolicies collects the policies iterator's current contents once and
// sorts them by ID so iteration order and diagnostics are stable.
func snapshotPolicies(policies PolicyIterator) []snapshotPolicy {
	snapshot := make([]snapshotPolicy, 0)
	for id, p := range policies.All() {
		snapshot = append(snapshot, snapshotPolicy{id: id, policy: p})
	}
	slices.SortFunc(snapshot, func(a, b snapshotPolicy) int {
		return cmp.Compare(a.id, b.id)
	})
	return snapshot
}

func snapshotIDs(snapshot []snapshotPolicy) []PolicyID {
	ids := make([]PolicyID, len(snapshot))
	for i, sp := range snapshot {
		ids[i] = sp.id
	}
	return ids
}
