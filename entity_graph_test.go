package cedar_test

import (
	"testing"

	"github.com/go-json-experiment/json"

	"github.com/cedar-policy/cedar-go"
	"github.com/cedar-policy/cedar-go/internal/testutil"
	"github.com/cedar-policy/cedar-go/types"
)

func TestEntityLoadErrorAliases(t *testing.T) {
	t.Parallel()
	testutil.Equals(t, cedar.ErrDuplicateKey == types.ErrDuplicateKey, true)
	testutil.Equals(t, cedar.ErrUnknownEntityType == types.ErrUnknownEntityType, true)
	testutil.Equals(t, cedar.ErrUnknownExtension == types.ErrUnknownExtension, true)
	testutil.Equals(t, cedar.ErrInvalidValue == types.ErrInvalidValue, true)
	testutil.Equals(t, cedar.ErrMissingEntityReference == types.ErrMissingEntityReference, true)

	_, errs := cedar.LoadEntities([]byte(`[{"uid":{"type":"User","id":"a"},"parents":[{"type":"Group","id":"g"}],"attrs":{}}]`))
	testutil.ErrorIs(t, errs.Err(), cedar.ErrMissingEntityReference)
}

// TestEntityGraphAuthorize verifies that authorization with a loaded
// EntityGraph gives the same results as with the equivalent EntityMap.
func TestEntityGraphAuthorize(t *testing.T) {
	t.Parallel()
	ps, err := cedar.NewPolicySetFromBytes("policy.cedar", []byte(`
		permit(principal == User::"alice", action, resource)
			when { principal in Group::"admins" && resource.owner == principal };
		forbid(principal, action == Action::"delete", resource);
	`))
	testutil.OK(t, err)

	entitiesJSON := `[
		{"uid":{"type":"Group","id":"admins"},"parents":[],"attrs":{}},
		{"uid":{"type":"User","id":"alice"},"parents":[{"type":"Group","id":"admins"}],"attrs":{}},
		{"uid":{"type":"Doc","id":"d1"},"parents":[],"attrs":{"owner":{"__entity":{"type":"User","id":"alice"}}}}
	]`
	graph, errs := cedar.LoadEntities([]byte(entitiesJSON))
	testutil.FatalIf(t, errs != nil, "unexpected errors: %v", errs)
	var entityMap cedar.EntityMap
	testutil.OK(t, json.Unmarshal([]byte(entitiesJSON), &entityMap))

	req := cedar.Request{
		Principal: cedar.NewEntityUID("User", "alice"),
		Action:    cedar.NewEntityUID("Action", "read"),
		Resource:  cedar.NewEntityUID("Doc", "d1"),
	}
	wantDecision, wantDiag := cedar.Authorize(ps, entityMap, req)
	gotDecision, gotDiag := cedar.Authorize(ps, graph, req)
	testutil.Equals(t, gotDecision, wantDecision)
	testutil.Equals(t, gotDiag, wantDiag)
	testutil.Equals(t, gotDecision, cedar.Allow)

	// Freezing an EntityMap gives the same results too.
	frozen, freezeErrs := cedar.FreezeEntities(entityMap)
	testutil.FatalIf(t, freezeErrs != nil, "unexpected errors: %v", freezeErrs)
	gotDecision, gotDiag = cedar.Authorize(ps, frozen, req)
	testutil.Equals(t, gotDecision, wantDecision)
	testutil.Equals(t, gotDiag, wantDiag)
}
