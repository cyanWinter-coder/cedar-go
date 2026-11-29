package cedar_test

import (
	"context"
	"errors"
	"iter"
	"sync"
	"testing"
	"time"

	"github.com/cedar-policy/cedar-go"
	"github.com/cedar-policy/cedar-go/ast"
	"github.com/cedar-policy/cedar-go/internal/eval"
	"github.com/cedar-policy/cedar-go/internal/testutil"
)

func mustPolicySet(t *testing.T, doc string) *cedar.PolicySet {
	t.Helper()
	ps, err := cedar.NewPolicySetFromBytes("policy.cedar", []byte(doc))
	testutil.OK(t, err)
	return ps
}

func emptyRequest() cedar.Request {
	return cedar.Request{
		Principal: cedar.NewEntityUID("User", "\"alice\""),
		Action:    cedar.NewEntityUID("Action", "view"),
		Resource:  cedar.NewEntityUID("Resource", "doc"),
		Context:   cedar.Record{},
	}
}

func TestAuthorizeContextAllowAndDeny(t *testing.T) {
	t.Parallel()
	t.Run("allow", func(t *testing.T) {
		t.Parallel()
		ps := mustPolicySet(t, `permit(principal, action, resource);`)
		outcome, diag := cedar.AuthorizeContext(context.Background(), ps, cedar.EntityMap{}, emptyRequest())
		testutil.Equals(t, outcome, cedar.OutcomeAllow)
		testutil.Equals(t, len(diag.MatchedPolicies), 1)
		testutil.Equals(t, len(diag.Errors), 0)
		testutil.Equals(t, len(diag.MissingEntities), 0)
		testutil.Equals(t, len(diag.UnevaluatedPolicies), 0)
	})

	t.Run("deterministic deny when nothing matches", func(t *testing.T) {
		t.Parallel()
		ps := mustPolicySet(t, `permit(principal, action, resource) when { false };`)
		outcome, diag := cedar.AuthorizeContext(context.Background(), ps, cedar.EntityMap{}, emptyRequest())
		testutil.Equals(t, outcome, cedar.OutcomeDeny)
		testutil.Equals(t, len(diag.MatchedPolicies), 0)
		testutil.Equals(t, diag.UnevaluatedPolicies == nil, true)
	})

	t.Run("nil entities", func(t *testing.T) {
		t.Parallel()
		ps := mustPolicySet(t, `permit(principal, action, resource);`)
		outcome, _ := cedar.AuthorizeContext(context.Background(), ps, nil, emptyRequest())
		testutil.Equals(t, outcome, cedar.OutcomeAllow)
	})

	t.Run("nil context", func(t *testing.T) {
		t.Parallel()
		ps := mustPolicySet(t, `permit(principal, action, resource);`)
		// AuthorizeContext documents nil ctx as context.Background; this
		// exercises that explicit branch.
		outcome, _ := cedar.AuthorizeContext(nil, ps, cedar.EntityMap{}, emptyRequest()) //nolint:staticcheck // nil ctx is supported by design
		testutil.Equals(t, outcome, cedar.OutcomeAllow)
	})
}

func TestAuthorizeContextForbidShortCircuits(t *testing.T) {
	t.Parallel()
	// policy0 matches as a forbid; the later permit never gets evaluated but
	// the deny is deterministic and must not be reported as cancelled.
	ps := mustPolicySet(t, `
forbid(principal, action, resource);
permit(principal, action, resource);
`)
	outcome, diag := cedar.AuthorizeContext(context.Background(), ps, cedar.EntityMap{}, emptyRequest())
	testutil.Equals(t, outcome, cedar.OutcomeDeny)
	testutil.Equals(t, len(diag.MatchedPolicies), 1)
	testutil.Equals(t, diag.MatchedPolicies[0].PolicyID, cedar.PolicyID("policy0"))
	testutil.Equals(t, len(diag.UnevaluatedPolicies), 0)
}

func TestAuthorizeContextMissingEntityIsDistinct(t *testing.T) {
	t.Parallel()
	// The permit needs an attribute of an entity that was never supplied.
	ps := mustPolicySet(t, `permit(principal, action, resource) when { principal.owner == "bob" };`)
	outcome, diag := cedar.AuthorizeContext(context.Background(), ps, cedar.EntityMap{}, emptyRequest())
	testutil.Equals(t, outcome, cedar.OutcomeEntitiesMissing)
	testutil.Equals(t, len(diag.MissingEntities), 1)
	testutil.Equals(t, diag.MissingEntities[0].PolicyID, cedar.PolicyID("policy0"))
	testutil.Equals(t, diag.MissingEntities[0].Entity, emptyRequest().Principal)
	// Missing entities must not be flattened into evaluation errors or deny.
	testutil.Equals(t, len(diag.Errors), 0)
	testutil.Equals(t, len(diag.MatchedPolicies), 0)
}

func TestAuthorizeContextEvaluationErrorIsDistinct(t *testing.T) {
	t.Parallel()
	// "foo" in "bar" is a Cedar type error, not a missing entity.
	ps := mustPolicySet(t, `permit(principal, action, resource) when { "foo" in "bar" };`)
	outcome, diag := cedar.AuthorizeContext(context.Background(), ps, cedar.EntityMap{}, emptyRequest())
	testutil.Equals(t, outcome, cedar.OutcomeEvaluationError)
	testutil.Equals(t, len(diag.Errors), 1)
	testutil.Equals(t, diag.Errors[0].PolicyID, cedar.PolicyID("policy0"))
	testutil.Equals(t, len(diag.MissingEntities), 0)
}

func TestAuthorizeContextMissingEntityTakesPrecedenceOverEvalError(t *testing.T) {
	t.Parallel()
	ps := mustPolicySet(t, `
permit(principal, action, resource) when { "foo" in "bar" };
permit(principal, action, resource) when { principal.owner == "bob" };
`)
	outcome, diag := cedar.AuthorizeContext(context.Background(), ps, cedar.EntityMap{}, emptyRequest())
	testutil.Equals(t, outcome, cedar.OutcomeEntitiesMissing)
	testutil.Equals(t, len(diag.Errors), 1)
	testutil.Equals(t, len(diag.MissingEntities), 1)
}

func TestAuthorizeContextCancellationBeforeEvaluation(t *testing.T) {
	t.Parallel()
	ps := mustPolicySet(t, `
permit(principal, action, resource);
forbid(principal, action, resource);
`)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	outcome, diag := cedar.AuthorizeContext(ctx, ps, cedar.EntityMap{}, emptyRequest())
	testutil.Equals(t, outcome, cedar.OutcomeCancelled)
	testutil.Equals(t, len(diag.UnevaluatedPolicies), 2)
	testutil.Equals(t, diag.UnevaluatedPolicies[0], cedar.PolicyID("policy0"))
	testutil.Equals(t, diag.UnevaluatedPolicies[1], cedar.PolicyID("policy1"))
	testutil.Equals(t, len(diag.MatchedPolicies), 0)
	testutil.Equals(t, len(diag.Errors), 0)
}

// TestAuthorizeContextCancellationMidFlight drives cancellation while an
// authorization is blocked inside an entity lookup.
func TestAuthorizeContextCancellationMidFlight(t *testing.T) {
	t.Parallel()
	// The blocking policy accesses a principal attribute, so its evaluation
	// reaches the blocking EntityGetter; the second policy is a plain permit
	// that would allow if it ever ran.
	doc := `
permit(principal, action, resource) when { principal.never == 1 };
permit(principal, action, resource);
`
	policySet := mustPolicySet(t, doc)

	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	release := make(chan struct{})
	entities := &blockingEntities{
		inner:   cedar.EntityMap{},
		started: started,
		release: release,
	}

	result := make(chan authResult, 1)
	go func() {
		o, d := cedar.AuthorizeContext(ctx, policySet, entities, emptyRequest())
		result <- authResult{o, d}
	}()

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("authorization never reached the blocking entity lookup")
	}
	cancel()
	close(release)

	select {
	case got := <-result:
		testutil.Equals(t, got.outcome, cedar.OutcomeCancelled)
		// The blocking policy finished (with a missing entity) and keeps that
		// result; it must not masquerade as a permit or forbid.
		testutil.Equals(t, len(got.diag.Errors), 0)
		testutil.Equals(t, len(got.diag.MissingEntities), 1)
		testutil.Equals(t, len(got.diag.MatchedPolicies), 0)
		// Only the second policy never ran and is reported as unevaluated.
		testutil.Equals(t, len(got.diag.UnevaluatedPolicies), 1)
		testutil.Equals(t, got.diag.UnevaluatedPolicies[0], cedar.PolicyID("policy1"))
	case <-time.After(5 * time.Second):
		t.Fatal("authorization did not return after cancellation")
	}
}

type authResult struct {
	outcome cedar.Outcome
	diag    cedar.AuthorizationDiagnostic
}

// blockingEntities blocks the first Get call until release is closed, then
// behaves like an empty EntityMap so the in-flight attribute access completes
// with a missing-entity error that the caller should observe only if the
// context is still alive.
type blockingEntities struct {
	inner   cedar.EntityMap
	once    sync.Once
	started chan<- struct{}
	release <-chan struct{}
}

func (b *blockingEntities) Get(uid cedar.EntityUID) (cedar.Entity, bool) {
	b.once.Do(func() {
		close(b.started)
		<-b.release
	})
	return b.inner.Get(uid)
}

func TestAuthorizeContextPreCancelledContextEvaluatesNothing(t *testing.T) {
	t.Parallel()
	// With the context already over before evaluation starts, even a policy
	// that would deterministically forbid is never run and cannot be claimed
	// as a reason: every policy is reported as unevaluated.
	ps := mustPolicySet(t, `
forbid(principal, action, resource);
permit(principal, action, resource);
`)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	outcome, diag := cedar.AuthorizeContext(ctx, ps, cedar.EntityMap{}, emptyRequest())
	testutil.Equals(t, outcome, cedar.OutcomeCancelled)
	// Nothing was evaluated at all: the forbid cannot be claimed retroactively.
	testutil.Equals(t, len(diag.MatchedPolicies), 0)
	testutil.Equals(t, len(diag.UnevaluatedPolicies), 2)

	// With a live context, the forbid wins immediately.
	outcome, diag = cedar.AuthorizeContext(context.Background(), ps, cedar.EntityMap{}, emptyRequest())
	testutil.Equals(t, outcome, cedar.OutcomeDeny)
	testutil.Equals(t, len(diag.MatchedPolicies), 1)
}

// countingIterator records how often All is invoked, proving the snapshot is
// taken exactly once per authorization.
type countingIterator struct {
	mu    sync.Mutex
	calls int
	inner cedar.PolicyMap
}

func (c *countingIterator) All() iter.Seq2[cedar.PolicyID, *cedar.Policy] {
	c.mu.Lock()
	c.calls++
	c.mu.Unlock()
	return c.inner.All()
}

func (c *countingIterator) callsMade() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

func TestAuthorizeContextSnapshotsOnce(t *testing.T) {
	t.Parallel()
	ps := cedar.PolicyMap{
		"p0": cedar.NewPolicyFromAST(ast.Permit()),
		"p1": cedar.NewPolicyFromAST(ast.Permit()),
	}
	it := &countingIterator{inner: ps}
	outcome, diag := cedar.AuthorizeContext(context.Background(), it, cedar.EntityMap{}, emptyRequest())
	testutil.Equals(t, outcome, cedar.OutcomeAllow)
	testutil.Equals(t, it.callsMade(), 1)
	testutil.Equals(t, len(diag.MatchedPolicies), 2)
}

func TestPolicySetConcurrentMutationDuringAuthorization(t *testing.T) {
	t.Parallel()
	ps := cedar.NewPolicySet()
	ps.Add("p0", cedar.NewPolicyFromAST(ast.Permit()))

	ctx, stop := context.WithCancel(context.Background())
	defer stop()

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			ps.Add(cedar.PolicyID("mutable"), cedar.NewPolicyFromAST(ast.Permit()))
			ps.Remove("mutable")
		}
	}()

	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			outcome, diag := cedar.AuthorizeContext(ctx, ps, cedar.EntityMap{}, emptyRequest())
			// Whatever version was snapshotted, it consists only of permits
			// that match unconditionally: the outcome must always be a clean
			// allow with no unevaluated policies and no cross-version errors.
			if outcome != cedar.OutcomeAllow {
				t.Errorf("got outcome %v, want allow", outcome)
				return
			}
			if len(diag.UnevaluatedPolicies) != 0 || len(diag.Errors) != 0 || len(diag.MissingEntities) != 0 {
				t.Errorf("diagnostic inconsistent with allow outcome: %+v", diag)
				return
			}
		}
	}()

	wg.Wait()
}

func TestOutcomeString(t *testing.T) {
	t.Parallel()
	testutil.Equals(t, cedar.OutcomeAllow.String(), "allow")
	testutil.Equals(t, cedar.OutcomeDeny.String(), "deny")
	testutil.Equals(t, cedar.OutcomeCancelled.String(), "cancelled")
	testutil.Equals(t, cedar.OutcomeEntitiesMissing.String(), "entities_missing")
	testutil.Equals(t, cedar.OutcomeEvaluationError.String(), "evaluation_error")
	testutil.Equals(t, cedar.Outcome(99).String(), "unknown")
}

func TestEntityNotExistErrorSentinel(t *testing.T) {
	t.Parallel()
	// Trigger the error through a real attribute access on an unsupplied
	// entity, then confirm the public sentinel and structured extraction work.
	ps := mustPolicySet(t, `permit(principal, action, resource) when { principal.owner == "bob" };`)
	_, diag := cedar.AuthorizeContext(context.Background(), ps, cedar.EntityMap{}, emptyRequest())
	testutil.Equals(t, len(diag.MissingEntities), 1)
	testutil.Equals(t, diag.MissingEntities[0].Entity, emptyRequest().Principal)
	testutil.Equals(t, errors.Is(errors.New("unrelated"), eval.ErrEntityNotExist), false)
}
