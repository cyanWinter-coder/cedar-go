package cedar_test

import (
	"testing"

	"github.com/cedar-policy/cedar-go"
	"github.com/cedar-policy/cedar-go/internal/testutil"
)

func TestPolicySlice(t *testing.T) {
	t.Parallel()

	policiesStr := `permit (
    principal,
    action == Action::"editPhoto",
    resource
)
when { resource.owner == principal };

forbid (
    principal in Groups::"bannedUsers",
    action,
    resource
);`

	policies, err := cedar.NewPolicyListFromBytes("", []byte(policiesStr))
	testutil.OK(t, err)
	testutil.Equals(t, string(policies.MarshalCedar()), policiesStr)
}

func TestParsePolicyList(t *testing.T) {
	t.Parallel()

	document := `permit (principal, action, resource);
forbid (principal == , action, resource);
permit (principal, action, resource) when { true && };`

	policies, diags := cedar.ParsePolicyList("policies.cedar", []byte(document))
	// the two malformed policies do not block the valid one
	testutil.Equals(t, len(policies), 1)
	testutil.Equals(t, len(diags), 3)

	// diagnostics carry the policy index, a stable line/column range, and
	// the file name
	testutil.Equals(t, diags[0].PolicyIndex, 1)
	testutil.Equals(t, diags[0].Position.Filename, "policies.cedar")
	testutil.Equals(t, diags[0].Position.Line, 2)
	testutil.Equals(t, diags[0].Position.Column, 24)
	testutil.Equals(t, diags[0].EndPosition.Line, 2)
	testutil.Equals(t, diags[0].EndPosition.Column, 30)
	testutil.Equals(t, diags[0].Message, "expected ident")
	testutil.Equals(t, diags[0].String(), "policy 1: policies.cedar:2:24: expected ident")

	testutil.Equals(t, diags[1].PolicyIndex, 1)
	testutil.Equals(t, diags[1].Position.Line, 2)

	testutil.Equals(t, diags[2].PolicyIndex, 2)
	testutil.Equals(t, diags[2].Position.Line, 3)

	// the valid policy is equivalent to one parsed on its own
	want, err := cedar.NewPolicyListFromBytes("", []byte(`permit (principal, action, resource);`))
	testutil.OK(t, err)
	testutil.Equals(t, policies.MarshalCedar(), want.MarshalCedar())

	// diagnostics are deterministic
	_, diags2 := cedar.ParsePolicyList("policies.cedar", []byte(document))
	testutil.Equals(t, diags2, diags)
}
