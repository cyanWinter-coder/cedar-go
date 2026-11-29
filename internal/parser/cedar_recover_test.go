package parser_test

import (
	"strings"
	"testing"

	"github.com/cedar-policy/cedar-go/internal/parser"
	"github.com/cedar-policy/cedar-go/internal/scanner"
	"github.com/cedar-policy/cedar-go/internal/testutil"
)

func pos(line, col int) scanner.Position {
	return scanner.Position{Line: line, Column: col}
}

func TestParsePoliciesRecovery(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name           string
		in             string
		wantPolicies   int
		wantDiags      []parser.Diagnostic
		wantDiagPrefix []string // checked when wantDiags is nil
	}{
		{
			"multiple errors within one policy",
			`permit (principal == User, action == 42, resource) when { true && } unless { x };`,
			0,
			[]parser.Diagnostic{
				{PolicyIndex: 0, Position: pos(1, 28), EndPosition: pos(1, 34), Token: "action", Message: "exact got , want ::", Kind: parser.DiagnosticParse},
				{PolicyIndex: 0, Position: pos(1, 50), EndPosition: pos(1, 51), Token: ")", Message: "exact got resource want action", Kind: parser.DiagnosticParse},
				{PolicyIndex: 0, Position: pos(1, 69), EndPosition: pos(1, 75), Token: "unless", Message: "invalid primary", Kind: parser.DiagnosticParse},
				{PolicyIndex: 0, Position: pos(1, 80), EndPosition: pos(1, 81), Token: "}", Message: "invalid primary", Kind: parser.DiagnosticParse},
			},
			nil,
		},
		{
			"bad policy does not block other policies",
			"permit (principal, action, resource);\nforbid (principal == , action, resource);\npermit (principal, action, resource) when { true };",
			2,
			[]parser.Diagnostic{
				{PolicyIndex: 1, Position: pos(2, 24), EndPosition: pos(2, 30), Token: "action", Message: "expected ident", Kind: parser.DiagnosticParse},
				{PolicyIndex: 1, Position: pos(2, 40), EndPosition: pos(2, 41), Token: ")", Message: "exact got resource want action", Kind: parser.DiagnosticParse},
			},
			nil,
		},
		{
			"missing semicolon does not block next policy",
			"permit (principal, action, resource)\npermit (principal, action, resource);",
			1,
			[]parser.Diagnostic{
				{PolicyIndex: 0, Position: pos(2, 1), EndPosition: pos(2, 7), Token: "permit", Message: "expected ;", Kind: parser.DiagnosticParse},
			},
			nil,
		},
		{
			"error position after comment and escaped string",
			"// comment\npermit (principal, action, resource) when { \"a\\n\\tb\" == x };",
			0,
			[]parser.Diagnostic{
				{PolicyIndex: 0, Position: pos(2, 59), EndPosition: pos(2, 60), Token: "}", Message: "invalid primary", Kind: parser.DiagnosticParse},
			},
			nil,
		},
		{
			"scan error reported once and attributed to its policy",
			"permit (principal, action, resource);\npermit (principal, action, resource == Foo::\"a\\qb\");",
			1,
			[]parser.Diagnostic{
				{PolicyIndex: 1, Position: pos(2, 48), EndPosition: pos(2, 48), Message: "invalid char escape", Kind: parser.DiagnosticScan},
			},
			nil,
		},
		{
			"unterminated string invalidates only its policy",
			"permit (principal, action, resource == Foo::\"abc);\npermit (principal, action, resource);",
			0,
			nil,
			[]string{"literal not terminated"},
		},
		{
			"garbage before first policy",
			"xyz permit (principal, action, resource);",
			1,
			[]parser.Diagnostic{
				{PolicyIndex: 0, Position: pos(1, 5), EndPosition: pos(1, 11), Token: "permit", Message: "unexpected effect: xyz", Kind: parser.DiagnosticParse},
			},
			nil,
		},
		{
			"annotation error recovers to next annotation",
			"@foo(123) @bar(\"x\") permit (principal, action, resource);",
			0,
			[]parser.Diagnostic{
				{PolicyIndex: 0, Position: pos(1, 9), EndPosition: pos(1, 10), Token: ")", Message: "expected string", Kind: parser.DiagnosticParse},
			},
			nil,
		},
		{
			"annotation error recovers to effect",
			"@foo(123) permit (principal, action, resource);",
			0,
			[]parser.Diagnostic{
				{PolicyIndex: 0, Position: pos(1, 9), EndPosition: pos(1, 10), Token: ")", Message: "expected string", Kind: parser.DiagnosticParse},
			},
			nil,
		},
		{
			"annotation of next policy does not get consumed",
			"permit (principal, action, resource) @foo(\"x\") permit (principal, action, resource);",
			1,
			[]parser.Diagnostic{
				{PolicyIndex: 0, Position: pos(1, 38), EndPosition: pos(1, 39), Token: "@", Message: "expected ;", Kind: parser.DiagnosticParse},
			},
			nil,
		},
		{
			"double comma after resource",
			"permit (principal, action, resource == , ,);",
			0,
			[]parser.Diagnostic{
				{PolicyIndex: 0, Position: pos(1, 42), EndPosition: pos(1, 43), Token: ",", Message: "expected ident", Kind: parser.DiagnosticParse},
			},
			nil,
		},
		{
			"invalid integer literal",
			"permit (principal, action, resource) when { 9223372036854775808 == 1 };",
			0,
			[]parser.Diagnostic{
				{PolicyIndex: 0, Position: pos(1, 45), EndPosition: pos(1, 64), Token: "9223372036854775808", Message: `strconv.ParseInt: parsing "9223372036854775808": value out of range`, Kind: parser.DiagnosticValue},
			},
			nil,
		},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			policies, diags := parser.ParsePolicies([]byte(tt.in))
			testutil.Equals(t, len(policies), tt.wantPolicies)
			if tt.wantDiags != nil {
				testutil.Equals(t, len(diags), len(tt.wantDiags))
				for i, want := range tt.wantDiags {
					got := diags[i]
					testutil.Equals(t, got.PolicyIndex, want.PolicyIndex)
					testutil.Equals(t, got.Position.Line, want.Position.Line)
					testutil.Equals(t, got.Position.Column, want.Position.Column)
					testutil.Equals(t, got.EndPosition.Line, want.EndPosition.Line)
					testutil.Equals(t, got.EndPosition.Column, want.EndPosition.Column)
					testutil.Equals(t, got.Token, want.Token)
					testutil.Equals(t, got.Message, want.Message)
					testutil.Equals(t, got.Kind, want.Kind)
					testutil.FatalIf(t, got.String() == "", "diagnostic %d has empty message", i)
				}
			}
			for i, prefix := range tt.wantDiagPrefix {
				testutil.FatalIf(t, len(diags) <= i, "missing diagnostic %d in %v", i, diags)
				testutil.FatalIf(t, !strings.Contains(diags[i].Message, prefix), "diagnostic %d: got %q want substring %q", i, diags[i].Message, prefix)
			}
		})
	}
}

func TestParsePoliciesTruncated(t *testing.T) {
	t.Parallel()
	// A truncated input must not cause the parser to fabricate tokens: each
	// input produces a single diagnostic at the EOF position with an empty
	// token, and parsing terminates.
	truncations := []string{
		"permit",
		"permit (",
		"permit (principal",
		"permit (principal,",
		"permit (principal, action, resource",
		"permit (principal, action, resource)",
		"permit (principal, action, resource) when",
		"permit (principal, action, resource) when {",
		"permit (principal, action, resource) when { true &&",
		"@foo(",
	}
	for _, in := range truncations {
		in := in
		t.Run(in, func(t *testing.T) {
			t.Parallel()
			policies, diags := parser.ParsePolicies([]byte(in))
			testutil.Equals(t, len(policies), 0)
			testutil.Equals(t, len(diags), 1)
			d := diags[0]
			testutil.Equals(t, d.PolicyIndex, 0)
			testutil.Equals(t, d.Token, "")
			// the diagnostic is at the EOF position: end of the input
			testutil.Equals(t, d.Position.Offset, len(in))
			testutil.Equals(t, d.EndPosition, d.Position)
		})
	}
}

func TestParsePoliciesDeterministic(t *testing.T) {
	t.Parallel()
	in := "permit (principal == User, action, resource);\nforbid (principal, action, resource == Foo::\"a\\qb\");\npermit (principal, action, resource) when { true && };\npermit (principal, action, resource);"
	_, want := parser.ParsePolicies([]byte(in))
	for i := 0; i < 10; i++ {
		_, got := parser.ParsePolicies([]byte(in))
		testutil.Equals(t, got, want)
	}
}

func TestParsePoliciesValidEquivalence(t *testing.T) {
	t.Parallel()
	// For valid inputs, ParsePolicies must produce the same policies as the
	// strict parser and no diagnostics.
	valid := []string{
		`permit (principal, action, resource);`,
		`forbid (principal, action, resource);`,
		"@foo(\"bar\") permit (principal, action, resource);",
		"@foo @bar(\"baz\") permit (principal, action, resource);",
		"permit (principal == User::\"alice\", action == Action::\"view\", resource == Photo::\"pic\");",
		"permit (principal is User, action, resource is Photo);",
		"permit (principal is User in Group::\"g\", action, resource);",
		"permit (principal in Group::\"g\", action in Action::\"a\", resource in Folder::\"f\");",
		"permit (principal, action in [Action::\"a\", Action::\"b\"], resource);",
		"permit (principal, action, resource) when { true };",
		"permit (principal, action, resource) unless { false };",
		"permit (principal, action, resource) when { 1 + 2 * 3 == 7 && !false };",
		"permit (principal, action, resource) when { if true then 1 else 2 };",
		"permit (principal, action, resource) when { principal has name };",
		"permit (principal, action, resource) when { \"bananas\" like \"*nan*\" };",
		"permit (principal, action, resource) when { {name: \"bob\"} has name };",
		"permit (principal, action, resource) when { [1, 2, 3].contains(2) };",
		"permit (principal, action, resource) when { principal is User };",
		"permit (principal, action, resource) when { context.ip.isIpv4() };",
		"// a comment\npermit /* another\ncomment */ (principal, action, resource) when { \"a\\n\\tb\" == \"a\\n\\tb\" };",
		"permit (principal, action, resource,);",
		"permit (principal, action, resource);\n\npermit (principal, action, resource) when { true };",
	}
	for _, in := range valid {
		in := in
		t.Run(in, func(t *testing.T) {
			t.Parallel()
			policies, diags := parser.ParsePolicies([]byte(in))
			testutil.Equals(t, len(diags), 0)

			var want parser.PolicySlice
			testutil.OK(t, want.UnmarshalCedar([]byte(in)))
			testutil.Equals(t, len(policies), len(want))
			for i := range want {
				testutil.Equals(t, policies[i], want[i])
			}
		})
	}
}

func TestParsePoliciesFirstErrorCompat(t *testing.T) {
	t.Parallel()
	// UnmarshalCedar keeps reporting the first error exactly as before, even
	// when recovery finds further errors.
	in := `permit (principal == User, action == 42, resource) when { true && };`
	var policies parser.PolicySlice
	err := policies.UnmarshalCedar([]byte(in))
	testutil.Error(t, err)
	testutil.Equals(t, err.Error(), `parse error at <input>:1:28 "action": exact got , want ::`)

	// the full diagnostic list is available via ParsePolicies
	_, diags := parser.ParsePolicies([]byte(in))
	testutil.FatalIf(t, len(diags) < 2, "expected multiple diagnostics, got %v", diags)
	testutil.Equals(t, err.(parser.ParseErrors)[0], diags[0])
}
