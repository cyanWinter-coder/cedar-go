package cedar

import (
	"bytes"
	"fmt"

	"github.com/cedar-policy/cedar-go/internal/parser"
	internalast "github.com/cedar-policy/cedar-go/x/exp/ast"
)

// PolicyList represents a list of un-named Policy's. Cedar documents, unlike the PolicySet form, don't have a means of
// naming individual policies.
type PolicyList []*Policy

// NewPolicyListFromBytes will create a Policies from the given text document with the given file name used in Position
// data.  If there is an error parsing the document, it will be returned.
func NewPolicyListFromBytes(fileName string, document []byte) (PolicyList, error) {
	var policySlice PolicyList
	if err := policySlice.UnmarshalCedar(document); err != nil {
		return nil, err
	}
	for _, p := range policySlice {
		p.SetFilename(fileName)
	}
	return policySlice, nil
}

// UnmarshalCedar parses a concatenation of un-named Cedar policy statements. Names can be assigned to these policies
// when adding them to a PolicySet.
func (p *PolicyList) UnmarshalCedar(b []byte) error {
	var res parser.PolicySlice
	if err := res.UnmarshalCedar(b); err != nil {
		return fmt.Errorf("parser error: %w", err)
	}
	policySlice := make([]*Policy, 0, len(res))
	for _, p := range res {
		newPolicy := newPolicy((*internalast.Policy)(p))
		policySlice = append(policySlice, newPolicy)
	}
	*p = policySlice
	return nil
}

// A ParseDiagnostic describes a single problem encountered while parsing a
// Cedar policy document.
type ParseDiagnostic struct {
	// PolicyIndex is the 0-based index of the policy within the document
	// that was being parsed when the problem was found.
	PolicyIndex int
	// Position is the line and column at which the problem starts.
	Position Position
	// EndPosition is the line and column at which the problem ends. It is
	// the same as Position for problems that do not span a token.
	EndPosition Position
	// Token is the text of the offending token, if any.
	Token string
	// Message describes the problem.
	Message string
}

func (d ParseDiagnostic) String() string {
	return fmt.Sprintf("policy %d: %v:%v:%v: %v", d.PolicyIndex, d.Position.Filename, d.Position.Line, d.Position.Column, d.Message)
}

// ParsePolicyList parses a concatenation of un-named Cedar policy statements,
// recovering from errors where possible: parsing continues after an error so
// that multiple problems within a single policy are reported together, and
// one malformed policy does not prevent the remaining policies in the
// document from being parsed. It returns the policies that parsed cleanly
// along with a diagnostic for every problem found, in source order. Parsing
// the same document always produces the same diagnostics in the same order.
func ParsePolicyList(fileName string, document []byte) (PolicyList, []ParseDiagnostic) {
	policies, diags := parser.ParsePolicies(document)
	policySlice := make(PolicyList, 0, len(policies))
	for _, p := range policies {
		newPolicy := newPolicy((*internalast.Policy)(p))
		newPolicy.SetFilename(fileName)
		policySlice = append(policySlice, newPolicy)
	}
	diagnosticSlice := make([]ParseDiagnostic, 0, len(diags))
	for _, d := range diags {
		diagnosticSlice = append(diagnosticSlice, ParseDiagnostic{
			PolicyIndex: d.PolicyIndex,
			Position: Position{
				Filename: fileName,
				Offset:   d.Position.Offset,
				Line:     d.Position.Line,
				Column:   d.Position.Column,
			},
			EndPosition: Position{
				Filename: fileName,
				Offset:   d.EndPosition.Offset,
				Line:     d.EndPosition.Line,
				Column:   d.EndPosition.Column,
			},
			Token:   d.Token,
			Message: d.Message,
		})
	}
	return policySlice, diagnosticSlice
}

// MarshalCedar emits a concatenated Cedar representation of the policies.
func (p PolicyList) MarshalCedar() []byte {
	var buf bytes.Buffer
	for i, policy := range p {
		buf.Write(policy.MarshalCedar())

		if i < len(p)-1 {
			buf.WriteString("\n\n")
		}
	}
	return buf.Bytes()
}
