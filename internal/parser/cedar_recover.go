package parser

import (
	"fmt"
	"unicode/utf8"

	"github.com/cedar-policy/cedar-go/internal/mapset"
	"github.com/cedar-policy/cedar-go/internal/scanner"
	"github.com/cedar-policy/cedar-go/x/exp/ast"
)

// Diagnostic describes a single problem encountered while parsing Cedar
// policy statements.
type Diagnostic struct {
	// PolicyIndex is the 0-based index of the policy within the input that
	// was being parsed when the problem was found.
	PolicyIndex int
	// Position is the line and column at which the problem starts.
	Position scanner.Position
	// EndPosition is the line and column at which the problem ends. It is
	// the same as Position for problems that do not span a token.
	EndPosition scanner.Position
	// Token is the text of the offending token, if any.
	Token string
	// Message describes the problem.
	Message string
	// Kind describes where the problem was found.
	Kind DiagnosticKind
}

// DiagnosticKind identifies the origin of a Diagnostic.
type DiagnosticKind int

const (
	// DiagnosticParse indicates a syntax error found while parsing.
	DiagnosticParse DiagnosticKind = iota
	// DiagnosticScan indicates an error found while scanning the input.
	DiagnosticScan
	// DiagnosticValue indicates an invalid literal value.
	DiagnosticValue
)

func (d Diagnostic) String() string {
	switch d.Kind {
	case DiagnosticScan:
		return fmt.Sprintf("%v: %v", d.Position, d.Message)
	case DiagnosticValue:
		return d.Message
	default:
		return fmt.Sprintf("parse error at %v %q: %v", d.Position, d.Token, d.Message)
	}
}

// ParseErrors is a list of problems encountered while parsing, in source
// order.
type ParseErrors []Diagnostic

// Error returns the first diagnostic's message, matching the error that
// parsing reported before error recovery was introduced. The full list of
// diagnostics is available by asserting the error to ParseErrors.
func (d ParseErrors) Error() string {
	if len(d) == 0 {
		return "parse error"
	}
	return d[0].String()
}

// ParsePolicies parses a concatenation of Cedar policy statements, recovering
// from errors where possible: parsing continues after an error so that
// multiple problems within a single policy are reported together, and one
// malformed policy does not prevent the remaining policies in the input from
// being parsed. It returns the policies that parsed cleanly along with every
// diagnostic, in source order. Parsing the same input always produces the
// same diagnostics in the same order.
func ParsePolicies(b []byte) (PolicySlice, ParseErrors) {
	tokens, scanErrs := scanner.TokenizeAll(b)
	p := parser{tokens: tokens, scanErrs: scanErrs}
	var policies PolicySlice
	for !p.peek().IsEOF() {
		policy, ok := p.parsePolicy()
		if ok {
			policies = append(policies, policy)
		}
		// attribute scan errors within the policy just parsed to it
		p.flushScanErrs(p.peek().Pos.Offset)
		p.policyIdx++
	}
	// attribute any remaining scan errors to the last policy parsed
	if p.policyIdx > 0 {
		p.policyIdx--
	}
	p.flushAllScanErrs()
	return policies, p.diags
}

// policySection identifies a section of a policy statement for error
// recovery.
type policySection int

const (
	secAnnotations policySection = iota
	secEffect
	secOpen
	secPrincipal
	secAction
	secResource
	secClose
	secConditions
	secSemicolon
	secDone
)

// parsePolicy parses a single policy statement, recovering from errors where
// possible so that multiple problems within the policy can be reported. ok is
// false if the policy is invalid, in which case nil is returned and the
// parser is positioned at the start of the next policy or at EOF.
func (p *parser) parsePolicy() (policy *Policy, ok bool) {
	start := p.peek().Pos
	p.tainted = false
	valid := true

	var annotations ast.Annotations
	var known mapset.MapSet[string]
	newPolicy := ast.Permit() // throwaway policy used until the effect is parsed

	section := secAnnotations
	for section != secDone {
		failed := section
		var err error
		switch section {
		case secAnnotations:
			if p.peek().Text == "@" {
				p.advance()
				err = p.annotation(&annotations, &known)
			} else {
				section = secEffect
			}
		case secEffect:
			var eff *ast.Policy
			eff, err = p.effect(&annotations)
			if err == nil {
				newPolicy = eff
				newPolicy.Position = ast.Position{Offset: start.Offset, Line: start.Line, Column: start.Column}
				section = secOpen
			}
		case secOpen:
			if err = p.exact("("); err == nil {
				section = secPrincipal
			}
		case secPrincipal:
			if err = p.principal(newPolicy); err == nil {
				section = secAction
			}
		case secAction:
			if err = p.exact(","); err == nil {
				if err = p.action(newPolicy); err == nil {
					section = secResource
				}
			}
		case secResource:
			if err = p.exact(","); err == nil {
				if err = p.resource(newPolicy); err == nil {
					section = secClose
				}
			}
		case secClose:
			p.skipAtMostOnce(",")
			if err = p.exact(")"); err == nil {
				section = secConditions
			}
		case secConditions:
			switch p.peek().Text {
			case "when", "unless":
				unless := p.peek().Text == "unless"
				p.advance()
				var expr ast.Node
				if expr, err = p.condition(); err == nil {
					if unless {
						newPolicy.Unless(expr)
					} else {
						newPolicy.When(expr)
					}
				}
			default:
				section = secSemicolon
			}
		case secSemicolon:
			if p.peek().Text == ";" {
				p.advance()
				section = secDone
			} else {
				// don't consume the offending token: it may start the
				// next policy (a missing ";" is a common mistake)
				err = p.errorf("expected ;")
			}
		}
		if err == nil {
			continue
		}

		// recover: report the error and skip to a token from which parsing
		// can continue, so that further problems in this policy are found
		valid = false
		p.addDiag(err)
		p.synchronize(failed)
		var resume bool
		section, resume = resumeSection(failed, p.peek())
		if !resume {
			if p.peek().Text == ";" {
				p.advance()
			}
			return nil, false
		}
	}

	if !valid || p.tainted {
		return nil, false
	}
	return (*Policy)(newPolicy), true
}

// resumeSection determines where parsing resumes after the given section
// failed and the parser synchronized on tok. resume is false when the policy
// cannot be resumed, either because it is over or because what follows is the
// start of the next policy. synchronize only stops at tokens that are
// meaningful for the failed section, so each case below can assume the token
// is one it can act on.
func resumeSection(failed policySection, tok scanner.Token) (section policySection, resume bool) {
	if tok.IsEOF() {
		return secDone, false
	}
	switch tok.Text {
	case "@":
		// Within the header this is another annotation; anywhere else it
		// belongs to the next policy.
		if failed == secAnnotations {
			return secAnnotations, true
		}
	case "permit", "forbid":
		// Within the header this is the policy's effect; anywhere else it
		// is the start of the next policy.
		if failed == secAnnotations {
			return secEffect, true
		}
	case ",":
		switch {
		case failed <= secPrincipal:
			return secAction, true
		case failed == secAction:
			return secResource, true
		default: // secResource or secClose
			return secClose, true
		}
	case "(":
		// A parenthesized scope following a garbled effect.
		return secOpen, true
	case ")":
		return secClose, true
	case "when", "unless":
		return secConditions, true
	}
	// ";" ends the policy; anything else starts the next one
	return secDone, false
}

// synchronize discards tokens up to a token from which the failed section
// can resume, or EOF, whichever comes first. The resume token is not
// consumed. Brackets are tracked so that resume tokens inside nested
// expressions are skipped; a closing bracket with no matching opener is
// discarded.
func (p *parser) synchronize(failed policySection) {
	depth := 0
	for {
		t := p.peek()
		if t.IsEOF() {
			return
		}
		if depth == 0 && isResumeToken(failed, t.Text) {
			return
		}
		switch t.Text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			if depth > 0 {
				depth--
			}
		}
		p.advance()
	}
}

// isResumeToken reports whether parsing can resume at text after the given
// section failed. The policy boundary tokens (";", the effect keywords, and
// "@") are resume tokens for every section; the remaining tokens are only
// meaningful within the sections that produce them.
func isResumeToken(failed policySection, text string) bool {
	switch text {
	case ";", "permit", "forbid", "@":
		return true
	case "(":
		return failed == secEffect || failed == secOpen
	case ",", ")":
		return failed >= secOpen && failed <= secClose
	case "when", "unless":
		return failed >= secOpen && failed <= secConditions
	}
	return false
}

// addDiag records err as a diagnostic, unless the token it is attributed to
// was already reported by the scanner.
func (p *parser) addDiag(err error) {
	// A token that the scanner flagged with an error is reported by the
	// scanner; don't report it again here. The offending token is either
	// the current one or the one just consumed, depending on where the
	// error was detected. Every error path consumes at least one token
	// before reporting, so pos is always at least 1 here.
	lo := max(p.pos-1, 0)
	for _, t := range p.tokens[lo : p.pos+1] {
		if t.HasError {
			return
		}
	}

	if err, ok := err.(*parseError); ok {
		p.flushScanErrs(err.tok.Pos.Offset)
		p.diags = append(p.diags, Diagnostic{
			PolicyIndex: p.policyIdx,
			Position:    err.tok.Pos,
			EndPosition: tokenEnd(err.tok),
			Token:       err.tok.Text,
			Message:     err.msg,
			Kind:        DiagnosticParse,
		})
		return
	}

	// Other errors (invalid string or integer literals, invalid patterns,
	// ...) are attributed to the most recently consumed token.
	t := p.tokens[lo]
	p.flushScanErrs(t.Pos.Offset)
	p.diags = append(p.diags, Diagnostic{
		PolicyIndex: p.policyIdx,
		Position:    t.Pos,
		EndPosition: tokenEnd(t),
		Token:       t.Text,
		Message:     err.Error(),
		Kind:        DiagnosticValue,
	})
}

// flushScanErrs converts scanner errors before the given offset to
// diagnostics, preserving source order.
func (p *parser) flushScanErrs(beforeOffset int) {
	for p.scanIdx < len(p.scanErrs) && p.scanErrs[p.scanIdx].Pos.Offset < beforeOffset {
		e := p.scanErrs[p.scanIdx]
		p.diags = append(p.diags, Diagnostic{
			PolicyIndex: p.policyIdx,
			Position:    e.Pos,
			EndPosition: e.Pos,
			Message:     e.Msg,
			Kind:        DiagnosticScan,
		})
		p.scanIdx++
	}
}

func (p *parser) flushAllScanErrs() {
	p.flushScanErrs(int(^uint(0) >> 1))
}

// tokenEnd returns the position immediately after a token. Tokens never
// contain newlines, so the end is on the same line as the start.
func tokenEnd(t scanner.Token) scanner.Position {
	end := t.Pos
	end.Offset += len(t.Text)
	end.Column += utf8.RuneCountInString(t.Text)
	return end
}
