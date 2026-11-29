package types

import (
	"testing"

	"github.com/cedar-policy/cedar-go/internal/testutil"
)

// TestLoadEntitiesInternalErrors verifies that load errors wrap the same
// sentinels as the existing JSON unmarshalers where they overlap.
func TestLoadEntitiesInternalErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   string
		want error
	}{
		{"missingUID", `[{"parents":[],"attrs":{}}]`, errJSONInvalidEntity},
		{"entityNotObject", `[1]`, errJSONInvalidEntity},
		{"duplicateEntity", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":{}},{"uid":{"type":"User","id":"a"},"parents":[],"attrs":{}}]`, errJSONInvalidEntity},
		{"uidShape", `[{"uid":1,"parents":[],"attrs":{}}]`, errJSONEntityNotFound},
		{"nullValue", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":{"x":null}}]`, errJSONUnsupportedType},
		{"negativeZero", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":{"x":-0}}]`, errJSONLongOutOfRange},
		{"attrsNotRecord", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":[]}]`, errJSONDecode},
		{"syntax", `[{"uid":`, errJSONDecode},
		{"trailingData", `[] 43`, errJSONDecode},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, errs := LoadEntities([]byte(tt.in))
			testutil.FatalIf(t, len(errs) == 0, "got no errors want %v", tt.want)
			testutil.ErrorIs(t, errs[0].Err, tt.want)
		})
	}
}
