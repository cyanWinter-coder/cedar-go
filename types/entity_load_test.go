package types_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/go-json-experiment/json"

	"github.com/cedar-policy/cedar-go/internal/testutil"
	"github.com/cedar-policy/cedar-go/types"
)

// TestLoadEntitiesValid verifies that documents EntityMap.UnmarshalJSON
// accepts load to the same entities through LoadEntities.
func TestLoadEntitiesValid(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   string
	}{
		{"empty", `[]`},
		{"null", `null`},
		{"minimal", `[{"uid":{"type":"User","id":"alice"},"parents":[],"attrs":{}}]`},
		{"emptyTags", `[{"uid":{"type":"User","id":"alice"},"parents":[],"attrs":{},"tags":{}}]`},
		{"uidImplicitExtraMember", `[{"uid":{"type":"User","id":"alice","extra":1},"parents":[],"attrs":{}}]`},
		{"uidExplicitNullFallsBackToImplicit", `[{"uid":{"__entity":null,"type":"User","id":"alice"},"parents":[],"attrs":{}}]`},
		{"unknownMembersIgnored", `[{"uid":{"type":"User","id":"alice"},"parents":[],"attrs":{},"other":{"nested":[1,2]}}]`},
		{"everything", `[
			{"uid":{"type":"Group","id":"admins"},"parents":[],"attrs":{}},
			{"uid":{"type":"Group","id":"dev"},"parents":[{"type":"Group","id":"admins"}],"attrs":{}},
			{
				"uid":{"__entity":{"type":"User","id":"alice"}},
				"parents":[
					{"type":"Group","id":"admins"},
					{"__entity":{"type":"Group","id":"dev","extra":1}}
				],
				"attrs":{
					"name":"Alice",
					"age":42,
					"neg":-7,
					"admin":true,
					"list":["a","b"],
					"dupes":[1,1,2],
					"nested":{"x":1,"y":[true,false]},
					"empty":{},
					"ref":{"__entity":{"type":"Doc","id":"d1","extra":2}},
					"ip":{"__extn":{"fn":"ip","arg":"1.2.3.4"}},
					"ip2":{"__extn":{"fn":"ip","arg":"1.2.3.4","extra":1}},
					"dec":{"__extn":{"fn":"decimal","arg":"1.5"}},
					"ts":{"__extn":{"fn":"datetime","arg":"2024-01-01"}},
					"dur":{"__extn":{"fn":"duration","arg":"1h"}},
					"rec1":{"__entity":1},
					"rec2":{"__extn":{"arg":"1.2.3.4"}},
					"rec3":{"__extn":{"fn":1,"arg":"x"}},
					"rec4":{"__entity":{"type":"Doc"}}
				},
				"tags":{"env":"prod"}
			}
		]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			graph, errs := types.LoadEntities([]byte(tt.in))
			testutil.FatalIf(t, errs != nil, "unexpected errors: %v", errs)

			var want types.EntityMap
			testutil.OK(t, json.Unmarshal([]byte(tt.in), &want))
			testutil.Equals(t, graph.Clone(), want)
			testutil.Equals(t, graph.Len(), len(want))
			for uid, ent := range want {
				got, ok := graph.Get(uid)
				testutil.FatalIf(t, !ok, "graph missing %s", uid)
				testutil.Equals(t, got, ent)
			}
		})
	}
}

func TestLoadEntitiesErrors(t *testing.T) {
	t.Parallel()
	entity := func(uid, parents, attrs string) string {
		return `{"uid":` + uid + `,"parents":` + parents + `,"attrs":` + attrs + `}`
	}
	alice := entity(`{"type":"User","id":"alice"}`, `[]`, `{}`)
	tests := []struct {
		name     string
		in       string
		wantErrs []struct {
			path string
			is   error // nil to check the path only
		}
		wantLen int // -1 means the graph is nil
	}{
		// Duplicate keys
		{"dupEntityMember", `[{"uid":{"type":"User","id":"a"},"uid":{"type":"User","id":"b"},"parents":[],"attrs":{}}]`,
			errsOf(errAt("$[0].uid", types.ErrDuplicateKey)), 0},
		{"dupAttr", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":{"x":1,"x":2}}]`,
			errsOf(errAt("$[0].attrs.x", types.ErrDuplicateKey)), 0},
		{"dupNested", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":{"r":{"x":1,"x":2}}}]`,
			errsOf(errAt("$[0].attrs.r.x", types.ErrDuplicateKey)), 0},
		{"dupInSet", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":{"s":[{"x":1,"x":2}]}}]`,
			errsOf(errAt("$[0].attrs.s[0].x", types.ErrDuplicateKey)), 0},
		{"dupQuotedName", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":{"a b":1,"a b":2}}]`,
			errsOf(errAt(`$[0].attrs["a b"]`, types.ErrDuplicateKey)), 0},
		{"dupEmptyName", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":{"":1,"":2}}]`,
			errsOf(errAt(`$[0].attrs[""]`, types.ErrDuplicateKey)), 0},
		{"dupDigitName", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":{"0a":1,"0a":2}}]`,
			errsOf(errAt(`$[0].attrs["0a"]`, types.ErrDuplicateKey)), 0},
		{"dupInExtn", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":{"x":{"__extn":{"fn":"ip","fn":"ip","arg":"1.2.3.4"}}}}]`,
			errsOf(errAt("$[0].attrs.x.__extn.fn", types.ErrDuplicateKey)), 0},
		{"dupEntity", `[` + alice + `,` + alice + `]`,
			errsOf(errAt("$[1].uid", nil)), 1},

		// Unknown types
		{"unknownTypeInUID", `[{"uid":{"type":"1bad","id":"a"},"parents":[],"attrs":{}}]`,
			errsOf(errAt("$[0].uid", types.ErrUnknownEntityType)), 0},
		{"unknownTypeInParent", `[{"uid":{"type":"User","id":"a"},"parents":[{"type":"A B","id":"x"}],"attrs":{}}]`,
			errsOf(errAt("$[0].parents[0]", types.ErrUnknownEntityType)), 0},
		{"unknownTypeInAttrEscape", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":{"e":{"__entity":{"type":"1bad","id":"x"}}}}]`,
			errsOf(errAt("$[0].attrs.e", types.ErrUnknownEntityType)), 0},
		{"unknownExtension", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":{"x":{"__extn":{"fn":"wat","arg":"s"}}}}]`,
			errsOf(errAt("$[0].attrs.x", types.ErrUnknownExtension)), 0},

		// Invalid values
		{"badDatetime", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":{"x":{"__extn":{"fn":"datetime","arg":"nope"}}}}]`,
			errsOf(errAt("$[0].attrs.x", types.ErrInvalidValue)), 0},
		{"badDuration", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":{"x":{"__extn":{"fn":"duration","arg":"nope"}}}}]`,
			errsOf(errAt("$[0].attrs.x", types.ErrInvalidValue)), 0},
		{"badDecimal", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":{"x":{"__extn":{"fn":"decimal","arg":"nope"}}}}]`,
			errsOf(errAt("$[0].attrs.x", types.ErrInvalidValue)), 0},
		{"badIP", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":{"x":{"__extn":{"fn":"ip","arg":"999.1.1.1"}}}}]`,
			errsOf(errAt("$[0].attrs.x", types.ErrInvalidValue)), 0},
		{"extnArgNotString", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":{"x":{"__extn":{"fn":"ip","arg":1}}}}]`,
			errsOf(errAt("$[0].attrs.x", types.ErrInvalidValue)), 0},
		{"nullValue", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":{"x":null}}]`,
			errsOf(errAt("$[0].attrs.x", nil)), 0},
		{"nullInEntityEscape", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":{"x":{"__entity":null}}}]`,
			errsOf(errAt("$[0].attrs.x.__entity", nil)), 0},
		{"negativeZero", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":{"x":-0}}]`,
			errsOf(errAt("$[0].attrs.x", nil)), 0},
		{"nonInteger", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":{"x":1.5}}]`,
			errsOf(errAt("$[0].attrs.x", nil)), 0},
		{"exponent", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":{"x":1e2}}]`,
			errsOf(errAt("$[0].attrs.x", nil)), 0},
		{"longOutOfRange", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":{"x":9223372036854775808}}]`,
			errsOf(errAt("$[0].attrs.x", nil)), 0},
		{"badValueInSet", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":{"x":[1,null]}}]`,
			errsOf(errAt("$[0].attrs.x[1]", nil)), 0},

		// Entity shape
		{"missingUID", `[{"parents":[],"attrs":{}}]`, errsOf(errAt("$[0]", nil)), 0},
		{"nullUID", `[{"uid":null,"parents":[],"attrs":{}}]`, errsOf(errAt("$[0]", nil)), 0},
		{"missingParents", `[{"uid":{"type":"User","id":"a"},"attrs":{}}]`, errsOf(errAt("$[0]", nil)), 0},
		{"nullParents", `[{"uid":{"type":"User","id":"a"},"parents":null,"attrs":{}}]`, errsOf(errAt("$[0]", nil)), 0},
		{"parentsNotArray", `[{"uid":{"type":"User","id":"a"},"parents":{},"attrs":{}}]`, errsOf(errAt("$[0].parents", nil)), 0},
		{"parentNotObject", `[{"uid":{"type":"User","id":"a"},"parents":[1],"attrs":{}}]`, errsOf(errAt("$[0].parents[0]", nil)), 0},
		{"uidNotObject", `[{"uid":1,"parents":[],"attrs":{}}]`, errsOf(errAt("$[0].uid", nil)), 0},
		{"uidMissingID", `[{"uid":{"type":"User"},"parents":[],"attrs":{}}]`, errsOf(errAt("$[0].uid", nil)), 0},
		{"uidMissingType", `[{"uid":{"id":"a"},"parents":[],"attrs":{}}]`, errsOf(errAt("$[0].uid", nil)), 0},
		{"uidTypeNotString", `[{"uid":{"type":1,"id":"a"},"parents":[],"attrs":{}}]`, errsOf(errAt("$[0].uid", nil)), 0},
		{"uidIDNotString", `[{"uid":{"type":"User","id":1},"parents":[],"attrs":{}}]`, errsOf(errAt("$[0].uid", nil)), 0},
		{"uidEntityNotObject", `[{"uid":{"__entity":1},"parents":[],"attrs":{}}]`, errsOf(errAt("$[0].uid", nil)), 0},
		{"uidEntityMissingID", `[{"uid":{"__entity":{"type":"User"}},"parents":[],"attrs":{}}]`, errsOf(errAt("$[0].uid", nil)), 0},
		{"uidEntityNull", `[{"uid":{"__entity":null},"parents":[],"attrs":{}}]`, errsOf(errAt("$[0].uid", nil)), 0},
		{"missingAttrs", `[{"uid":{"type":"User","id":"a"},"parents":[]}]`, errsOf(errAt("$[0]", nil)), 0},
		{"nullAttrs", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":null}]`, errsOf(errAt("$[0]", nil)), 0},
		{"attrsNotRecord", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":[]}]`, errsOf(errAt("$[0].attrs", nil)), 0},
		{"attrsEscapedUID", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":{"__entity":{"type":"A","id":"b"}}}]`, errsOf(errAt("$[0].attrs", nil)), 0},
		{"nullTags", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":{},"tags":null}]`, errsOf(errAt("$[0].tags", nil)), 0},
		{"tagsNotRecord", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":{},"tags":[]}]`, errsOf(errAt("$[0].tags", nil)), 0},
		{"entityNotObject", `[1]`, errsOf(errAt("$[0]", nil)), 0},
		{"entityNull", `[null]`, errsOf(errAt("$[0]", nil)), 0},
		{"multipleErrorsInEntity", `[{"parents":[],"attrs":null}]`,
			errsOf(errAt("$[0]", nil), errAt("$[0]", nil)), 0},

		// Missing references are recoverable
		{"missingParentRef", `[{"uid":{"type":"User","id":"a"},"parents":[{"type":"Group","id":"g"}],"attrs":{}}]`,
			errsOf(errAt("$[0].parents[0]", types.ErrMissingEntityReference)), 1},
		{"excludedEntityRefsNotChecked", `[
			{"uid":{"type":"User","id":"a"},"parents":[{"type":"Group","id":"g"}],"attrs":{"x":null}},
			{"uid":{"type":"User","id":"b"},"parents":[{"type":"User","id":"a"}],"attrs":{}}
		]`,
			errsOf(errAt("$[0].attrs.x", nil), errAt("$[1].parents[0]", types.ErrMissingEntityReference)), 1},

		// Unrecoverable documents
		{"empty", ``, errsOf(errAt("$", nil)), -1},
		{"whitespace", ` `, errsOf(errAt("$", nil)), -1},
		{"notAnArray", `{}`, errsOf(errAt("$", nil)), -1},
		{"notAnArrayNumber", `1`, errsOf(errAt("$", nil)), -1},
		{"truncatedValue", `[{"uid":`, errsOf(errAt("$[0].uid", nil)), -1},
		{"truncatedName", `[{"uid":1,"`, errsOf(errAt("$[0]", nil)), -1},
		{"truncatedArray", `[{"uid":{"type":"User","id":"a"},"parents":[],"attrs":{}},`, errsOf(errAt("$[1]", nil)), -1},
		{"invalidUTF8", "[{\"uid\":{\"type\":\"User\",\"id\":\"\xff\"},\"parents\":[],\"attrs\":{}}]", errsOf(errAt("$[0].uid.id", nil)), -1},
		{"invalidMemberName", `[{1:2}]`, errsOf(errAt("$[0]", nil)), -1},
		{"trailingData", `[] 43`, errsOf(errAt("$", nil)), -1},
		{"trailingDataAfterNull", `null 43`, errsOf(errAt("$", nil)), -1},
		{"trailingGarbage", `[] ,`, errsOf(errAt("$", nil)), -1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			graph, errs := types.LoadEntities([]byte(tt.in))
			testutil.Equals(t, len(errs), len(tt.wantErrs))
			for i, want := range tt.wantErrs {
				testutil.Equals(t, errs[i].Path, want.path)
				if want.is != nil {
					testutil.ErrorIs(t, errs[i].Err, want.is)
				}
			}
			if tt.wantLen < 0 {
				testutil.Equals(t, graph == nil, true)
				return
			}
			testutil.Equals(t, graph.Len(), tt.wantLen)
		})
	}
}

func errsOf(e ...struct {
	path string
	is   error
},
) []struct {
	path string
	is   error
} {
	return e
}

func errAt(path string, is error) struct {
	path string
	is   error
} {
	return struct {
		path string
		is   error
	}{path, is}
}

func TestLoadEntitiesMaxDepth(t *testing.T) {
	t.Parallel()
	// jsontext limits nesting to 10000; beyond that, reading the token that
	// crosses the limit fails.
	for _, tt := range []struct{ name, in string }{
		{"arrays", `[{"uid":{"type":"U","id":"a"},"parents":[],"attrs":{"x":` + strings.Repeat("[", 10000)},
		{"objects", `[{"uid":{"type":"U","id":"a"},"parents":[],"attrs":` + strings.Repeat(`{"x":`, 10000)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			graph, errs := types.LoadEntities([]byte(tt.in))
			testutil.Equals(t, graph == nil, true)
			testutil.Equals(t, len(errs), 1)
		})
	}
}

func TestLoadEntitiesRecovery(t *testing.T) {
	t.Parallel()
	in := `[{"uid":{"type":"User","id":"alice"},"parents":[{"type":"Group","id":"admins"}],"attrs":{}}]`
	graph, errs := types.LoadEntities([]byte(in))
	testutil.Equals(t, len(errs), 1)
	testutil.ErrorIs(t, errs.Err(), types.ErrMissingEntityReference)
	testutil.Equals(t, graph.Len(), 1)

	// Complete the partial set with the missing entity.
	group := types.Entity{
		UID:     types.NewEntityUID("Group", "admins"),
		Parents: types.NewEntityUIDSet(),
	}
	completed, errs := graph.With(group)
	testutil.FatalIf(t, errs != nil, "unexpected errors: %v", errs)
	testutil.Equals(t, completed.Len(), 2)
	// The original graph is unchanged.
	testutil.Equals(t, graph.Len(), 1)

	// Adding an entity that already exists is an error and keeps the original.
	alice, _ := completed.Get(types.NewEntityUID("User", "alice"))
	dup := alice
	dup.Tags = types.NewRecord(types.RecordMap{"tag": types.String("x")})
	g2, errs := completed.With(dup)
	testutil.Equals(t, len(errs), 1)
	got, ok := g2.Get(dup.UID)
	testutil.FatalIf(t, !ok, "graph missing %s", dup.UID)
	testutil.Equals(t, got.Tags.Len(), 0)

	// Adding an entity that itself has a missing parent reports it.
	g3, errs := completed.With(types.Entity{
		UID:     types.NewEntityUID("User", "bob"),
		Parents: types.NewEntityUIDSet(types.NewEntityUID("Group", "missing")),
	})
	testutil.Equals(t, len(errs), 1)
	testutil.ErrorIs(t, errs.Err(), types.ErrMissingEntityReference)
	testutil.Equals(t, g3.Len(), 3)

	// With works on a zero graph.
	var zero types.EntityGraph
	g4, errs := zero.With(group)
	testutil.FatalIf(t, errs != nil, "unexpected errors: %v", errs)
	testutil.Equals(t, g4.Len(), 1)
}

func TestFreezeEntities(t *testing.T) {
	t.Parallel()

	t.Run("nil", func(t *testing.T) {
		t.Parallel()
		graph, errs := types.FreezeEntities(nil)
		testutil.FatalIf(t, errs != nil, "unexpected errors: %v", errs)
		testutil.Equals(t, graph.Len(), 0)
	})

	t.Run("valid", func(t *testing.T) {
		t.Parallel()
		group := types.Entity{UID: types.NewEntityUID("Group", "admins"), Parents: types.NewEntityUIDSet()}
		alice := types.Entity{
			UID:     types.NewEntityUID("User", "alice"),
			Parents: types.NewEntityUIDSet(group.UID),
		}
		m := types.EntityMap{group.UID: group, alice.UID: alice}
		graph, errs := types.FreezeEntities(m)
		testutil.FatalIf(t, errs != nil, "unexpected errors: %v", errs)
		testutil.Equals(t, graph.Len(), 2)

		// The graph is frozen: mutating the source map doesn't affect it.
		delete(m, group.UID)
		m[types.NewEntityUID("User", "mallory")] = types.Entity{UID: types.NewEntityUID("User", "mallory")}
		testutil.Equals(t, graph.Len(), 2)
		_, ok := graph.Get(group.UID)
		testutil.Equals(t, ok, true)
	})

	t.Run("missingReferences", func(t *testing.T) {
		t.Parallel()
		m := types.EntityMap{
			types.NewEntityUID("User", "alice"): {
				UID:     types.NewEntityUID("User", "alice"),
				Parents: types.NewEntityUIDSet(types.NewEntityUID("Group", "b"), types.NewEntityUID("Group", "a")),
			},
			types.NewEntityUID("User", "bob"): {
				UID:     types.NewEntityUID("User", "bob"),
				Parents: types.NewEntityUIDSet(types.NewEntityUID("Group", "c")),
			},
		}
		graph, errs := types.FreezeEntities(m)
		testutil.Equals(t, graph.Len(), 2)
		testutil.Equals(t, len(errs), 3)
		// Errors are in UID order, with parents in UID order.
		testutil.Equals(t, errs[0].Path, `User::"alice"`)
		testutil.ErrorIs(t, errs[0].Err, types.ErrMissingEntityReference)
		testutil.FatalIf(t, !strings.Contains(errs[0].Err.Error(), `Group::"a"`), "unexpected error: %v", errs[0])
		testutil.Equals(t, errs[1].Path, `User::"alice"`)
		testutil.FatalIf(t, !strings.Contains(errs[1].Err.Error(), `Group::"b"`), "unexpected error: %v", errs[1])
		testutil.Equals(t, errs[2].Path, `User::"bob"`)
	})
}

func TestEntityGraph(t *testing.T) {
	t.Parallel()

	t.Run("zero", func(t *testing.T) {
		t.Parallel()
		var graph types.EntityGraph
		testutil.Equals(t, graph.Len(), 0)
		_, ok := graph.Get(types.NewEntityUID("User", "alice"))
		testutil.Equals(t, ok, false)
		testutil.JSONMarshalsTo(t, &graph, `[]`)
	})

	t.Run("clone", func(t *testing.T) {
		t.Parallel()
		graph, errs := types.LoadEntities([]byte(`[{"uid":{"type":"User","id":"alice"},"parents":[],"attrs":{}}]`))
		testutil.FatalIf(t, errs != nil, "unexpected errors: %v", errs)
		clone := graph.Clone()
		clone[types.NewEntityUID("User", "mallory")] = types.Entity{UID: types.NewEntityUID("User", "mallory")}
		testutil.Equals(t, graph.Len(), 1)
	})

	t.Run("marshal", func(t *testing.T) {
		t.Parallel()
		in := `[
			{"uid":{"type":"User","id":"alice"},"parents":[],"attrs":{}},
			{"uid":{"type":"Group","id":"admins"},"parents":[],"attrs":{}}
		]`
		graph, errs := types.LoadEntities([]byte(in))
		testutil.FatalIf(t, errs != nil, "unexpected errors: %v", errs)
		var m types.EntityMap
		testutil.OK(t, json.Unmarshal([]byte(in), &m))
		want := testutil.Must(json.Marshal(m))
		got := testutil.Must(json.Marshal(graph))
		testutil.Equals(t, string(got), string(want))
	})
}

func TestEntityLoadErrors(t *testing.T) {
	t.Parallel()

	t.Run("error", func(t *testing.T) {
		t.Parallel()
		e := types.EntityLoadError{Path: "$[0].uid", Err: types.ErrDuplicateKey}
		testutil.Equals(t, e.Error(), "$[0].uid: duplicate key")
		testutil.ErrorIs(t, e.Unwrap(), types.ErrDuplicateKey)
	})

	t.Run("errors", func(t *testing.T) {
		t.Parallel()
		var empty types.EntityLoadErrors
		testutil.OK(t, empty.Err())

		one := types.EntityLoadErrors{{Path: "$[0]", Err: types.ErrDuplicateKey}}
		testutil.Equals(t, one.Error(), "$[0]: duplicate key")
		testutil.ErrorIs(t, one.Err(), types.ErrDuplicateKey)

		two := types.EntityLoadErrors{
			{Path: "$[0]", Err: types.ErrDuplicateKey},
			{Path: "$[1]", Err: types.ErrMissingEntityReference},
		}
		testutil.Equals(t, two.Error(), "2 entity load errors:\n  $[0]: duplicate key\n  $[1]: missing entity reference")
		testutil.ErrorIs(t, two.Err(), types.ErrDuplicateKey)
		testutil.ErrorIs(t, two.Err(), types.ErrMissingEntityReference)
		testutil.Equals(t, errors.Is(two.Err(), types.ErrUnknownExtension), false)
	})
}
