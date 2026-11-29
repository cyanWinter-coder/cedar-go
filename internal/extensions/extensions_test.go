package extensions

import (
	"testing"

	"github.com/cedar-policy/cedar-go/internal/testutil"
	"github.com/cedar-policy/cedar-go/types"
)

func TestExtensions(t *testing.T) {
	t.Parallel()
	testutil.Equals(t, len(ExtMap), 22)
}

func TestCommonVersion(t *testing.T) {
	t.Parallel()
	tests := []struct {
		a, b, want Version
	}{
		{VersionUnversioned, VersionUnversioned, VersionUnversioned},
		{VersionUnversioned, 2, 2},
		{2, VersionUnversioned, 2},
		{VersionBase, 2, VersionBase},
		{2, VersionBase, VersionBase},
		{2, 2, 2},
	}
	for _, tt := range tests {
		testutil.Equals(t, CommonVersion(tt.a, tt.b), tt.want)
	}
}

func TestRegisterDuplicateRejected(t *testing.T) {
	t.Parallel()
	// Re-registering a built-in overload is ambiguous and must be rejected
	// rather than silently overwriting it.
	err := Register("lessThan", Info{Args: 2, IsMethod: true, Since: VersionBase})
	testutil.Error(t, err)
}

func TestRegisterAndSnapshot(t *testing.T) {
	// Not parallel: mutates the global registry.
	const name = types.Path("testOnlyV2Fn")
	testutil.OK(t, Register(name, Info{Args: 1, IsMethod: true, Since: 2}))
	t.Cleanup(func() {
		delete(registry, overloadKey{name: name, args: 1})
		delete(ExtMap, name)
	})

	// The same overload cannot be registered twice.
	testutil.Error(t, Register(name, Info{Args: 1, IsMethod: true, Since: 2}))
	// A different overload of the same name is fine.
	testutil.OK(t, Register(name, Info{Args: 2, IsMethod: true, Since: 2}))
	t.Cleanup(func() {
		delete(registry, overloadKey{name: name, args: 2})
	})

	// An unversioned snapshot enables everything (legacy semantics).
	unversioned := NewSnapshot(VersionUnversioned)
	_, ok := unversioned.Lookup(name, 1)
	testutil.Equals(t, ok, true)

	// A v1 snapshot does not enable a v2 function, but knows what it requires.
	v1 := NewSnapshot(VersionBase)
	_, ok = v1.Lookup(name, 1)
	testutil.Equals(t, ok, false)
	since, known := v1.Required(name, 1)
	testutil.Equals(t, known, true)
	testutil.Equals(t, since, Version(2))
	// Required is exact; RequiredAny reports the name-level version.
	_, known = v1.Required(name, 5)
	testutil.Equals(t, known, false)
	since, known = v1.RequiredAny(name)
	testutil.Equals(t, known, true)
	testutil.Equals(t, since, Version(2))

	// A v2 snapshot enables it.
	v2 := NewSnapshot(2)
	info, ok := v2.Lookup(name, 1)
	testutil.Equals(t, ok, true)
	testutil.Equals(t, info.IsMethod, true)
	testutil.Equals(t, v2.Version(), Version(2))

	// Base functions are enabled at VersionBase.
	_, ok = v1.Lookup("lessThan", 2)
	testutil.Equals(t, ok, true)

	// Unknown names are absent from every snapshot.
	_, ok = v2.Lookup("noSuchFn", 1)
	testutil.Equals(t, ok, false)
	_, known = v2.Required("noSuchFn", 1)
	testutil.Equals(t, known, false)
	_, known = v2.RequiredAny("noSuchFn")
	testutil.Equals(t, known, false)
}
