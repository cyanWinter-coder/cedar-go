// Package extensions defines the extension functions known to Cedar, along
// with the capability versions that gate them.
package extensions

import (
	"fmt"

	"github.com/cedar-policy/cedar-go/types"
)

// Version is a capability version for extension functions. Each overload of
// an extension function declares the version that introduced it, and a
// Snapshot enables exactly the overloads introduced at or before its
// version.
type Version int

const (
	// VersionUnversioned means no capability version was declared. It keeps
	// the legacy semantics: every registered overload is enabled.
	VersionUnversioned Version = 0
	// VersionBase is the capability version containing the extension
	// functions that have always been part of Cedar.
	VersionBase Version = 1
)

// Info describes one overload of an extension function.
type Info struct {
	Args     int
	IsMethod bool
	// Since is the capability version that introduced this overload.
	Since Version
}

type extInfo = Info

var ExtMap = map[types.Path]extInfo{
	"ip":       {Args: 1, IsMethod: false, Since: VersionBase},
	"decimal":  {Args: 1, IsMethod: false, Since: VersionBase},
	"datetime": {Args: 1, IsMethod: false, Since: VersionBase},
	"duration": {Args: 1, IsMethod: false, Since: VersionBase},

	"lessThan":           {Args: 2, IsMethod: true, Since: VersionBase},
	"lessThanOrEqual":    {Args: 2, IsMethod: true, Since: VersionBase},
	"greaterThan":        {Args: 2, IsMethod: true, Since: VersionBase},
	"greaterThanOrEqual": {Args: 2, IsMethod: true, Since: VersionBase},

	"isIpv4":      {Args: 1, IsMethod: true, Since: VersionBase},
	"isIpv6":      {Args: 1, IsMethod: true, Since: VersionBase},
	"isLoopback":  {Args: 1, IsMethod: true, Since: VersionBase},
	"isMulticast": {Args: 1, IsMethod: true, Since: VersionBase},
	"isInRange":   {Args: 2, IsMethod: true, Since: VersionBase},

	"toDate":        {Args: 1, IsMethod: true, Since: VersionBase},
	"toTime":        {Args: 1, IsMethod: true, Since: VersionBase},
	"offset":        {Args: 2, IsMethod: true, Since: VersionBase},
	"durationSince": {Args: 2, IsMethod: true, Since: VersionBase},

	"toDays":         {Args: 1, IsMethod: true, Since: VersionBase},
	"toHours":        {Args: 1, IsMethod: true, Since: VersionBase},
	"toMinutes":      {Args: 1, IsMethod: true, Since: VersionBase},
	"toSeconds":      {Args: 1, IsMethod: true, Since: VersionBase},
	"toMilliseconds": {Args: 1, IsMethod: true, Since: VersionBase},
}

// overloadKey identifies one overload of an extension function: the same
// name with the same arity.
type overloadKey struct {
	name types.Path
	args int
}

// registry holds every known overload, including ones added with Register.
// ExtMap remains the legacy name-keyed view; the registry is what Snapshots
// are built from.
var registry = map[overloadKey]Info{}

func init() {
	for name, info := range ExtMap {
		if err := Register(name, info); err != nil {
			panic(err)
		}
	}
}

// Register adds an extension function overload to the registry and to the
// legacy ExtMap view. Registering the same overload (same name and arity)
// twice is ambiguous: Register returns an error instead of silently
// overwriting the existing registration.
func Register(name types.Path, info Info) error {
	key := overloadKey{name: name, args: info.Args}
	if existing, ok := registry[key]; ok {
		return fmt.Errorf("extension function %s with %d argument(s) already registered (since version %d): refusing ambiguous re-registration", name, info.Args, existing.Since)
	}
	registry[key] = info
	if _, ok := ExtMap[name]; !ok {
		ExtMap[name] = info
	}
	return nil
}

// CommonVersion returns the capability version to enable when merging the
// declarations of two parties — for example, the version a schema was
// written against and the version a service supports. The result is the
// greatest version both support. A party that declares no version
// (VersionUnversioned) imposes no constraint, so the other party's version
// is used; if neither declares a version the result is unversioned and every
// registered overload stays enabled (legacy semantics).
func CommonVersion(a, b Version) Version {
	if a == VersionUnversioned {
		return b
	}
	if b == VersionUnversioned {
		return a
	}
	return min(a, b)
}

// Snapshot is an immutable view of the extension function overloads enabled
// at one capability version. Type checking, evaluation, and request
// environment construction for a schema must share a single Snapshot so
// their conclusions cannot diverge with what happens to be registered.
type Snapshot struct {
	version        Version
	enabled        map[overloadKey]Info
	required       map[overloadKey]Version
	requiredByName map[types.Path]Version
}

// NewSnapshot returns the Snapshot enabling exactly the registered overloads
// whose capability version is not greater than version. VersionUnversioned
// enables every registered overload (legacy semantics).
func NewSnapshot(version Version) *Snapshot {
	s := &Snapshot{
		version:        version,
		enabled:        make(map[overloadKey]Info, len(registry)),
		required:       make(map[overloadKey]Version, len(registry)),
		requiredByName: make(map[types.Path]Version, len(registry)),
	}
	for key, info := range registry {
		s.required[key] = info.Since
		if cur, ok := s.requiredByName[key.name]; !ok || info.Since < cur {
			s.requiredByName[key.name] = info.Since
		}
		if version == VersionUnversioned || info.Since <= version {
			s.enabled[key] = info
		}
	}
	return s
}

// Version returns the capability version the snapshot was built for.
func (s *Snapshot) Version() Version { return s.version }

// Lookup returns the Info for the overload of name with the given arity, or
// false if no such overload is enabled in this snapshot.
func (s *Snapshot) Lookup(name types.Path, args int) (Info, bool) {
	info, ok := s.enabled[overloadKey{name: name, args: args}]
	return info, ok
}

// Required returns the capability version that introduces the overload of
// name with the given arity, or false if no such overload is registered at
// any version.
func (s *Snapshot) Required(name types.Path, args int) (Version, bool) {
	v, ok := s.required[overloadKey{name: name, args: args}]
	return v, ok
}

// RequiredAny returns the lowest capability version introducing any overload
// of name, or false if no overload of that name is registered at any
// version.
func (s *Snapshot) RequiredAny(name types.Path) (Version, bool) {
	v, ok := s.requiredByName[name]
	return v, ok
}
