package validate

import (
	"github.com/cedar-policy/cedar-go/internal/extensions"
	"github.com/cedar-policy/cedar-go/types"
	"github.com/cedar-policy/cedar-go/x/exp/schema/resolved"
)

// ExtVersion is a capability version for extension functions. Each overload
// of an extension function declares the version that introduced it.
type ExtVersion = extensions.Version

const (
	// ExtVersionUnversioned means no capability version was declared; every
	// registered extension function stays enabled (legacy semantics).
	ExtVersionUnversioned ExtVersion = extensions.VersionUnversioned
	// ExtVersionBase is the capability version containing the extension
	// functions that have always been part of Cedar.
	ExtVersionBase ExtVersion = extensions.VersionBase
)

// ExtensionSnapshot is an immutable view of the extension function overloads
// enabled at one capability version.
type ExtensionSnapshot = extensions.Snapshot

// CommonExtensionVersion returns the capability version to enable when
// merging the declarations of two parties — for example, the version a
// schema was written against and the version a service supports. The result
// is the greatest version both support; a party that declares no version
// imposes no constraint.
func CommonExtensionVersion(a, b ExtVersion) ExtVersion {
	return extensions.CommonVersion(a, b)
}

// Validator validates Cedar policies, entities, and requests against a resolved schema.
type Validator struct {
	schema *resolved.Schema
	strict bool

	extVersion ExtVersion
	extSnap    *ExtensionSnapshot

	envs []requestEnv
}

// Option configures a Validator.
type Option func(*Validator)

// WithStrict returns an Option that enables strict validation mode (default).
func WithStrict() Option { return func(v *Validator) { v.strict = true } }

// WithPermissive returns an Option that enables permissive validation mode.
func WithPermissive() Option { return func(v *Validator) { v.strict = false } }

// WithExtensionVersion declares the maximum extension capability version the
// service supports. The validator enables only the greatest version
// supported by both the schema (resolved.Schema.ExtensionVersion) and the
// service. When neither side declares a version, every registered extension
// function stays enabled (legacy semantics).
func WithExtensionVersion(v ExtVersion) Option {
	return func(vld *Validator) { vld.extVersion = v }
}

// WithExtensionSnapshot makes the validator use an explicit capability
// snapshot, for example one shared with an evaluator. It takes precedence
// over WithExtensionVersion.
func WithExtensionSnapshot(s *ExtensionSnapshot) Option {
	return func(v *Validator) { v.extSnap = s }
}

// New creates a Validator for the given schema. By default, strict mode is enabled.
func New(s *resolved.Schema, opts ...Option) *Validator {
	v := &Validator{schema: s, strict: true}
	for _, opt := range opts {
		opt(v)
	}
	if v.extSnap == nil {
		v.extSnap = extensions.NewSnapshot(extensions.CommonVersion(s.ExtensionVersion, v.extVersion))
	}
	v.envs = v.generateRequestEnvs()
	return v
}

// ExtensionSnapshot returns the single capability snapshot the validator's
// type checking and request environment construction use. Pass it to the
// evaluator (e.g. x/exp/eval.EvalWithExtensions) so evaluation uses the same
// snapshot.
func (v *Validator) ExtensionSnapshot() *ExtensionSnapshot { return v.extSnap }

// isKnownEntityType returns true if the entity type exists in the schema
// as either a regular entity type or an enum type.
func (v *Validator) isKnownEntityType(et types.EntityType) bool {
	_, inEntities := v.schema.Entities[et]
	_, inEnums := v.schema.Enums[et]
	return inEntities || inEnums
}
