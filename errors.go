package cedar

import "github.com/cedar-policy/cedar-go/types"

// The entity loading error kinds, aliased from the types package so that
// errors.Is works with either name. See LoadEntities and FreezeEntities.
var (
	// ErrDuplicateKey indicates that a JSON object contained the same member
	// name twice.
	ErrDuplicateKey = types.ErrDuplicateKey

	// ErrUnknownEntityType indicates that an entity UID named a type that
	// isn't a valid Cedar path.
	ErrUnknownEntityType = types.ErrUnknownEntityType

	// ErrUnknownExtension indicates that an "__extn" escape named a function
	// that isn't one of ip, decimal, datetime, or duration.
	ErrUnknownExtension = types.ErrUnknownExtension

	// ErrInvalidValue indicates that a value couldn't be interpreted, such as
	// a datetime or duration string that doesn't parse.
	ErrInvalidValue = types.ErrInvalidValue

	// ErrMissingEntityReference indicates that an entity lists a parent that
	// isn't in the loaded set. It is recoverable: the entity stays in the
	// graph, and the graph can be completed later with EntityGraph.With.
	ErrMissingEntityReference = types.ErrMissingEntityReference
)
