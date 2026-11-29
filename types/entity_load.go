package types

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/go-json-experiment/json/jsontext"
)

// The error kinds reported by LoadEntities and FreezeEntities. Use errors.Is
// with the Err of an EntityLoadError (or with an EntityLoadErrors converted to
// an error via its Err method) to classify the problems found while loading.
var (
	// ErrDuplicateKey indicates that a JSON object contained the same member
	// name twice. Unmarshaling reports such input as a generic decode error;
	// loading reports the path of the second occurrence.
	ErrDuplicateKey = errors.New("duplicate key")

	// ErrUnknownEntityType indicates that an entity UID named a type that
	// isn't a valid Cedar path.
	ErrUnknownEntityType = errors.New("unknown entity type")

	// ErrUnknownExtension indicates that an "__extn" escape named a function
	// that isn't one of ip, decimal, datetime, or duration.
	ErrUnknownExtension = errors.New("unknown extension function")

	// ErrInvalidValue indicates that a value couldn't be interpreted, such as
	// a datetime or duration string that doesn't parse.
	ErrInvalidValue = errors.New("invalid value")

	// ErrMissingEntityReference indicates that an entity lists a parent that
	// isn't in the loaded set. This problem is recoverable: the entity stays
	// in the graph, and the graph can be completed later with EntityGraph.With.
	ErrMissingEntityReference = errors.New("missing entity reference")
)

// An EntityLoadError describes a single problem found while loading entities.
// Path locates the offending value: a JSON path such as `$[2].attrs.created`
// for LoadEntities, or the string form of an entity's UID for FreezeEntities
// and EntityGraph.With.
type EntityLoadError struct {
	Path string
	Err  error
}

func (e EntityLoadError) Error() string {
	return e.Path + ": " + e.Err.Error()
}

func (e EntityLoadError) Unwrap() error {
	return e.Err
}

// EntityLoadErrors lists the problems found while loading entities, in
// document order for LoadEntities and in UID order for FreezeEntities.
type EntityLoadErrors []EntityLoadError

func (es EntityLoadErrors) Error() string {
	if len(es) == 1 {
		return es[0].Error()
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "%d entity load errors:", len(es))
	for _, e := range es {
		fmt.Fprintf(&sb, "\n  %s", e)
	}
	return sb.String()
}

// Unwrap returns the underlying errors, so that errors.Is and errors.As can
// classify an EntityLoadErrors converted to an error via Err.
func (es EntityLoadErrors) Unwrap() []error {
	errs := make([]error, len(es))
	for i, e := range es {
		errs[i] = e.Err
	}
	return errs
}

// Err returns nil if there are no errors, and es otherwise.
func (es EntityLoadErrors) Err() error {
	if len(es) == 0 {
		return nil
	}
	return es
}

// An EntityGraph is a frozen set of entities, validated and made immutable by
// LoadEntities, FreezeEntities, or EntityGraph.With. It implements
// EntityGetter, so it can be passed directly to cedar.Authorize.
//
// The entities in a graph can't be modified through the graph or through the
// data the graph was built from: graphs built from JSON own their values
// outright, and graphs built from an EntityMap hold a copy of it. (Entity
// attributes, tags, and parents are immutable values already.) To change a
// graph, derive a new one with With, or edit a mutable copy from Clone and
// freeze it again.
type EntityGraph struct {
	entities EntityMap
}

var _ EntityGetter = (*EntityGraph)(nil)

// Get returns the Entity for uid, or false if the graph doesn't contain it.
func (g *EntityGraph) Get(uid EntityUID) (Entity, bool) {
	ent, ok := g.entities[uid]
	return ent, ok
}

// Len returns the number of entities in the graph.
func (g *EntityGraph) Len() int {
	return len(g.entities)
}

// Clone returns a mutable EntityMap copy of the graph. Changes to it don't
// affect the graph.
func (g *EntityGraph) Clone() EntityMap {
	return maps.Clone(g.entities)
}

// MarshalJSON marshals the graph as a JSON array of entities, exactly as
// EntityMap.MarshalJSON does.
func (g *EntityGraph) MarshalJSON() ([]byte, error) {
	return g.entities.MarshalJSON()
}

// With returns a new graph with the given entities added, revalidated as
// FreezeEntities does. Adding an entity whose UID is already in the graph is
// an error, and the original entity is kept. The receiver is unchanged.
//
// With is the way to recover from ErrMissingEntityReference: load the partial
// graph, create the missing entities, and add them with With.
func (g *EntityGraph) With(entities ...Entity) (*EntityGraph, EntityLoadErrors) {
	m := g.Clone()
	if m == nil {
		m = EntityMap{}
	}
	var errs EntityLoadErrors
	for _, e := range entities {
		if _, dup := m[e.UID]; dup {
			errs = append(errs, EntityLoadError{
				Path: e.UID.String(),
				Err:  fmt.Errorf("%w: duplicate entity %s", errJSONInvalidEntity, e.UID),
			})
			continue
		}
		m[e.UID] = e
	}
	frozen, refErrs := FreezeEntities(m)
	return frozen, append(errs, refErrs...)
}

// FreezeEntities validates entities and returns them as a frozen EntityGraph.
// Every parent of every entity must be in the set; each missing reference is
// reported as a recoverable ErrMissingEntityReference error whose Path is the
// referring entity's UID. The graph holds a copy of the map, so later changes
// to entities don't affect it.
func FreezeEntities(entities EntityMap) (*EntityGraph, EntityLoadErrors) {
	frozen := maps.Clone(entities)
	if frozen == nil {
		frozen = EntityMap{}
	}
	var refs []entityRef
	for _, ent := range sortedEntities(frozen) {
		parents := ent.Parents.Slice()
		slices.SortFunc(parents, func(a, b EntityUID) int {
			return strings.Compare(a.String(), b.String())
		})
		for _, p := range parents {
			refs = append(refs, entityRef{path: ent.UID.String(), to: p})
		}
	}
	return &EntityGraph{entities: frozen}, missingReferenceErrors(frozen, refs)
}

// LoadEntities parses a JSON array of entities into a frozen EntityGraph,
// validating as it parses. It accepts exactly the documents that
// EntityMap.UnmarshalJSON accepts (including null, meaning an empty set) and
// applies the same JSON shape and case rules, but instead of failing on the
// first problem it collects every problem it can find:
//
//   - Duplicate object member names, unknown entity types, unknown extension
//     functions, and values that don't parse (such as bad datetimes) are
//     reported with a JSON path, and the entity containing them is left out
//     of the graph.
//   - An entity whose parents aren't all in the set stays in the graph and is
//     reported as a recoverable ErrMissingEntityReference error, so a partial
//     set can be completed with EntityGraph.With instead of being discarded.
//
// The returned graph is nil only when the JSON itself couldn't be parsed or
// isn't an array of entities. Otherwise the graph holds every entity that
// loaded cleanly, and errs lists everything that went wrong; if errs is
// non-empty, the graph is partial. Authorization results for a graph that
// loaded without errors are the same as for the equivalent EntityMap.
func LoadEntities(b []byte) (*EntityGraph, EntityLoadErrors) {
	l := &entityLoader{}
	dec := jsontext.NewDecoder(bytes.NewReader(b), jsontext.AllowDuplicateNames(true))

	tok, err := dec.ReadToken()
	if err != nil {
		l.errorf(fmt.Errorf("%w: %w", errJSONDecode, err))
		return nil, l.errs
	}

	var graph *EntityGraph
	switch tok.Kind() {
	case jsontext.KindNull:
		// As with EntityMap.UnmarshalJSON, null means an empty set.
		graph = &EntityGraph{entities: EntityMap{}}
	case jsontext.KindBeginArray:
		entities := EntityMap{}
		for i := 0; dec.PeekKind() != jsontext.KindEndArray; i++ {
			beforeErrs, beforeRefs := len(l.errs), len(l.refs)
			l.pushIndex(i)
			node, err := l.parseJSON(dec)
			if err != nil {
				// The syntax error has already been reported.
				return nil, l.errs
			}
			ent, ok := l.convertEntity(node)
			l.pop()
			if ok && len(l.errs) == beforeErrs {
				if _, dup := entities[ent.UID]; dup {
					l.pushIndex(i)
					l.pushMember("uid")
					l.errorf(fmt.Errorf("%w: duplicate entity %s", errJSONInvalidEntity, ent.UID))
					l.pop()
					l.pop()
					ok = false
				}
			}
			if ok && len(l.errs) == beforeErrs {
				entities[ent.UID] = ent
			} else {
				// The entity is left out of the graph, so its parent
				// references mustn't be checked.
				l.refs = l.refs[:beforeRefs]
			}
		}
		// The ']' token can't fail to parse after a successful peek.
		_, _ = dec.ReadToken()
		l.errs = append(l.errs, missingReferenceErrors(entities, l.refs)...)
		graph = &EntityGraph{entities: entities}
	default:
		l.errorf(fmt.Errorf("%w: expected an array of entities", errJSONInvalidEntity))
		return nil, l.errs
	}

	if _, err := dec.ReadToken(); err != io.EOF {
		if err == nil {
			err = errors.New("unexpected trailing data")
		}
		l.errorf(fmt.Errorf("%w: %w", errJSONDecode, err))
		return nil, l.errs
	}
	return graph, l.errs
}

// sortedEntities returns the entities in m ordered by UID, the same order
// EntityMap.MarshalJSON uses.
func sortedEntities(m EntityMap) []Entity {
	s := slices.Collect(maps.Values(m))
	slices.SortFunc(s, func(a, b Entity) int {
		return strings.Compare(a.UID.String(), b.UID.String())
	})
	return s
}

// An entityRef records that the entity loaded at path refers to the entity
// UID to, so that the reference can be checked once the whole set is known.
type entityRef struct {
	path string
	to   EntityUID
}

// missingReferenceErrors reports a recoverable error for every reference to
// an entity that isn't in the set.
func missingReferenceErrors(g EntityMap, refs []entityRef) EntityLoadErrors {
	var errs EntityLoadErrors
	for _, r := range refs {
		if _, ok := g[r.to]; !ok {
			errs = append(errs, EntityLoadError{
				Path: r.path,
				Err:  fmt.Errorf("%w: %s", ErrMissingEntityReference, r.to),
			})
		}
	}
	return errs
}

// An entityLoader holds the state of a LoadEntities call: the errors found so
// far, the path of the value being parsed, and the parent references to check
// once every entity has been parsed.
type entityLoader struct {
	errs EntityLoadErrors
	path []string
	refs []entityRef
}

func (l *entityLoader) errorf(err error) {
	l.errs = append(l.errs, EntityLoadError{Path: l.pathString(), Err: err})
}

func (l *entityLoader) pathString() string {
	return "$" + strings.Join(l.path, "")
}

func (l *entityLoader) pushIndex(i int) {
	l.path = append(l.path, "["+strconv.Itoa(i)+"]")
}

func (l *entityLoader) pushMember(name string) {
	if isPathIdent(name) {
		l.path = append(l.path, "."+name)
	} else {
		l.path = append(l.path, "["+strconv.Quote(name)+"]")
	}
}

func (l *entityLoader) pop() {
	l.path = l.path[:len(l.path)-1]
}

// isPathIdent reports whether name can be written after a dot in a JSON path.
func isPathIdent(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_' || (i > 0 && r >= '0' && r <= '9') {
			continue
		}
		return false
	}
	return true
}

// A jsonValue is a parsed JSON value. Object members are kept in order, with
// duplicates removed (the first occurrence wins); duplicate names have
// already been reported by the time a jsonValue is inspected.
type jsonValue struct {
	kind    jsontext.Kind
	str     string // string value or raw number literal
	boolean bool
	members []jsonMember // kind == jsontext.KindBeginObject
	elems   []*jsonValue // kind == jsontext.KindBeginArray
}

type jsonMember struct {
	name  string
	value *jsonValue
}

// errAbortLoad unwinds parseJSON after a JSON syntax error has been reported.
var errAbortLoad = errors.New("abort entity load")

// parseJSON parses one JSON value from dec into a jsonValue, reporting
// duplicate member names as it goes. A JSON syntax error is reported at the
// path where it occurs and aborts the whole load: parseJSON returns
// errAbortLoad.
func (l *entityLoader) parseJSON(dec *jsontext.Decoder) (*jsonValue, error) {
	switch dec.PeekKind() {
	case jsontext.KindBeginObject:
		if _, err := dec.ReadToken(); err != nil {
			return nil, l.syntaxError(err)
		}
		n := &jsonValue{kind: jsontext.KindBeginObject}
		seen := map[string]bool{}
		for dec.PeekKind() != jsontext.KindEndObject {
			tok, err := dec.ReadToken()
			if err != nil {
				return nil, l.syntaxError(err)
			}
			name := tok.String()
			l.pushMember(name)
			dup := seen[name]
			if dup {
				l.errorf(fmt.Errorf("%w: %q", ErrDuplicateKey, name))
			}
			seen[name] = true
			child, err := l.parseJSON(dec)
			l.pop()
			if err != nil {
				return nil, err
			}
			if !dup {
				n.members = append(n.members, jsonMember{name, child})
			}
		}
		// The '}' token can't fail to parse after a successful peek.
		_, _ = dec.ReadToken()
		return n, nil
	case jsontext.KindBeginArray:
		if _, err := dec.ReadToken(); err != nil {
			return nil, l.syntaxError(err)
		}
		n := &jsonValue{kind: jsontext.KindBeginArray}
		for i := 0; dec.PeekKind() != jsontext.KindEndArray; i++ {
			l.pushIndex(i)
			elem, err := l.parseJSON(dec)
			l.pop()
			if err != nil {
				return nil, err
			}
			n.elems = append(n.elems, elem)
		}
		// The ']' token can't fail to parse after a successful peek.
		_, _ = dec.ReadToken()
		return n, nil
	default:
		tok, err := dec.ReadToken()
		if err != nil {
			return nil, l.syntaxError(err)
		}
		n := &jsonValue{kind: tok.Kind()}
		switch tok.Kind() {
		case jsontext.KindString, jsontext.KindNumber:
			n.str = tok.String()
		case jsontext.KindTrue:
			n.boolean = true
		}
		return n, nil
	}
}

// syntaxError reports a JSON syntax error at the current path and returns
// errAbortLoad.
func (l *entityLoader) syntaxError(err error) error {
	l.errorf(fmt.Errorf("%w: %w", errJSONDecode, err))
	return errAbortLoad
}

// convertEntity converts a parsed JSON value to an Entity, following the same
// rules as Entity.UnmarshalJSON. It reports any problems it finds and returns
// false if the entity is unusable.
func (l *entityLoader) convertEntity(n *jsonValue) (Entity, bool) {
	if n.kind != jsontext.KindBeginObject {
		l.errorf(fmt.Errorf("%w: entity must be an object", errJSONInvalidEntity))
		return Entity{}, false
	}
	var uid, parents, attrs, tags *jsonValue
	for _, m := range n.members {
		switch m.name {
		case "uid":
			uid = m.value
		case "parents":
			parents = m.value
		case "attrs":
			attrs = m.value
		case "tags":
			tags = m.value
		}
	}

	ok := true
	var ent Entity

	if uid == nil || uid.kind == jsontext.KindNull {
		l.errorf(fmt.Errorf(`%w: "uid" is missing or null`, errJSONInvalidEntity))
		ok = false
	} else {
		l.pushMember("uid")
		u, uidOK := l.convertEntityUID(uid)
		l.pop()
		if uidOK {
			ent.UID = u
		} else {
			ok = false
		}
	}

	if parents == nil || parents.kind == jsontext.KindNull {
		l.errorf(fmt.Errorf(`%w: "parents" is missing or null`, errJSONInvalidEntity))
		ok = false
	} else if parents.kind != jsontext.KindBeginArray {
		l.pushMember("parents")
		l.errorf(fmt.Errorf(`%w: "parents" must be an array`, errJSONInvalidEntity))
		l.pop()
		ok = false
	} else {
		l.pushMember("parents")
		var uids []EntityUID
		parentsOK := true
		for j, e := range parents.elems {
			l.pushIndex(j)
			u, uidOK := l.convertEntityUID(e)
			if uidOK {
				uids = append(uids, u)
				l.refs = append(l.refs, entityRef{path: l.pathString(), to: u})
			} else {
				parentsOK = false
			}
			l.pop()
		}
		l.pop()
		if parentsOK {
			ent.Parents = NewEntityUIDSet(uids...)
		} else {
			ok = false
		}
	}

	if attrs == nil || attrs.kind == jsontext.KindNull {
		l.errorf(fmt.Errorf(`%w: "attrs" is missing or null`, errJSONInvalidEntity))
		ok = false
	} else {
		l.pushMember("attrs")
		a, attrsOK := l.convertRecord(attrs)
		l.pop()
		if attrsOK {
			ent.Attributes = a
		} else {
			ok = false
		}
	}

	if tags != nil {
		if tags.kind == jsontext.KindNull {
			l.pushMember("tags")
			l.errorf(fmt.Errorf(`%w: "tags" is null`, errJSONInvalidEntity))
			l.pop()
			ok = false
		} else {
			l.pushMember("tags")
			t, tagsOK := l.convertRecord(tags)
			l.pop()
			if tagsOK {
				ent.Tags = t
			} else {
				ok = false
			}
		}
	}

	return ent, ok
}

// convertEntityUID converts a parsed JSON value to an EntityUID, following
// the same rules as EntityUID.UnmarshalJSON: the explicit form
// {"__entity": {"type": ..., "id": ...}} takes precedence over the implicit
// form {"type": ..., "id": ...}, and unknown members are ignored.
func (l *entityLoader) convertEntityUID(n *jsonValue) (EntityUID, bool) {
	if n.kind != jsontext.KindBeginObject {
		l.errorf(fmt.Errorf("%w: entity UID must be an object", errJSONEntityNotFound))
		return EntityUID{}, false
	}
	var entityForm, typ, id *jsonValue
	for _, m := range n.members {
		switch m.name {
		case "__entity":
			entityForm = m.value
		case "type":
			typ = m.value
		case "id":
			id = m.value
		}
	}
	if entityForm != nil && entityForm.kind != jsontext.KindNull {
		typ, id = nil, nil
		if entityForm.kind == jsontext.KindBeginObject {
			for _, m := range entityForm.members {
				switch m.name {
				case "type":
					typ = m.value
				case "id":
					id = m.value
				}
			}
		}
	}
	if typ == nil || id == nil || typ.kind != jsontext.KindString || id.kind != jsontext.KindString {
		l.errorf(fmt.Errorf("%w", errJSONEntityNotFound))
		return EntityUID{}, false
	}
	t, err := NewEntityType(typ.str)
	if err != nil {
		l.errorf(fmt.Errorf("%w: %q", ErrUnknownEntityType, typ.str))
		return EntityUID{}, false
	}
	return NewEntityUID(t, String(id.str)), true
}

// convertRecord converts a parsed JSON value to a Record, following the same
// rules as Record.UnmarshalJSON.
func (l *entityLoader) convertRecord(n *jsonValue) (Record, bool) {
	v, ok := l.convertValue(n)
	if !ok {
		return Record{}, false
	}
	rec, ok := v.(Record)
	if !ok {
		l.errorf(fmt.Errorf("%w: %s is not a record", errJSONDecode, v.MarshalCedar()))
		return Record{}, false
	}
	if rec.Len() == 0 {
		rec = Record{}
	}
	return rec, true
}

// convertValue converts a parsed JSON value to a Value, following the same
// rules as UnmarshalJSON. It reports any problems it finds and returns false
// if the value is unusable.
func (l *entityLoader) convertValue(n *jsonValue) (Value, bool) {
	switch n.kind {
	case jsontext.KindString:
		return String(n.str), true
	case jsontext.KindTrue, jsontext.KindFalse:
		return Boolean(n.boolean), true
	case jsontext.KindNumber:
		if n.str == "-0" {
			// Match Rust behavior for -0
			l.errorf(fmt.Errorf("%w: -0 is not a valid Long", errJSONLongOutOfRange))
			return nil, false
		}
		i, err := strconv.ParseInt(n.str, 10, 64)
		if err != nil {
			l.errorf(fmt.Errorf("%w: %w", errJSONLongOutOfRange, err))
			return nil, false
		}
		return Long(i), true
	case jsontext.KindNull:
		l.errorf(fmt.Errorf("%w: %v", errJSONUnsupportedType, n.kind))
		return nil, false
	case jsontext.KindBeginArray:
		vals := make([]Value, 0, len(n.elems))
		ok := true
		for i, e := range n.elems {
			l.pushIndex(i)
			v, elemOK := l.convertValue(e)
			l.pop()
			if elemOK {
				vals = append(vals, v)
			} else {
				ok = false
			}
		}
		if !ok {
			return nil, false
		}
		return NewSet(vals...), true
	}
	return l.convertRecordValue(n)
}

// convertRecordValue converts a parsed JSON object to a Value, unescaping the
// "__entity" and "__extn" forms as UnmarshalJSON does.
func (l *entityLoader) convertRecordValue(n *jsonValue) (Value, bool) {
	if len(n.members) == 1 {
		m := n.members[0]
		if m.name == "__entity" || m.name == "__extn" {
			l.pushMember(m.name)
			v, ok := l.convertValue(m.value)
			l.pop()
			if !ok {
				return nil, false
			}
			if m.name == "__entity" {
				if uid, isUID := coerceValueToEntityUID(v); isUID {
					if _, err := NewEntityType(string(uid.Type)); err != nil {
						l.errorf(fmt.Errorf("%w: %q", ErrUnknownEntityType, uid.Type))
						return nil, false
					}
					return uid, true
				}
			} else {
				return l.convertExtension(v)
			}
			return NewRecord(RecordMap{String(m.name): v}), true
		}
	}
	recMap := make(RecordMap, len(n.members))
	ok := true
	for _, m := range n.members {
		l.pushMember(m.name)
		v, memberOK := l.convertValue(m.value)
		l.pop()
		if memberOK {
			recMap[String(m.name)] = v
		} else {
			ok = false
		}
	}
	if !ok {
		return nil, false
	}
	return NewRecord(recMap), true
}

// convertExtension converts the value of an "__extn" escape to an extension
// value, following the same rules as coerceValueToExtensionFunction. A value
// that doesn't precisely fit the extension shape is kept as a Record.
func (l *entityLoader) convertExtension(v Value) (Value, bool) {
	rec, ok := v.(Record)
	if ok {
		fnVal, hasFn := rec.Get("fn")
		arg, hasArg := rec.Get("arg")
		fn, fnIsString := fnVal.(String)
		if hasFn && hasArg && fnIsString {
			parse, known := extensionParsers[string(fn)]
			if !known {
				l.errorf(fmt.Errorf("%w: %q", ErrUnknownExtension, fn))
				return nil, false
			}
			argStr, argIsString := arg.(String)
			if !argIsString {
				l.errorf(fmt.Errorf("%w: argument to %s must be a string", ErrInvalidValue, fn))
				return nil, false
			}
			val, err := parse(string(argStr))
			if err != nil {
				l.errorf(fmt.Errorf("%w: %w", ErrInvalidValue, err))
				return nil, false
			}
			return val, true
		}
	}
	return NewRecord(RecordMap{"__extn": v}), true
}
