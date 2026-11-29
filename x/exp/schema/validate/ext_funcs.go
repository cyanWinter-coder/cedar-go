package validate

import (
	"fmt"
	"strings"

	"github.com/cedar-policy/cedar-go/internal/extensions"
	"github.com/cedar-policy/cedar-go/types"
)

type extFuncSig struct {
	isConstructor bool
	argTypes      []cedarType
	returnType    cedarType
}

// extFuncTypes maps an extension function name to its registered overloads.
// Which of these overloads a policy may use is decided by the validator's
// capability snapshot, not by this table.
var extFuncTypes = map[types.Path][]extFuncSig{}

// registerExtFunc adds one overload of an extension function. Registering
// the same overload (same name and argument types) twice is ambiguous, so it
// panics instead of silently overwriting the previous registration.
func registerExtFunc(name types.Path, sig extFuncSig) {
	for _, existing := range extFuncTypes[name] {
		if sameExtArgTypes(existing.argTypes, sig.argTypes) {
			panic(fmt.Sprintf("duplicate registration of extension overload %s(%s)", name, extArgTypesString(sig.argTypes)))
		}
	}
	extFuncTypes[name] = append(extFuncTypes[name], sig)
}

func sameExtArgTypes(a, b []cedarType) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if cedarTypeName(a[i]) != cedarTypeName(b[i]) {
			return false
		}
	}
	return true
}

func extArgTypesString(ts []cedarType) string {
	names := make([]string, len(ts))
	for i, t := range ts {
		names[i] = cedarTypeName(t)
	}
	return strings.Join(names, ", ")
}

// enabledExtFuncs returns the registered overloads of name that are enabled
// in snap, in registration order.
func enabledExtFuncs(snap *extensions.Snapshot, name types.Path) []extFuncSig {
	var out []extFuncSig
	for _, sig := range extFuncTypes[name] {
		if _, ok := snap.Lookup(name, len(sig.argTypes)); ok {
			out = append(out, sig)
		}
	}
	return out
}

func init() {
	// Constructors
	registerExtFunc("ip", extFuncSig{isConstructor: true, argTypes: []cedarType{typeString{}}, returnType: typeExtension{"ipaddr"}})
	registerExtFunc("decimal", extFuncSig{isConstructor: true, argTypes: []cedarType{typeString{}}, returnType: typeExtension{"decimal"}})
	registerExtFunc("datetime", extFuncSig{isConstructor: true, argTypes: []cedarType{typeString{}}, returnType: typeExtension{"datetime"}})
	registerExtFunc("duration", extFuncSig{isConstructor: true, argTypes: []cedarType{typeString{}}, returnType: typeExtension{"duration"}})

	// Decimal methods
	registerExtFunc("lessThan", extFuncSig{argTypes: []cedarType{typeExtension{"decimal"}, typeExtension{"decimal"}}, returnType: typeBool{}})
	registerExtFunc("lessThanOrEqual", extFuncSig{argTypes: []cedarType{typeExtension{"decimal"}, typeExtension{"decimal"}}, returnType: typeBool{}})
	registerExtFunc("greaterThan", extFuncSig{argTypes: []cedarType{typeExtension{"decimal"}, typeExtension{"decimal"}}, returnType: typeBool{}})
	registerExtFunc("greaterThanOrEqual", extFuncSig{argTypes: []cedarType{typeExtension{"decimal"}, typeExtension{"decimal"}}, returnType: typeBool{}})

	// IPAddr methods
	registerExtFunc("isIpv4", extFuncSig{argTypes: []cedarType{typeExtension{"ipaddr"}}, returnType: typeBool{}})
	registerExtFunc("isIpv6", extFuncSig{argTypes: []cedarType{typeExtension{"ipaddr"}}, returnType: typeBool{}})
	registerExtFunc("isLoopback", extFuncSig{argTypes: []cedarType{typeExtension{"ipaddr"}}, returnType: typeBool{}})
	registerExtFunc("isMulticast", extFuncSig{argTypes: []cedarType{typeExtension{"ipaddr"}}, returnType: typeBool{}})
	registerExtFunc("isInRange", extFuncSig{argTypes: []cedarType{typeExtension{"ipaddr"}, typeExtension{"ipaddr"}}, returnType: typeBool{}})

	// Datetime methods
	registerExtFunc("toDate", extFuncSig{argTypes: []cedarType{typeExtension{"datetime"}}, returnType: typeExtension{"datetime"}})
	registerExtFunc("toTime", extFuncSig{argTypes: []cedarType{typeExtension{"datetime"}}, returnType: typeExtension{"duration"}})
	registerExtFunc("offset", extFuncSig{argTypes: []cedarType{typeExtension{"datetime"}, typeExtension{"duration"}}, returnType: typeExtension{"datetime"}})
	registerExtFunc("durationSince", extFuncSig{argTypes: []cedarType{typeExtension{"datetime"}, typeExtension{"datetime"}}, returnType: typeExtension{"duration"}})

	// Duration methods
	registerExtFunc("toDays", extFuncSig{argTypes: []cedarType{typeExtension{"duration"}}, returnType: typeLong{}})
	registerExtFunc("toHours", extFuncSig{argTypes: []cedarType{typeExtension{"duration"}}, returnType: typeLong{}})
	registerExtFunc("toMinutes", extFuncSig{argTypes: []cedarType{typeExtension{"duration"}}, returnType: typeLong{}})
	registerExtFunc("toSeconds", extFuncSig{argTypes: []cedarType{typeExtension{"duration"}}, returnType: typeLong{}})
	registerExtFunc("toMilliseconds", extFuncSig{argTypes: []cedarType{typeExtension{"duration"}}, returnType: typeLong{}})
}
