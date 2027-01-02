// This file tells whether a site lets in only some addresses. We ask from this
// server, which is often one of them: then an open file is not open to everybody.
// A rule that is not understood counts as "open", so the finding stays red.

package checks

import (
	"regexp"
	"slices"
	"strings"
)

// isEveryone tells that a list of addresses leaves nobody out.
func isEveryone(address string) bool {
	return address == "all" || strings.HasSuffix(address, "/0")
}

// canMatch tells whether a prefix or regular expression of a location can
// catch one of the paths that we ask for.
func canMatch(pattern string, isRegex, foldCase bool) bool {
	matches := func(path string) bool { return strings.HasPrefix(path, pattern) }
	if isRegex {
		if foldCase {
			pattern = "(?i)" + pattern
		}
		expression, err := regexp.Compile(pattern)
		if err != nil {
			return true
		}
		matches = expression.MatchString
	}
	return slices.ContainsFunc(secretFiles, func(f secretFile) bool { return matches(f.path) })
}

// nginxRules are the "allow" and "deny" of one block.
type nginxRules struct {
	given   bool // the block has its own, so it takes none from outside
	denyAll bool
	open    bool // "allow all" comes first
}

func (r *nginxRules) add(name, address string) {
	r.given = true
	if name == "deny" {
		r.denyAll = r.denyAll || address == "all"
	} else if !r.denyAll && isEveryone(address) {
		r.open = true // the first rule that fits wins
	}
}

func (r nginxRules) limited() bool { return r.denyAll && !r.open }

type nginxLocation struct {
	modifier, pattern string
	parent            *nginxLocation
	rules             nginxRules
}

// newLocation reads the words of "location [=|~|~*|^~] pattern".
func newLocation(args []string, parent *nginxLocation) *nginxLocation {
	l := &nginxLocation{parent: parent}
	if len(args) > 1 {
		l.modifier, l.pattern = args[0], args[1]
	} else if len(args) == 1 {
		l.pattern = args[0]
		for _, modifier := range []string{"~*", "~", "=", "^~"} {
			if rest, ok := strings.CutPrefix(l.pattern, modifier); ok {
				l.modifier, l.pattern = modifier, rest
				break
			}
		}
	}
	return l
}

// servesSecrets is false for a location that none of our paths can get into.
func (l *nginxLocation) servesSecrets() bool {
	switch l.modifier {
	case "~", "~*":
		return canMatch(l.pattern, true, l.modifier == "~*")
	case "=":
		return slices.ContainsFunc(secretFiles, func(f secretFile) bool { return f.path == l.pattern })
	}
	// "@name" is reached only after the rules of another location were passed.
	return canMatch(l.pattern, false, false)
}

// limits wants every way to a secret file to be closed to strangers.
func (s *nginxServer) limits(http nginxRules) bool {
	outside := s.access
	if !outside.given {
		outside = http
	}
	effective := func(l *nginxLocation) bool {
		for ; l != nil; l = l.parent {
			if l.rules.given {
				return l.rules.limited()
			}
		}
		return outside.limited()
	}
	rest := outside.limited() // for paths that no location catches
	for _, l := range s.locations {
		if l.parent == nil && l.pattern == "/" && (l.modifier == "" || l.modifier == "^~") {
			rest = effective(l)
		}
		if l.servesSecrets() && !effective(l) {
			return false
		}
	}
	return rest
}
