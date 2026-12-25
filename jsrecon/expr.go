package jsrecon

import (
	"regexp"
	"strings"
)

// unknown marks a part of a URL expression whose value the source does not say.
const unknown = "\x00"

const (
	maxDepth    = 4
	maxExpr     = 600   // how far one URL expression may reach
	maxLookback = 20000 // how far back a name's assignment is searched
	// A one or two letter name is reused by every minified function, so only an
	// assignment right before the call can be the one in effect.
	maxShortLookback = 300
)

// evalExpr reads the string expression at src[i:]: literals, template literals,
// names assigned earlier in the file, + and .concat(). Parts that cannot be
// resolved come back as unknown. end is the index after the expression; ok is
// false when nothing there was a string.
func evalExpr(src string, i, depth int) (value string, end int, ok bool) {
	limit := min(len(src), i+maxExpr)
	var b strings.Builder
	for {
		v, next, literal := evalTerm(src[:limit], i, depth)
		if next < 0 {
			return b.String(), i, ok
		}
		b.WriteString(v)
		ok = ok || literal
		i = skipSpace(src[:limit], next)
		for strings.HasPrefix(src[i:limit], ".concat(") {
			args, after, lit := evalArgs(src[:limit], i+len(".concat("), depth)
			b.WriteString(args)
			ok = ok || lit
			i = skipSpace(src[:limit], after)
		}
		if i >= limit || src[i] != '+' || strings.HasPrefix(src[i:limit], "++") || strings.HasPrefix(src[i:limit], "+=") {
			return b.String(), i, ok
		}
		i = skipSpace(src[:limit], i+1)
	}
}

// evalArgs concatenates a call's arguments and returns the index after ")".
func evalArgs(src string, i, depth int) (value string, end int, ok bool) {
	var b strings.Builder
	for {
		i = skipSpace(src, i)
		if i >= len(src) {
			return b.String(), len(src), ok
		}
		if src[i] == ')' {
			return b.String(), i + 1, ok
		}
		v, next, lit := evalExpr(src, i, depth)
		if next <= i {
			return b.String(), len(src), ok
		}
		b.WriteString(v)
		ok = ok || lit
		i = skipSpace(src, next)
		if i < len(src) && src[i] == ',' {
			i++
		}
	}
}

func evalTerm(src string, i, depth int) (value string, end int, literal bool) {
	i = skipSpace(src, i)
	if i >= len(src) {
		return "", -1, false
	}
	switch c := src[i]; {
	case c == '"' || c == '\'':
		if v, next, ok := readQuoted(src, i); ok {
			return v, next, true
		}
		return "", -1, false
	case c == '`':
		return readTemplate(src, i, depth)
	case c == '(':
		v, next, lit := evalExpr(src, i+1, depth)
		next = skipSpace(src, next)
		if next < len(src) && src[next] == ')' {
			return v, next + 1, lit
		}
		// A conditional, a comma expression…: skip it as one unknown value.
		if next = skipBalanced(src, i); next < 0 {
			return "", -1, false
		}
		return unknown, next, false
	case isNameStart(c):
		return evalName(src, i, depth)
	case c >= '0' && c <= '9':
		for i < len(src) && src[i] >= '0' && src[i] <= '9' {
			i++
		}
		return unknown, i, false
	}
	return "", -1, false
}

func readQuoted(src string, i int) (string, int, bool) {
	quote := src[i]
	var b strings.Builder
	for i++; i < len(src); i++ {
		switch src[i] {
		case quote:
			return b.String(), i + 1, true
		case '\n':
			return "", i, false
		case '\\':
			i++
			if i < len(src) {
				b.WriteByte(src[i])
			}
		default:
			b.WriteByte(src[i])
		}
	}
	return "", i, false
}

func readTemplate(src string, i, depth int) (string, int, bool) {
	var b strings.Builder
	for i++; i < len(src); i++ {
		switch {
		case src[i] == '`':
			return b.String(), i + 1, true
		case src[i] == '\\':
			i++
			if i < len(src) {
				b.WriteByte(src[i])
			}
		case strings.HasPrefix(src[i:], "${"):
			end := skipBalanced(src, i+1)
			if end < 0 {
				return "", i, false
			}
			inner := src[i+2 : end-1]
			v, next, _ := evalExpr(inner, 0, depth)
			// Names are looked up in the whole file, not inside the braces.
			if m := nameOnly.FindString(inner); m != "" {
				v = lookup(src, i, m, depth)
			} else if skipSpace(inner, next) < len(inner) || v == "" {
				v = unknown
			}
			b.WriteString(v)
			i = end - 1
		default:
			b.WriteByte(src[i])
		}
	}
	return "", i, false
}

var nameOnly = regexp.MustCompile(`^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$`)

// evalName reads a name with its member accesses and calls. A plain name is
// replaced by what it was last assigned; a call's result is unknown.
func evalName(src string, i, depth int) (string, int, bool) {
	start := i
	plain := true
	for i < len(src) {
		switch c := src[i]; {
		case isNameStart(c) || c >= '0' && c <= '9':
			i++
		case c == '.' && i+1 < len(src) && isNameStart(src[i+1]):
			if strings.HasPrefix(src[i:], ".concat(") {
				return resolved(lookupIf(plain, src, start, src[start:i], depth), i)
			}
			i++
		case c == '(' || c == '[':
			end := skipBalanced(src, i)
			if end < 0 {
				return unknown, len(src), false
			}
			plain, i = false, end
		default:
			return resolved(lookupIf(plain, src, start, src[start:i], depth), i)
		}
	}
	return resolved(lookupIf(plain, src, start, src[start:i], depth), i)
}

// resolved marks a name's value as a string once any part of it is known.
func resolved(v string, end int) (string, int, bool) {
	return v, end, strings.Trim(v, unknown) != ""
}

func lookupIf(plain bool, src string, at int, name string, depth int) string {
	if !plain {
		return unknown
	}
	return lookup(src, at, name, depth)
}

// lookup resolves a name from the closest assignment before at.
func lookup(src string, at int, name string, depth int) string {
	if depth >= maxDepth {
		return unknown
	}
	name = name[strings.LastIndexByte(name, '.')+1:]
	back := maxLookback
	if len(name) < 3 {
		back = maxShortLookback
	}
	from := max(0, at-back)
	window := src[from:at]
	for {
		k := strings.LastIndex(window, name)
		if k < 0 {
			return unknown
		}
		after := skipSpace(src, from+k+len(name))
		bounded := k == 0 || !isNamePart(window[k-1])
		if bounded && after+1 < at && (src[after] == '=' && src[after+1] != '=' && src[after+1] != '>' || src[after] == ':') {
			if v, _, ok := evalExpr(src[:at], after+1, depth+1); ok {
				return v
			}
			return unknown
		}
		window = window[:k]
	}
}

// skipBalanced returns the index after the bracket matching the one at src[i],
// or -1. Brackets inside string literals do not count.
func skipBalanced(src string, i int) int {
	depth := 0
	for ; i < len(src); i++ {
		switch src[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; depth == 0 {
				return i + 1
			}
		case '"', '\'':
			_, next, ok := readQuoted(src, i)
			if !ok {
				return -1
			}
			i = next - 1
		}
	}
	return -1
}

func skipSpace(src string, i int) int {
	for i < len(src) && (src[i] == ' ' || src[i] == '\t' || src[i] == '\n' || src[i] == '\r') {
		i++
	}
	return i
}

func isNameStart(c byte) bool {
	return c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isNamePart(c byte) bool { return isNameStart(c) || c >= '0' && c <= '9' }
