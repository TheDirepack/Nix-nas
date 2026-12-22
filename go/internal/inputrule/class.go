// +gobra

// Package inputrule holds the grammars of text that reaches the control plane
// from outside: identifiers, unit and dataset names, device selectors, host
// names, numbers and the keys of administrator-written Quadlet files. Each
// grammar is a scanner verified with Gobra rather than a regular expression,
// so what an admitted value may contain is a theorem and not a test table.
package inputrule

// Class is a set of ASCII bytes.
type Class int

// The classes, named after the bytes they hold.
const (
	Digits       Class = iota // 0-9
	LowerHex                  // 0-9 a-f
	Hex                       // 0-9 a-f A-F
	HexHyphen                 // Hex and -
	Lower                     // a-z
	LowerHyphen               // a-z -
	LowerDigits               // a-z 0-9
	Letters                   // a-z A-Z
	LettersUnder              // Letters and _
	Alnum                     // Letters and 0-9
	AlnumUnder                // Alnum and _
	UpperName                 // A-Z 0-9 _
	ZoneBytes                 // AlnumUnder and -
	VersionBytes              // Alnum and . -
	FileBytes                 // AlnumUnder and . -
	UserBytes                 // FileBytes and @
	NameBytes                 // FileBytes and :
	DatasetBytes              // NameBytes and %
	BinaryBytes               // FileBytes and / +
)

/*@
ghost
decreases
pure func digitSpec(b byte) bool { return '0' <= b && b <= '9' }

ghost
decreases
pure func lowerSpec(b byte) bool { return 'a' <= b && b <= 'z' }

ghost
decreases
pure func letterSpec(b byte) bool { return lowerSpec(b) || ('A' <= b && b <= 'Z') }

ghost
decreases
pure func hexSpec(b byte) bool { return digitSpec(b) || ('a' <= b && b <= 'f') || ('A' <= b && b <= 'F') }

ghost
decreases
pure func fileSpec(b byte) bool { return letterSpec(b) || digitSpec(b) || b == '_' || b == '.' || b == '-' }

// In is the membership of a byte in a class; an unknown class is empty.
ghost
decreases
pure func In(c Class, b byte) bool {
	return c == Digits ? digitSpec(b) :
		c == LowerHex ? (digitSpec(b) || ('a' <= b && b <= 'f')) :
		c == Hex ? hexSpec(b) :
		c == HexHyphen ? (hexSpec(b) || b == '-') :
		c == Lower ? lowerSpec(b) :
		c == LowerHyphen ? (lowerSpec(b) || b == '-') :
		c == LowerDigits ? (lowerSpec(b) || digitSpec(b)) :
		c == Letters ? letterSpec(b) :
		c == LettersUnder ? (letterSpec(b) || b == '_') :
		c == Alnum ? (letterSpec(b) || digitSpec(b)) :
		c == AlnumUnder ? (letterSpec(b) || digitSpec(b) || b == '_') :
		c == UpperName ? (('A' <= b && b <= 'Z') || digitSpec(b) || b == '_') :
		c == ZoneBytes ? (letterSpec(b) || digitSpec(b) || b == '_' || b == '-') :
		c == VersionBytes ? (letterSpec(b) || digitSpec(b) || b == '.' || b == '-') :
		c == FileBytes ? fileSpec(b) :
		c == UserBytes ? (fileSpec(b) || b == '@') :
		c == NameBytes ? (fileSpec(b) || b == ':') :
		c == DatasetBytes ? (fileSpec(b) || b == ':' || b == '%') :
		c == BinaryBytes ? (fileSpec(b) || b == '/' || b == '+') :
		false
}
@*/

// @ ensures res == digitSpec(b)
// @ decreases
func isDigit(b byte) (res bool) { return '0' <= b && b <= '9' }

// @ ensures res == letterSpec(b)
// @ decreases
func isLetter(b byte) (res bool) { return ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z') }

// @ ensures res == hexSpec(b)
// @ decreases
func isHex(b byte) (res bool) {
	return ('0' <= b && b <= '9') || ('a' <= b && b <= 'f') || ('A' <= b && b <= 'F')
}

// @ ensures res == fileSpec(b)
// @ decreases
func isFile(b byte) (res bool) {
	return isLetter(b) || isDigit(b) || b == '_' || b == '.' || b == '-'
}

// @ ensures res == In(c, b)
// @ decreases
func member(c Class, b byte) (res bool) {
	switch c {
	case Digits:
		return isDigit(b)
	case LowerHex:
		return isDigit(b) || ('a' <= b && b <= 'f')
	case Hex:
		return isHex(b)
	case HexHyphen:
		return isHex(b) || b == '-'
	case Lower:
		return 'a' <= b && b <= 'z'
	case LowerHyphen:
		return ('a' <= b && b <= 'z') || b == '-'
	case LowerDigits:
		return ('a' <= b && b <= 'z') || isDigit(b)
	case Letters:
		return isLetter(b)
	case LettersUnder:
		return isLetter(b) || b == '_'
	case Alnum:
		return isLetter(b) || isDigit(b)
	case AlnumUnder:
		return isLetter(b) || isDigit(b) || b == '_'
	case UpperName:
		return ('A' <= b && b <= 'Z') || isDigit(b) || b == '_'
	case ZoneBytes:
		return isLetter(b) || isDigit(b) || b == '_' || b == '-'
	case VersionBytes:
		return isLetter(b) || isDigit(b) || b == '.' || b == '-'
	case FileBytes:
		return isFile(b)
	case UserBytes:
		return isFile(b) || b == '@'
	case NameBytes:
		return isFile(b) || b == ':'
	case DatasetBytes:
		return isFile(b) || b == ':' || b == '%'
	case BinaryBytes:
		return isFile(b) || b == '/' || b == '+'
	}
	return false
}
