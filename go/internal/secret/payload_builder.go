// +gobra

package secret

// Builder assembles one child stdin payload from literal text and secrets
// that must be embedded in a fixed shape (a "user:password" line or a JSON
// document). The assembled bytes leave the process only as a Payload.
type Builder struct{ out []byte }

// Literal appends non-secret text.
//
// @ trusted
// @ decreases _
func (b *Builder) Literal(text string) *Builder {
	b.out = append(b.out, text...)
	return b
}

// Raw appends the secret verbatim.
//
// @ trusted
// @ decreases _
func (b *Builder) Raw(s Secret) *Builder {
	b.out = s.appendRaw(b.out)
	return b
}

// JSONString appends the secret as a JSON string literal, escaped like
// Python's json.dumps(ensure_ascii=True).
//
// @ trusted
// @ decreases _
func (b *Builder) JSONString(s Secret) *Builder {
	b.out = appendPythonJSONString(b.out, s.bytes())
	return b
}

// Payload moves the accumulated bytes into a Payload and empties the builder.
//
// @ trusted
// @ decreases _
func (b *Builder) Payload() Payload {
	out := b.out
	b.out = nil
	return Payload{s: FromBytes(out)}
}

// Wipe discards the accumulated bytes without producing a Payload.
//
// @ trusted
// @ decreases _
func (b *Builder) Wipe() {
	clear(b.out)
	b.out = nil
}

// Contains reports whether the secret holds the byte c.
//
// @ trusted
// @ decreases _
func (s Secret) Contains(c byte) bool { return s.indexByte(c) >= 0 }
