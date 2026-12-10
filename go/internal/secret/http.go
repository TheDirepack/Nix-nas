// +gobra

package secret

import (
	"bytes"
	"context"
	"net/http"
)

// SetHeader puts the token into a request header. net/http needs a string, so
// this copy cannot be wiped; only a short-lived process that disabled dumps
// may call it, and only for a request to a service on this machine.
//
// @ requires acc(t.Inner().Mem(), 1/16)
// @ ensures acc(t.Inner().Mem(), 1/16)
// @ decreases
func (t APIToken) SetHeader(h http.Header, name string, scheme Lit) {
	b := t.s.bytes()
	// @ unfold acc(t.s.Mem(), 1/32)
	value := string(scheme) + string(b)
	// @ fold acc(t.s.Mem(), 1/32)
	h.Set(name, value)
}

// Request builds a request whose body is the payload. The payload must not be
// destroyed before the response arrived.
//
// @ requires acc(p.Inner().Mem(), 1/16)
// @ ensures acc(p.Inner().Mem(), 1/16)
// @ decreases
func (p Payload) Request(ctx context.Context, method, url string) (*http.Request, error) {
	return http.NewRequestWithContext(ctx, method, url, bytes.NewReader(p.s.bytes()))
}

/*@
// cut and lineSplit are opaque: next to the buffers of three secrets, slices
// and concatenations can make the prover run until it crashes.
ghost
opaque
decreases
pure func cut(v seq[byte], from, to int) seq[byte] { return v[from:to] }

// lineSplit says that v is line, a newline and rest, and that line has no
// newline.
ghost
opaque
decreases
pure func lineSplit(v, line, rest seq[byte]) bool {
	return v == line ++ seq[byte]{ '\n' } ++ rest &&
		forall i int :: { line[i] } 0 <= i && i < len(line) ==> line[i] != '\n'
}

ghost
requires 0 <= at && at < len(v) && v[at] == '\n'
requires forall j int :: { v[j] } 0 <= j && j < at ==> v[j] != '\n'
ensures lineSplit(v, cut(v, 0, at), cut(v, at+1, len(v)))
decreases
func splitLine(v seq[byte], at int) {
	assert v == v[0:at] ++ seq[byte]{ '\n' } ++ v[at+1:len(v)]
	assert reveal cut(v, 0, at) == v[0:at]
	assert reveal cut(v, at+1, len(v)) == v[at+1:len(v)]
	assert reveal lineSplit(v, cut(v, 0, at), cut(v, at+1, len(v)))
}
@*/

// copyRange copies the bytes from:to of s into a new secret.
//
// @ requires acc(s.Mem(), 1/16) && 0 <= from && from <= to && to <= len(s.View())
// @ ensures acc(s.Mem(), 1/16) && res.Mem() && res.View() == cut(s.View(), from, to)
// @ decreases
func (s Secret) copyRange(from, to int) (res Secret) {
	b := s.bytes()
	data := make([]byte, to-from)
	// @ unfold acc(s.Mem(), 1/16)
	// @ invariant 0 <= i && i <= len(data) && len(data) == to-from
	// @ invariant forall j int :: { &data[j] } 0 <= j && j < len(data) ==> acc(&data[j])
	// @ invariant forall j int :: { &b[j] } 0 <= j && j < len(b) ==> acc(&b[j], 1/32)
	// @ invariant forall j int :: { data[j] } 0 <= j && j < i ==> data[j] == b[from+j]
	// @ decreases len(data) - i
	for i := 0; i < len(data); i++ {
		data[i] = b[from+i]
	}
	// @ assert seq(data) == reveal cut(seq(b), from, to)
	// @ fold acc(s.Mem(), 1/16)
	res = Secret{b: &box{data: data}}
	// @ fold res.Mem()
	return res
}

// CutLine splits s after its first newline and destroys s. The parts share no
// buffer with it.
//
// @ requires s.Mem()
// @ ensures s.Mem() && s.View() == seq[byte]{} && line.Mem() && rest.Mem()
// @ ensures ok ==> lineSplit(old(s.View()), line.View(), rest.View())
// @ decreases
func (s Secret) CutLine() (line, rest Secret, ok bool) {
	at := s.indexByte('\n')
	if at < 0 {
		s.Destroy()
		return Empty(), Empty(), false
	}
	// @ splitLine(s.View(), at)
	line, rest = s.copyRange(0, at), s.copyRange(at+1, s.Len())
	s.Destroy()
	return line, rest, true
}
