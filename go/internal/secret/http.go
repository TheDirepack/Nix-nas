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

// copyRange copies b[from:to] into a new secret. It is separate from CutLine,
// and copies by index, so that the prover never relates two views of one buffer.
//
// @ requires 0 <= from && from <= to && to <= len(b)
// @ requires forall i int :: { &b[i] } 0 <= i && i < len(b) ==> acc(&b[i], 1/2)
// @ ensures forall i int :: { &b[i] } 0 <= i && i < len(b) ==> acc(&b[i], 1/2)
// @ ensures res.Mem() && res.View() == seq(b)[from:to]
// @ decreases
func copyRange(b []byte, from, to int) (res Secret) {
	data := make([]byte, to-from)
	// @ invariant 0 <= i && i <= len(data) && len(data) == to-from
	// @ invariant forall j int :: { &data[j] } 0 <= j && j < len(data) ==> acc(&data[j])
	// @ invariant forall j int :: { &b[j] } 0 <= j && j < len(b) ==> acc(&b[j], 1/2)
	// @ invariant forall j int :: { data[j] } 0 <= j && j < i ==> data[j] == b[from+j]
	// @ decreases len(data) - i
	for i := 0; i < len(data); i++ {
		data[i] = b[from+i]
	}
	// @ assert seq(data) == seq(b)[from:to]
	res = Secret{b: &box{data: data}}
	// @ fold res.Mem()
	return res
}

// CutLine splits s after its first newline and destroys s. The parts share no
// buffer with it.
//
// @ requires s.Mem()
// @ ensures s.Mem() && s.View() == seq[byte]{} && line.Mem() && rest.Mem()
// @ ensures ok ==> old(s.View()) == line.View() ++ seq[byte]{ '\n' } ++ rest.View()
// @ ensures ok ==> forall i int :: { line.View()[i] } 0 <= i && i < len(line.View()) ==> line.View()[i] != '\n'
// @ decreases
func (s Secret) CutLine() (line, rest Secret, ok bool) {
	b := s.bytes()
	// @ unfold s.Mem()
	at := indexByte(b, '\n' /*@, 1/2 @*/)
	if at < 0 {
		// @ fold s.Mem()
		s.Destroy()
		// @ fold line.Mem()
		// @ fold rest.Mem()
		return line, rest, false
	}
	line, rest = copyRange(b, 0, at), copyRange(b, at+1, len(b))
	// @ assert seq(b) == seq(b)[0:at] ++ seq[byte]{ '\n' } ++ seq(b)[at+1:len(b)]
	// @ fold s.Mem()
	s.Destroy()
	return line, rest, true
}
