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

// CutLine splits s after its first newline and destroys s. The parts share no
// buffer with it.
//
// @ requires s.Mem()
// @ ensures s.Mem() && s.View() == seq[byte]{} && line.Mem() && rest.Mem()
// @ ensures ok ==> old(s.View()) == line.View() ++ seq[byte]{ '\n' } ++ rest.View()
// @ ensures ok ==> forall i int :: { line.View()[i] } 0 <= i && i < len(line.View()) ==> line.View()[i] != '\n'
// @ decreases
func (s Secret) CutLine() (line, rest Secret, ok bool) {
	var first, last []byte
	b := s.bytes()
	// @ unfold s.Mem()
	// @ ghost whole := seq(b)
	at := indexByte(b, '\n' /*@, 1/2 @*/)
	if at >= 0 {
		first = append( /*@ perm(1/2), @*/ first, b[:at]...)
		tail := b[at+1:]
		// @ assert forall i int :: { &tail[i] } 0 <= i && i < len(tail) ==> &tail[i] == &b[at+1+i]
		last = append( /*@ perm(1/2), @*/ last, tail...)
	}
	// @ fold s.Mem()
	s.Destroy()
	return FromBytes(first), FromBytes(last), at >= 0
}
