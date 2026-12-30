// +gobra

package secret

import (
	"errors"
	"io"
)

// CollectorLimit bounds the output a Collector accepts. It has room for the text of a
// KeePass database that its owner also uses for other passwords.
const CollectorLimit = 8 * 1024 * 1024

// Collector receives a child's secret output. Its buffer never grows, so no
// replaced buffer keeps a copy.
type Collector struct {
	data []byte
	n    int
}

/*@
pred (c *Collector) Mem() {
	acc(c) && 0 <= c.n && c.n <= len(c.data) && len(c.data) == CollectorLimit &&
	forall i int :: { &c.data[i] } 0 <= i && i < len(c.data) ==> acc(&c.data[i])
}

ghost
requires acc(c.Mem(), _)
decreases
pure func (c *Collector) View() seq[byte] {
	return unfolding acc(c.Mem(), _) in seq(c.data)[:c.n]
}

ghost
requires acc(c.Mem(), _)
decreases
pure func (c *Collector) wiped() bool {
	return unfolding acc(c.Mem(), _) in forall i int :: { &c.data[i] } 0 <= i && i < len(c.data) ==> c.data[i] == 0
}
@*/

// NewCollector returns an empty collector; Wipe it after use.
//
// @ ensures res != nil && res.Mem() && res.View() == seq[byte]{}
// @ decreases
func NewCollector() (res *Collector) {
	res = &Collector{data: make([]byte, CollectorLimit)}
	// @ fold res.Mem()
	return res
}

// Write refuses: a caller of Write holds another copy of the output.
// io.Copy, which os/exec uses, prefers ReadFrom.
//
// @ ensures err != nil
// @ decreases
func (c *Collector) Write([]byte) (n int, err error) {
	return 0, errNotWritable()
}

// @ ensures err != nil
// @ decreases
func errNotWritable() (err error) {
	return errors.New("secret: collector output must be read directly")
}

// ReadFrom reads r to its end, straight into the buffer.
//
// @ requires c.Mem() && r != nil
// @ ensures c.Mem()
// @ ensures 0 <= total && len(c.View()) == old(len(c.View())) + int(total)
func (c *Collector) ReadFrom(r io.Reader) (total int64, err error) {
	// @ unfold c.Mem()
	// @ ghost initial := c.n
	// @ invariant acc(c) && 0 <= c.n && c.n <= len(c.data) && len(c.data) == CollectorLimit
	// @ invariant 0 <= total && c.n == initial + int(total)
	// @ invariant forall i int :: { &c.data[i] } 0 <= i && i < len(c.data) ==> acc(&c.data[i])
	for c.n < len(c.data) {
		rest := c.data[c.n:]
		// @ assert forall i int :: { &rest[i] } 0 <= i && i < len(rest) ==> &rest[i] == &c.data[c.n+i]
		n, err := r.Read(rest)
		// @ assert forall i int :: { &c.data[i] } c.n <= i && i < len(c.data) ==> &c.data[i] == &rest[i-c.n]
		c.n += n
		total += int64(n)
		if errors.Is(err, io.EOF) {
			// @ fold c.Mem()
			return total, nil
		}
		if err != nil {
			// @ fold c.Mem()
			return total, err
		}
	}
	// @ fold c.Mem()
	return total, collectorEOF(r)
}

// @ requires r != nil
func collectorEOF(r io.Reader) error {
	probe := make([]byte, 1)
	n, err := io.ReadFull(r, probe)
	zero(probe)
	if n != 0 {
		return errors.New("secret: child output is too long")
	}
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

// Secret returns the collected output and consumes it.
//
// @ requires c.Mem()
// @ ensures c.Mem() && res.Mem() && res.View() == old(c.View())
// @ ensures c.View() == seq[byte]{}
// @ decreases
func (c *Collector) Secret() (res Secret) {
	// @ unfold c.Mem()
	collected := c.data[:c.n]
	// @ assert forall i int :: { &collected[i] } 0 <= i && i < len(collected) ==> &collected[i] == &c.data[i]
	// @ assert seq(collected) == seq(c.data)[:c.n]
	res = FromBytes(collected)
	// @ assert forall i int :: { &c.data[i] } 0 <= i && i < c.n ==> &c.data[i] == &collected[i]
	c.n = 0
	// @ fold c.Mem()
	return res
}

// Wipe zeroises the whole buffer.
//
// @ requires c.Mem()
// @ ensures c.Mem() && c.wiped() && c.View() == seq[byte]{}
// @ decreases
func (c *Collector) Wipe() {
	// @ unfold c.Mem()
	zero(c.data)
	c.n = 0
	// @ fold c.Mem()
}
