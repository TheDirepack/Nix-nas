// +gobra

package secret

// tableField reads the quoted field that starts at the byte at of a CSV table. A
// quote inside a field is written twice. next is where the next field starts, and
// last says that the field ends its row.
//
// @ requires acc(s.Mem(), 1/16) && 0 <= at
// @ ensures acc(s.Mem(), 1/16) && field.Mem()
// @ ensures ok ==> at < next
// @ decreases
func (s Secret) tableField(at int) (field Secret, next int, last, ok bool) {
	b := s.bytes()
	// @ unfold acc(s.Mem(), 1/16)
	if at >= len(b) || b[at] != '"' {
		// @ fold acc(s.Mem(), 1/16)
		return Empty(), 0, false, false
	}
	size, end, closed := 0, at+1, false
	// @ invariant at < end && end <= len(b) && 0 <= size && size <= end
	// @ invariant forall j int :: { &b[j] } 0 <= j && j < len(b) ==> acc(&b[j], 1/32)
	// @ invariant closed ==> end < len(b)
	// @ decreases len(b) - end, !closed
	for end < len(b) && !closed {
		if b[end] != '"' {
			size++
			end++
		} else if end+1 < len(b) && b[end+1] == '"' {
			size++
			end += 2
		} else {
			closed = true
		}
	}
	if !closed {
		// @ fold acc(s.Mem(), 1/16)
		return Empty(), 0, false, false
	}
	data := make([]byte, size)
	from := at + 1
	// @ invariant 0 <= i && i <= len(data) && at < from
	// @ invariant forall j int :: { &b[j] } 0 <= j && j < len(b) ==> acc(&b[j], 1/32)
	// @ invariant forall j int :: { &data[j] } 0 <= j && j < len(data) ==> acc(&data[j])
	// @ decreases len(data) - i
	for i := 0; i < len(data) && from < end; i++ {
		data[i] = b[from]
		if b[from] == '"' {
			from++
		}
		from++
	}
	next = end + 1
	last = next >= len(b) || b[next] == '\n'
	ok = last || b[next] == ','
	// @ fold acc(s.Mem(), 1/16)
	field = Secret{b: &box{data: data}}
	// @ fold field.Mem()
	return field, next + 1, last, ok
}

// endsWith reports whether the bytes of s from the position at are text.
//
// @ requires acc(s.Mem(), 1/16) && 0 <= at
// @ ensures acc(s.Mem(), 1/16)
// @ decreases
func (s Secret) endsWith(at int, text string) (res bool) {
	b := s.bytes()
	if at > len(b) || len(b)-at != len(text) {
		return false
	}
	// @ unfold acc(s.Mem(), 1/16)
	res = true
	// @ invariant 0 <= i && i <= len(text) && len(b)-at == len(text)
	// @ invariant forall j int :: { &b[j] } 0 <= j && j < len(b) ==> acc(&b[j], 1/32)
	// @ decreases len(text) - i
	for i := 0; i < len(text); i++ {
		if b[at+i] != text[i] {
			res = false
		}
	}
	// @ fold acc(s.Mem(), 1/16)
	return res
}

// TablePassword looks up an entry in the CSV table that keepassxc-cli exports. Its
// first columns are the path of the group, the title, the user and the password.
// The path starts with the name of the root group, which can be any name.
//
// @ requires acc(s.Mem(), 1/8)
// @ ensures acc(s.Mem(), 1/8) && res.Mem()
// @ decreases
func (s Secret) TablePassword(group, title string) (res Secret, found bool) {
	at, column, ours := 0, 0, false
	size := s.Len()
	// @ invariant acc(s.Mem(), 1/8) && 0 <= at
	// @ decreases size - at
	for at < size {
		field, next, last, ok := s.tableField(at)
		if !ok {
			field.Destroy()
			return Empty(), false
		}
		if column == 3 && ours {
			return field, true
		}
		if column == 0 {
			root := field.indexByte('/')
			ours = root >= 0 && field.endsWith(root+1, group)
		} else if column == 1 {
			ours = ours && field.endsWith(0, title)
		}
		field.Destroy()
		at = next
		column++
		if last {
			column, ours = 0, false
		}
	}
	return Empty(), false
}
