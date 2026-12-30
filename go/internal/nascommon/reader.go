package nascommon

import (
	"fmt"
	"io"
	"os"
	"strings"
)

// ReadFileLimit is os.ReadFile for a file that must not be longer than limit
// bytes, so that a broken one cannot use up the memory.
func ReadFileLimit(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path) // #nosec G304 -- the caller selects the file
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("%s is longer than %d bytes", path, limit)
	}
	return raw, nil
}

func stringReader(s string) io.Reader { return strings.NewReader(s) }
