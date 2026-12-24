// +gobra

package statefile

import (
	"errors"
	"io"
	"os"
)

// @ preserves acc(result)
// @ requires resource != nil
// @ ensures *result == nil ==> old(*result) == nil
func CloseInto(result *error, resource io.Closer) {
	*result = errors.Join(*result, resource.Close())
}

// @ preserves acc(result)
// @ ensures *result == nil ==> old(*result) == nil
func RemoveTreeInto(result *error, path string) {
	*result = errors.Join(*result, os.RemoveAll(path))
}
