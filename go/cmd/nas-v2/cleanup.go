// +gobra

package main

import (
	"errors"
	"io"
	"os"
)

// @ preserves acc(result)
// @ requires resource != nil
// @ ensures *result == nil ==> old(*result) == nil
func closeInto(result *error, resource io.Closer) {
	*result = errors.Join(*result, resource.Close())
}

// @ preserves acc(result)
// @ ensures *result == nil ==> old(*result) == nil
func removeTreeInto(result *error, path string) {
	*result = errors.Join(*result, os.RemoveAll(path))
}
