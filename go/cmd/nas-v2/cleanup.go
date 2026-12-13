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

// @ preserves acc(result)
// @ ensures *result == nil ==> old(*result) == nil
func removeRootedTreeInto(result *error, parent *os.Root, name string) {
	*result = errors.Join(*result, parent.RemoveAll(name))
}
