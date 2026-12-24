package statefile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

func ReadDescriptor(path string, descriptor any) error {
	file, err := os.Open(path) // #nosec G304 G703 -- the caller explicitly selects its descriptor or inventory path
	if err != nil {
		return err
	}
	defer file.Close()
	return DecodeDescriptor(file, descriptor)
}

func DecodeDescriptor(input io.Reader, descriptor any) error {
	decoder := json.NewDecoder(input)
	if err := decoder.Decode(descriptor); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("unexpected data after descriptor")
	}
	return nil
}

const MaxBytes = 64 << 20

func Read(path string, required bool) (raw []byte, err error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 G703 -- selected reconcile manifest or state
	if !required && errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer CloseInto(&err, file)
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("reconcile file must be regular: %s", path)
	}
	raw, err = io.ReadAll(io.LimitReader(file, MaxBytes+1))
	if err == nil && len(raw) > MaxBytes {
		err = fmt.Errorf("reconcile file exceeds its size limit: %s", path)
	}
	return raw, err
}

func Decode(path string, required bool, state any) ([]byte, error) {
	raw, err := Read(path, required)
	if err != nil || raw == nil {
		return raw, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return nil, fmt.Errorf("state file %s must contain an object", path)
	}
	for _, key := range []string{"activationTimeoutSeconds", "ownedUnits", "startUnits", "stopUnits", "readinessUnits",
		"readinessOwners", "fingerprints", "links", "linkHashes", "quadletLinks", "quadletHashes"} {
		if bytes.Equal(fields[key], []byte("null")) {
			return nil, fmt.Errorf("reconcile file %s contains a null %s field", path, key)
		}
	}
	if err := json.Unmarshal(raw, state); err != nil {
		return nil, fmt.Errorf("unable to read state file %s: %w", path, err)
	}
	return raw, nil
}

// SafePath returns value when it is a clean absolute path.
func SafePath(value, label string) (string, error) {
	path, err := syspath.NewAbs(value)
	if err != nil {
		return "", fmt.Errorf("%s is not a safe absolute path", label)
	}
	return path.String(), nil
}
