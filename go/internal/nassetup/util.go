package nassetup

import (
	"encoding/json"
	"io"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

func readAll(reader io.Reader) ([]byte, error) { return io.ReadAll(reader) }

func absolute(path string) (syspath.Abs, error) { return syspath.NewAbs(path) }

func account(name string) (syspath.Account, error) { return syspath.NewAccount(name) }

func jsonMarshal(value any) ([]byte, error) { return json.Marshal(value) }
