package backupstatus

import (
	"os"
	"strings"
)

// purePath models the parts of pathlib.PurePosixPath this package relies on:
// exactly two leading slashes are a distinct root, "." and empty components
// vanish and ".." is kept.
type purePath struct {
	prefix string
	parts  []string
}

func parsePure(raw string) purePath {
	prefix := ""
	switch {
	case strings.HasPrefix(raw, "//") && !strings.HasPrefix(raw, "///"):
		prefix = "//"
	case strings.HasPrefix(raw, "/"):
		prefix = "/"
	}
	var parts []string
	for _, part := range strings.Split(raw, "/") {
		if part != "" && part != "." {
			parts = append(parts, part)
		}
	}
	return purePath{prefix: prefix, parts: parts}
}

func (p purePath) String() string {
	if len(p.parts) == 0 && p.prefix == "" {
		return "."
	}
	return p.prefix + strings.Join(p.parts, "/")
}

func (p purePath) under(root purePath) bool {
	if p.prefix != root.prefix || len(root.parts) > len(p.parts) {
		return false
	}
	for i, part := range root.parts {
		if p.parts[i] != part {
			return false
		}
	}
	return true
}

// pathString renders a path argument the way str(pathlib.Path(raw)) does.
func pathString(raw string) string {
	return parsePure(raw).String()
}

func joinPath(directory, name string) string {
	if strings.HasSuffix(directory, "/") {
		return directory + name
	}
	return directory + "/" + name
}

// normpath ports posixpath.normpath.
func normpath(raw string) string {
	slashes := 0
	switch {
	case strings.HasPrefix(raw, "//") && !strings.HasPrefix(raw, "///"):
		slashes = 2
	case strings.HasPrefix(raw, "/"):
		slashes = 1
	}
	var parts []string
	for _, part := range strings.Split(raw, "/") {
		switch {
		case part == "" || part == ".":
		case part != ".." || (slashes == 0 && len(parts) == 0) || (len(parts) > 0 && parts[len(parts)-1] == ".."):
			parts = append(parts, part)
		case len(parts) > 0:
			parts = parts[:len(parts)-1]
		}
	}
	joined := strings.Repeat("/", slashes) + strings.Join(parts, "/")
	if joined == "" {
		return "."
	}
	return joined
}

const maxSymlinkDepth = 40

// realpath resolves symlinks like os.path.realpath(strict=False): components
// that do not exist are kept verbatim and loops are left unresolved.
func realpath(raw string) string {
	pending := reverseComponents(raw)
	resolved := []string{}
	links := 0
	for len(pending) > 0 {
		name := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		switch name {
		case "", ".":
			continue
		case "..":
			if len(resolved) > 0 {
				resolved = resolved[:len(resolved)-1]
			}
			continue
		}
		candidate := "/" + strings.Join(append(append([]string{}, resolved...), name), "/")
		info, err := os.Lstat(candidate)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			resolved = append(resolved, name)
			continue
		}
		links++
		target, err := os.Readlink(candidate)
		if links > maxSymlinkDepth || err != nil {
			resolved = append(resolved, name)
			for i := len(pending) - 1; i >= 0; i-- {
				resolved = append(resolved, pending[i])
			}
			return "/" + strings.Join(resolved, "/")
		}
		if strings.HasPrefix(target, "/") {
			resolved = resolved[:0]
		}
		pending = append(pending, reverseComponents(target)...)
	}
	return "/" + strings.Join(resolved, "/")
}

func reverseComponents(raw string) []string {
	parts := strings.Split(raw, "/")
	for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
		parts[i], parts[j] = parts[j], parts[i]
	}
	return parts
}
