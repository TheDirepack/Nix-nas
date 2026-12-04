// Package stateio holds the guarded file operations behind nas-state: extraction of
// a bundle stream, authority digests, HMAC verification and atomic replace/remove.
package stateio

import (
	"io"
	"io/fs"
)

// Extract writes the framed member stream read from input below destination
// and removes everything it created unless the stream ends with its commit
// frame.
//
// @ trusted
func Extract(destination string, input io.Reader) error { return extract(destination, input) }

// DigestPath hashes an authority tree (modes and content) without following
// symlinks.
//
// @ trusted
func DigestPath(filename string) (string, error) { return digestPath(filename) }

// RemoveAuthority removes a regular file or directory tree, refusing symlinks
// and special files.
//
// @ trusted
func RemoveAuthority(filename string) error { return removeAuthority(filename) }

// ReplaceAuthority atomically replaces destination with a copy of source,
// preserving the local ownership and modes of paths that already exist and
// applying the supplied root policy to the rest.
//
// @ trusted
func ReplaceAuthority(source, destination string, uid, gid int, rootMode fs.FileMode, sensitive bool) error {
	return replaceAuthority(source, destination, pathPolicy{UID: uid, GID: gid, Mode: rootMode, Sensitive: sensitive})
}

// VerifySignature checks the HMAC-SHA256 of the manifest bytes against the
// hex signature using the key stored at keyPath.
//
// @ trusted
func VerifySignature(keyPath, signature string, manifest io.Reader) error {
	return verifySignature(keyPath, signature, manifest)
}
