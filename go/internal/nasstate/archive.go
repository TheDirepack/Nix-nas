package nasstate

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/TheDirepack/Nix-nas/go/internal/stateio"
)

const tarTypeReg = tar.TypeReg

func readFull(reader io.Reader, buffer []byte) (int, error) { return io.ReadFull(reader, buffer) }

// memberName validates an archive member name. Directory names may carry the
// conventional trailing slash; nothing else is normalized.
func memberName(header *tar.Header) (MemberName, error) {
	name := header.Name
	if header.Typeflag == tar.TypeDir {
		name = strings.TrimSuffix(name, "/")
	}
	return NewMemberName(name)
}

type archiveGuard struct {
	cfg   Config
	seen  map[MemberName]bool
	total int64
	index int
}

func newArchiveGuard(cfg Config) *archiveGuard {
	return &archiveGuard{cfg: cfg, seen: map[MemberName]bool{}}
}

func paxMetadataSize(header *tar.Header, limit int) int {
	total := 0
	for key, value := range header.PAXRecords {
		total += len(key) + len(value) + 2
		if total > limit {
			break
		}
	}
	return total
}

// check validates one member header and returns its normalized name.
func (g *archiveGuard) check(header *tar.Header) (MemberName, error) {
	g.index++
	if g.index > g.cfg.MaxArchiveMembers {
		return MemberName{}, stateErrorf("State bundle contains too many archive members")
	}
	if paxMetadataSize(header, g.cfg.MaxMetadataBytes) > g.cfg.MaxMetadataBytes {
		return MemberName{}, stateErrorf("State bundle archive metadata is too large: %s", header.Name)
	}
	name, err := memberName(header)
	if err != nil {
		return MemberName{}, err
	}
	if g.seen[name] {
		return MemberName{}, stateErrorf("State bundle contains duplicate path: %s", name)
	}
	g.seen[name] = true
	if header.Typeflag != tar.TypeDir && header.Typeflag != tar.TypeReg {
		return MemberName{}, stateErrorf("State bundle contains unsupported archive object: %s", header.Name)
	}
	for key := range header.PAXRecords {
		if strings.HasPrefix(key, "GNU.sparse.") {
			return MemberName{}, stateErrorf("State bundle contains unsupported archive object: %s", header.Name)
		}
	}
	g.total += max(0, header.Size)
	if g.total > g.cfg.MaxArchiveBytes {
		return MemberName{}, stateErrorf("State bundle exceeds the extraction size limit")
	}
	return name, nil
}

var errStreamLimit = errors.New("archive stream limit exceeded")

// limitedStream bounds the decompressed stream so metadata and padding cannot
// grow without limit around members that individually pass the checks.
type limitedStream struct {
	source    io.Reader
	remaining int64
}

func (l *limitedStream) Read(p []byte) (int, error) {
	if l.remaining <= 0 {
		return 0, errStreamLimit
	}
	if int64(len(p)) > l.remaining {
		p = p[:l.remaining]
	}
	count, err := l.source.Read(p)
	l.remaining -= int64(count)
	return count, err
}

func (c Config) streamLimit() int64 {
	return c.MaxArchiveBytes + int64(c.MaxArchiveMembers)*(1024+2*int64(c.MaxMetadataBytes)) + 1<<20
}

func openArchive(bundle string, cfg Config) (*tar.Reader, func(), error) {
	// #nosec G304 -- the administrator selects the bundle to inspect or restore.
	file, err := os.Open(bundle)
	if err != nil {
		return nil, nil, causedErrorf(err, "Unable to inspect state bundle: %s", bundle)
	}
	buffered := bufio.NewReader(file)
	magic, _ := buffered.Peek(6)
	var stream io.Reader = buffered
	switch {
	case bytes.HasPrefix(magic, []byte{0x1f, 0x8b}):
		gz, err := gzip.NewReader(buffered)
		if err != nil {
			_ = file.Close()
			return nil, nil, causedErrorf(err, "Unable to inspect state bundle: %s", bundle)
		}
		stream = gz
	case bytes.HasPrefix(magic, []byte("BZh")):
		stream = bzip2.NewReader(buffered)
	case bytes.HasPrefix(magic, []byte{0xfd, '7', 'z', 'X', 'Z', 0}):
		_ = file.Close()
		return nil, nil, stateErrorf("Unable to inspect state bundle: %s", bundle)
	}
	return tar.NewReader(&limitedStream{stream, cfg.streamLimit()}), func() { _ = file.Close() }, nil
}

func readFailure(err error) error {
	if errors.Is(err, errStreamLimit) {
		return stateErrorf("State bundle exceeds the extraction size limit")
	}
	return causedErrorf(err, "State bundle is truncated or unreadable: %v", err)
}

// walkBundle streams a bundle's members through the guard and calls visit for
// each admitted one.
func (m *Manager) walkBundle(bundle string, visit func(header *tar.Header, name MemberName, data io.Reader) error) error {
	archive, closeArchive, err := openArchive(bundle, m.cfg)
	if err != nil {
		return err
	}
	defer closeArchive()
	guard := newArchiveGuard(m.cfg)
	for {
		header, err := archive.Next()
		if errors.Is(err, tar.ErrInsecurePath) && header != nil {
			err = nil
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return readFailure(err)
		}
		name, err := guard.check(header)
		if err != nil {
			return err
		}
		if err := visit(header, name, archive); err != nil {
			return err
		}
	}
}

func (m *Manager) expandedBundleSize(bundle string) (int64, error) {
	var total int64
	err := m.walkBundle(bundle, func(header *tar.Header, _ MemberName, _ io.Reader) error {
		total += max(0, header.Size)
		return nil
	})
	return total, err
}

// trackedWriter remembers a failed pipe write: the extractor stopped early and
// its own error is the one to report.
type trackedWriter struct {
	pipe   *io.PipeWriter
	failed error
}

func (t *trackedWriter) Write(p []byte) (int, error) {
	count, err := t.pipe.Write(p)
	if err != nil && t.failed == nil {
		t.failed = err
	}
	return count, err
}

// extractUnverified streams validated members into the guarded extractor, which
// removes everything it created unless the whole bundle was admitted.
func (m *Manager) extractUnverified(bundle, destination string) error {
	// #nosec G301 -- the caller chooses the staging directory
	if err := os.MkdirAll(destination, 0o777); err != nil {
		return causedErrorf(err, "Unable to prepare extraction destination: %v", err)
	}
	mode, exists, err := lstatMode(destination)
	if err != nil || !exists || !mode.IsDir() {
		return stateErrorf("Extraction destination is not a directory: %s", destination)
	}
	reader, pipe := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := stateio.Extract(destination, reader)
		_ = reader.CloseWithError(err)
		done <- err
	}()
	writer := &trackedWriter{pipe: pipe}
	walkErr := m.walkBundle(bundle, func(header *tar.Header, name MemberName, data io.Reader) error {
		var size int64
		if header.Typeflag == tar.TypeReg {
			size = header.Size
		}
		frame, err := json.Marshal(map[string]any{
			"name": name.String(), "dir": header.Typeflag == tar.TypeDir, "mode": header.Mode & 0o777, "size": size,
		})
		if err != nil {
			return err
		}
		if _, err := writer.Write(append(frame, '\n')); err != nil {
			return err
		}
		if _, err := io.CopyN(writer, data, size); err != nil {
			if writer.failed != nil || errors.Is(err, errStreamLimit) {
				return err
			}
			return causedErrorf(err, "State bundle member is truncated: %s", header.Name)
		}
		return nil
	})
	if walkErr == nil {
		_, walkErr = writer.Write([]byte("null\n"))
	}
	if walkErr != nil && writer.failed == nil {
		_ = pipe.CloseWithError(walkErr)
	} else {
		_ = pipe.Close()
	}
	extractErr := <-done
	switch {
	case writer.failed != nil && extractErr != nil:
		return causedErrorf(extractErr, "%s", extractErr.Error())
	case walkErr != nil && errors.Is(walkErr, errStreamLimit):
		return readFailure(walkErr)
	case walkErr != nil:
		return walkErr
	case extractErr != nil:
		return causedErrorf(extractErr, "%s", extractErr.Error())
	}
	return nil
}

func (m *Manager) validateStagingLimits(staging string) error {
	if err := EnsureSafeTree(staging); err != nil {
		return err
	}
	var members, total int64
	err := filepath.WalkDir(staging, func(_ string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		members++
		if members > int64(m.cfg.MaxArchiveMembers) {
			return stateErrorf("State export exceeds the archive member limit")
		}
		if entry.Type().IsRegular() {
			info, err := entry.Info()
			if err != nil {
				return err
			}
			total += info.Size()
		}
		return nil
	})
	if err != nil {
		return err
	}
	if total > m.cfg.MaxArchiveBytes {
		return stateErrorf("State export exceeds the extraction size limit")
	}
	return nil
}

// writeBundleArchive writes manifest and payload into a gzip tar with root
// ownership and no mode bits above 0777.
func writeBundleArchive(output *os.File, staging string) (err error) {
	stage, err := os.OpenRoot(staging)
	if err != nil {
		return err
	}
	defer stage.Close()
	compressed := gzip.NewWriter(output)
	archive := tar.NewWriter(compressed)
	defer func() {
		if err == nil {
			err = errors.Join(archive.Close(), compressed.Close())
		}
	}()
	for _, name := range []string{BundleManifest, PayloadRoot} {
		root := filepath.Join(staging, name)
		if err := EnsureSafeTree(root); err != nil {
			return err
		}
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			if !info.IsDir() && !info.Mode().IsRegular() {
				return stateErrorf("Unsupported object while creating state bundle: %s", path)
			}
			relative, err := filepath.Rel(staging, path)
			if err != nil {
				return err
			}
			header := &tar.Header{
				Name: filepath.ToSlash(relative), Mode: int64(info.Mode().Perm()), Uid: 0, Gid: 0,
				Uname: "root", Gname: "root", ModTime: info.ModTime(), Format: tar.FormatPAX,
			}
			if info.IsDir() {
				header.Typeflag, header.Name = tar.TypeDir, header.Name+"/"
				return archive.WriteHeader(header)
			}
			header.Typeflag, header.Size = tar.TypeReg, info.Size()
			if err := archive.WriteHeader(header); err != nil {
				return err
			}
			file, err := stage.OpenFile(relative, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err != nil {
				return err
			}
			defer file.Close()
			copied, err := io.Copy(archive, file)
			if err == nil && copied != header.Size {
				err = stateErrorf("State bundle payload changed while it was archived: %s", path)
			}
			return err
		})
		if err != nil {
			return err
		}
	}
	return nil
}
