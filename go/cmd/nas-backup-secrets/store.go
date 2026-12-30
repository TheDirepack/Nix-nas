package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/backuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

const (
	// entryName is the KeePass entry that holds every file as an attachment.
	entryName = "hangar"
	// keepassTimeout bounds one call of keepassxc-cli. A write takes about 0.3 s.
	keepassTimeout = time.Minute
	// keyDerivationMillis is short because the password is a random key of 256 bits.
	keyDerivationMillis = "100"
)

var errWrongKey = errors.New("the database of the backup secrets does not open with the key backup-secrets-key of the main vault")

// store keeps the files in a KeePass database. The password goes to
// keepassxc-cli on its standard input and a file through an anonymous memory
// file, so neither appears in an argument or on a disk.
type store struct {
	program  string
	database string
	password []byte
}

// open loads all files and creates the database when it does not exist.
func (s *store) open() (map[string][]byte, error) {
	_, err := os.Lstat(s.database)
	if errors.Is(err, os.ErrNotExist) {
		if err := s.create(); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if _, err := s.run(nil, false, "db-info", "--quiet", s.database); err != nil {
		return nil, errWrongKey
	}
	document, err := s.run(nil, true, "export", "--quiet", "--format", "xml", s.database)
	if err != nil {
		return nil, err
	}
	defer clear(document)
	return attachments(document)
}

func (s *store) create() error {
	directory, err := os.MkdirTemp(filepath.Dir(s.database), ".new-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(directory) }()
	final := s.database
	building := *s
	building.database = filepath.Join(directory, filepath.Base(final))
	if _, err := building.run(nil, false, "db-create", "--quiet", "--set-password",
		"--decryption-time", keyDerivationMillis, building.database); err != nil {
		return err
	}
	if _, err := building.run(nil, false, "add", "--quiet", building.database, entryName); err != nil {
		return err
	}
	if err := os.Rename(building.database, final); err != nil {
		return err
	}
	return s.sync()
}

// save returns after the database with the new version is on the disk.
func (s *store) save(name string, content []byte) error {
	if _, err := s.run(content, false, "attachment-import", "--quiet", "--force",
		s.database, entryName, name, "/proc/self/fd/3"); err != nil {
		return err
	}
	return s.sync()
}

func (s *store) drop(name string) error {
	if _, err := s.run(nil, false, "attachment-rm", "--quiet", s.database, entryName, name); err != nil {
		return err
	}
	return s.sync()
}

// sync puts what keepassxc-cli wrote on the disk.
func (s *store) sync() error {
	file, err := os.Open(s.database) // #nosec G304 -- the database of the service configuration
	if err != nil {
		return err
	}
	if err := errors.Join(file.Sync(), file.Close()); err != nil {
		return err
	}
	return nascommon.FsyncDirectory(filepath.Dir(s.database))
}

func (s *store) run(attachment []byte, capture bool, arguments ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), keepassTimeout)
	defer cancel()
	command := exec.CommandContext(ctx, s.program, arguments...) // #nosec G204 -- fixed commands and checked names
	// db-create asks for the password twice; the other commands read one line.
	line := append(append([]byte(nil), s.password...), '\n')
	input := append(append([]byte(nil), line...), line...)
	defer clear(line)
	defer clear(input)
	command.Stdin = bytes.NewReader(input)
	var output, problem bytes.Buffer
	if capture {
		command.Stdout = &output
	}
	command.Stderr = &problem
	if attachment != nil {
		file, err := memoryFile(attachment)
		if err != nil {
			return nil, err
		}
		defer func() { _ = file.Close() }()
		command.ExtraFiles = []*os.File{file}
	}
	if err := command.Run(); err != nil {
		return nil, fmt.Errorf("keepassxc-cli %s: %w: %s", arguments[0], err, strings.TrimSpace(problem.String()))
	}
	return output.Bytes(), nil
}

func memoryFile(content []byte) (*os.File, error) {
	descriptor, err := unix.MemfdCreate("attachment", unix.MFD_CLOEXEC)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(descriptor), "attachment") // #nosec G115 -- a valid descriptor is not negative
	if _, err := file.Write(content); err == nil {
		_, err = file.Seek(0, io.SeekStart)
		if err == nil {
			return file, nil
		}
	}
	_ = file.Close()
	return nil, errors.New("unable to hand a file to keepassxc-cli")
}

type keepassFile struct {
	Binaries []struct {
		ID         string `xml:"ID,attr"`
		Compressed string `xml:"Compressed,attr"`
		Data       string `xml:",chardata"`
	} `xml:"Meta>Binaries>Binary"`
	Entries []struct {
		Fields []struct {
			Key   string `xml:"Key"`
			Value string `xml:"Value"`
		} `xml:"String"`
		Files []struct {
			Key   string `xml:"Key"`
			Value struct {
				Ref string `xml:"Ref,attr"`
			} `xml:"Value"`
		} `xml:"Binary"`
	} `xml:"Root>Group>Entry"`
}

// attachments reads the files of the entry from the XML export.
func attachments(document []byte) (map[string][]byte, error) {
	var parsed keepassFile
	if err := xml.Unmarshal(document, &parsed); err != nil {
		return nil, errors.New("the export of the backup secrets is not valid")
	}
	files := map[string][]byte{}
	found := false
	for _, entry := range parsed.Entries {
		title := ""
		for _, field := range entry.Fields {
			if field.Key == "Title" {
				title = field.Value
			}
		}
		if title != entryName {
			continue
		}
		if found {
			return nil, fmt.Errorf("the database of the backup secrets has two entries %q", entryName)
		}
		found = true
		for _, attached := range entry.Files {
			// The administrator may keep a note there; it is not shown.
			if _, ok := directoryOf(attached.Key); !ok {
				continue
			}
			content, err := parsed.binary(attached.Value.Ref)
			if err != nil {
				return nil, fmt.Errorf("the attachment %s: %w", attached.Key, err)
			}
			files[attached.Key] = content
		}
	}
	if !found {
		return nil, fmt.Errorf("the database of the backup secrets has no entry %q", entryName)
	}
	if len(files) > backuprule.MaxPermanent {
		return nil, errors.New("the database of the backup secrets has too many files")
	}
	return files, nil
}

func (f *keepassFile) binary(reference string) ([]byte, error) {
	for _, binary := range f.Binaries {
		if binary.ID != reference {
			continue
		}
		content, err := base64.StdEncoding.DecodeString(strings.TrimSpace(binary.Data))
		if err != nil {
			return nil, errors.New("is not valid base64")
		}
		if strings.EqualFold(binary.Compressed, "true") {
			reader, err := gzip.NewReader(bytes.NewReader(content))
			if err != nil {
				return nil, errors.New("is not valid gzip data")
			}
			content, err = io.ReadAll(io.LimitReader(reader, backuprule.MaxSecretFile+1))
			if err != nil {
				return nil, errors.New("is not valid gzip data")
			}
		}
		if len(content) > backuprule.MaxSecretFile {
			return nil, errors.New("is too large")
		}
		return content, nil
	}
	return nil, errors.New("has no content in the export")
}

// A repository and a buddy can have the same id. No id starts with an underscore,
// so this never begins the name of a file of another directory.
const buddyPrefix = "_buddy."

// keptName is the name of a shown file in the database.
func keptName(kind backuprule.SecretDir, name string) string {
	if kind == backuprule.Buddies {
		return buddyPrefix + name
	}
	return name
}

// shownName is the name in its directory of a kept file.
func shownName(kept string) string { return strings.TrimPrefix(kept, buddyPrefix) }

// directoryOf names the directory that shows a kept file.
func directoryOf(name string) (backuprule.SecretDir, bool) {
	if shown, buddy := strings.CutPrefix(name, buddyPrefix); buddy {
		return backuprule.Buddies, backuprule.PermanentName(backuprule.Buddies, shown)
	}
	for _, directory := range []backuprule.SecretDir{backuprule.Repositories, backuprule.Remotes} {
		if backuprule.ClassifySecret(directory, name) == backuprule.Permanent {
			return directory, true
		}
	}
	return 0, false
}
