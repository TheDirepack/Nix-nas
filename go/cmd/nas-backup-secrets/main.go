// Command nas-backup-secrets shows the secret files of the backup system as three
// small file systems and keeps them in a KeePass database of their own.
//
// It runs only while the NAS is unlocked. The key of the database comes from
// the main vault as a systemd credential, so this process can never open the
// main vault. See docs/development/adr-0007-hangar.md.
package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"
	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/backuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/hardening"
)

const usage = `Usage: nas-backup-secrets serve DATABASE REPOSITORIES REMOTES BUDDIES
       nas-backup-secrets detach DIRECTORY...

serve   shows the files of the KeePass database in the directories until it
        gets SIGTERM. The key is the credential backup-secrets-key.
detach  removes the mounts that an earlier process left behind.
`

const credential = "backup-secrets-key"

func main() {
	if err := hardening.DisableDumps(); err != nil {
		fmt.Fprintln(os.Stderr, "nas-backup-secrets: unable to disable process dumps:", err)
		os.Exit(1)
	}
	syscall.Umask(0o077)
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	var err error
	switch {
	case len(args) == 5 && args[0] == "serve":
		err = serve(args[1], args[2], args[3], args[4])
	case len(args) > 1 && args[0] == "detach":
		for _, path := range args[1:] {
			err = errors.Join(err, detach(path))
		}
	default:
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "nas-backup-secrets:", err)
		return 1
	}
	return 0
}

func serve(database, repositories, remotes, buddies string) error {
	password, err := readKey()
	if err != nil {
		return err
	}
	kept := &store{program: "keepassxc-cli", database: database, password: password}
	files, err := kept.open()
	if err != nil {
		return err
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	mounted, err := mount(kept, files, map[backuprule.SecretDir]string{
		backuprule.Repositories: repositories, backuprule.Remotes: remotes, backuprule.Buddies: buddies,
	}, true)
	if err != nil {
		return err
	}
	if err := notifyReady(); err != nil {
		mounted.close()
		return err
	}
	ended := make(chan struct{})
	go func() {
		for _, server := range mounted.servers {
			server.Wait()
		}
		close(ended)
	}()
	select {
	case <-stop:
		mounted.close()
		return nil
	case <-ended:
		return errors.New("the directories were unmounted from outside")
	}
}

func readKey() ([]byte, error) {
	directory := os.Getenv("CREDENTIALS_DIRECTORY")
	if directory == "" {
		return nil, errors.New("the service has no credentials directory")
	}
	content, err := os.ReadFile(filepath.Join(directory, credential)) // #nosec G304 G703 -- the directory is set by systemd
	if err != nil {
		return nil, fmt.Errorf("the key of the backup secrets is missing: %w", err)
	}
	key := []byte(strings.TrimSpace(string(content)))
	if len(key) != 64 {
		return nil, errors.New("the key of the backup secrets is not valid")
	}
	return key, nil
}

type mounts struct {
	servers []*fuse.Server
	paths   []string
}

func mount(kept keeper, files map[string][]byte, paths map[backuprule.SecretDir]string, direct bool) (*mounts, error) {
	shared := &tree{kept: kept, permanent: len(files), uid: uint32(os.Geteuid()), gid: uint32(os.Getegid())} // #nosec G115 -- an ID is not negative
	started := time.Now()
	result := &mounts{}
	for _, kind := range []backuprule.SecretDir{backuprule.Repositories, backuprule.Remotes, backuprule.Buddies} {
		root := &directory{tree: shared, kind: kind, changed: started, initial: map[string][]byte{}}
		for name, content := range files {
			if owner, ok := directoryOf(name); ok && owner == kind {
				root.initial[shownName(name)] = content
			}
		}
		none := time.Duration(0)
		server, err := fs.Mount(paths[kind], root, &fs.Options{
			EntryTimeout: &none, AttrTimeout: &none, NegativeTimeout: &none,
			MountOptions: fuse.MountOptions{
				FsName: "nas-backup-secrets", Name: "nas-backup-secrets",
				DirectMountStrict: direct, DirectMountFlags: syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC,
				DisableXAttrs: true, DisableReadDirPlus: true,
			},
		})
		if err != nil {
			result.close()
			return nil, fmt.Errorf("unable to mount %s: %w", paths[kind], err)
		}
		result.servers = append(result.servers, server)
		result.paths = append(result.paths, paths[kind])
	}
	return result, nil
}

// close unmounts. A directory that a program still uses is detached: it is gone
// for everyone else at once, and the open file fails when this process ends.
func (m *mounts) close() {
	for index, server := range m.servers {
		if err := server.Unmount(); err != nil {
			if err := unix.Unmount(m.paths[index], unix.MNT_DETACH); err != nil {
				fmt.Fprintf(os.Stderr, "nas-backup-secrets: unable to unmount %s: %v\n", m.paths[index], err)
			}
		}
	}
}

// detach removes our mounts from a path. A dead FUSE server answers ENOTCONN.
func detach(path string) error {
	for {
		var state unix.Statfs_t
		err := unix.Statfs(path, &state)
		if errors.Is(err, os.ErrNotExist) || err == nil && state.Type != unix.FUSE_SUPER_MAGIC {
			return nil
		}
		if err != nil && !errors.Is(err, syscall.ENOTCONN) {
			return fmt.Errorf("unable to inspect %s: %w", path, err)
		}
		if err := unix.Unmount(path, unix.MNT_DETACH|unix.UMOUNT_NOFOLLOW); err != nil {
			return fmt.Errorf("unable to detach %s: %w", path, err)
		}
	}
}

func notifyReady() error {
	address := os.Getenv("NOTIFY_SOCKET")
	if address == "" {
		return nil
	}
	connection, err := net.Dial("unixgram", address) // #nosec G704 -- a local socket that systemd names
	if err != nil {
		return err
	}
	defer func() { _ = connection.Close() }()
	_, err = connection.Write([]byte("READY=1"))
	return err
}
