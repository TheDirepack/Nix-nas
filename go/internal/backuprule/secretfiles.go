package backuprule

// The secret files of the backup system are shown in three directories and kept
// in a KeePass database. This file decides which names exist there and what may
// happen to them; nas-backup-secrets performs it.

// SecretDir is one of the directories.
type SecretDir int

const (
	// Repositories holds <id>.json and <id>.key of each repository, and <id>.pem
	// for one with a certificate of its own.
	Repositories SecretDir = iota
	// Remotes holds rclone.conf.
	Remotes
	// Buddies holds _host.json and <id>.json of each partner of Buddy Backup.
	Buddies
)

// SecretName is the class of a file name.
type SecretName int

const (
	Foreign SecretName = iota
	// Permanent files are kept in the database.
	Permanent
	// Temporary files live only in memory: a program writes one and publishes it
	// under a permanent name, or moves an old version aside.
	Temporary
)

const (
	// MaxSecretFile bounds one file in bytes.
	MaxSecretFile = 256 * 1024
	// MaxPermanent and MaxTemporary bound the number of files of all directories.
	MaxPermanent = 128
	MaxTemporary = 32
)

const (
	rcloneConfig = "rclone.conf"
	buddyHost    = "_host.json"
)

/*@
ghost
decreases
pure func idByteSpec(c byte) bool { return 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' }

// idSpec is an id of 1 to 63 lowercase letters, digits and dashes that starts
// with a letter or digit, and something behind it.
ghost
decreases
pure func idSpec(s string, id int) bool {
	return 1 <= id && id <= 63 && id < len(s) && s[0] != '-' &&
		(forall i int :: { s[i] } 0 <= i && i < id ==> idByteSpec(s[i]))
}

ghost
decreases
pure func repositoryFileSpec(s string, id int) bool {
	return idSpec(s, id) && (s[id:] == ".json" || s[id:] == ".key" || s[id:] == ".pem")
}

ghost
decreases
pure func buddyFileSpec(s string, id int) bool {
	return idSpec(s, id) && s[id:] == ".json"
}
@*/

// @ ensures res == idByteSpec(c)
// @ decreases
// @ pure
func idByte(c byte) (res bool) {
	return 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-'
}

// leadingID finds the id at the start of a file name.
//
// @ ensures res ==> idSpec(s, id)
// @ ensures 0 <= id && id <= len(s)
// @ decreases
func leadingID(s string) (res bool, id int) {
	// @ invariant 0 <= id && id <= len(s) && id <= 64
	// @ invariant forall i int :: { s[i] } 0 <= i && i < id ==> idByteSpec(s[i])
	// @ decreases len(s) - id
	for id < len(s) && id < 64 && idByte(s[id]) {
		id++
	}
	if id < 1 || id > 63 || id == len(s) || s[0] == '-' {
		return false, id
	}
	return true, id
}

// suffixByte is a byte that mkstemp and os.CreateTemp put in a name.
//
// @ ensures res ==> c != '/' && c != 0 && c != '.'
// @ decreases
// @ pure
func suffixByte(c byte) (res bool) {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '_'
}

// suffix reports whether s[from:] is a nonempty random suffix.
//
// @ requires 0 <= from && from <= len(s)
// @ ensures res ==> from < len(s)
// @ ensures res ==> forall i int :: { s[i] } from <= i && i < len(s) ==> s[i] != '/' && s[i] != 0 && s[i] != '.'
// @ decreases
func suffix(s string, from int) (res bool) {
	i := from
	// @ invariant from <= i && i <= len(s)
	// @ invariant forall j int :: { s[j] } from <= j && j < i ==> s[j] != '/' && s[j] != 0 && s[j] != '.'
	// @ decreases len(s) - i
	for i < len(s) && suffixByte(s[i]) {
		i++
	}
	return from < i && i == len(s)
}

// PermanentName reports whether the directory keeps a file of this name.
//
// @ ensures res && d == Remotes ==> s == rcloneConfig
// @ ensures res && d == Repositories ==> exists id int :: { repositoryFileSpec(s, id) } repositoryFileSpec(s, id)
// @ ensures res && d == Buddies ==> s == buddyHost || exists id int :: { buddyFileSpec(s, id) } buddyFileSpec(s, id)
// @ ensures res ==> d == Remotes || d == Repositories || d == Buddies
// @ decreases
func PermanentName(d SecretDir, s string) (res bool) {
	if d == Remotes {
		return s == rcloneConfig
	}
	if d == Buddies && s == buddyHost {
		return true
	}
	ok, id := leadingID(s)
	if !ok {
		return false
	}
	extension := s[id:]
	switch d {
	case Repositories:
		if extension == ".json" || extension == ".key" || extension == ".pem" {
			// @ assert repositoryFileSpec(s, id)
			return true
		}
	case Buddies:
		if extension == ".json" {
			// @ assert buddyFileSpec(s, id)
			return true
		}
	case Remotes:
	}
	return false
}

// temporaryName admits the names that Cockpit (.<name>-XXXXXXXX), hangar-buddy
// (.tmp-XXXXXXXX) and rclone (rclone.conf<digits>, rclone.conf.old<digits>) give
// to the versions of a file.
//
// @ decreases
func temporaryName(d SecretDir, s string) (res bool) {
	if len(s) > 96 {
		return false
	}
	if d != Remotes && len(s) > 5 && s[:5] == ".tmp-" {
		return suffix(s, 5)
	}
	if len(s) > 10 && s[0] == '.' && s[len(s)-9] == '-' && suffix(s, len(s)-8) {
		return PermanentName(d, s[1:len(s)-9])
	}
	if d != Remotes || len(s) <= len(rcloneConfig) || s[:len(rcloneConfig)] != rcloneConfig {
		return false
	}
	if len(s) > len(rcloneConfig)+4 && s[len(rcloneConfig):len(rcloneConfig)+4] == ".old" {
		return suffix(s, len(rcloneConfig)+4)
	}
	return suffix(s, len(rcloneConfig))
}

// ClassifySecret names the class of a file name.
//
// @ ensures res == Permanent && d == Remotes ==> s == rcloneConfig
// @ ensures res == Permanent && d == Repositories ==> exists id int :: { repositoryFileSpec(s, id) } repositoryFileSpec(s, id)
// @ ensures res == Permanent && d == Buddies ==> s == buddyHost || exists id int :: { buddyFileSpec(s, id) } buddyFileSpec(s, id)
// @ ensures res == Permanent ==> d == Remotes || d == Repositories || d == Buddies
// @ ensures res == Foreign || res == Permanent || res == Temporary
// @ decreases
func ClassifySecret(d SecretDir, s string) (res SecretName) {
	switch {
	case PermanentName(d, s):
		return Permanent
	case temporaryName(d, s):
		return Temporary
	}
	return Foreign
}

// SecretStep is what an admitted operation has to do.
type SecretStep int

const (
	RefuseSecret SecretStep = iota
	// InMemory changes nothing that is kept.
	InMemory
	// SaveSecret is acknowledged only after the database is on the disk.
	SaveSecret
	// DropSecret is a removal, acknowledged like SaveSecret.
	DropSecret
)

// CreateSecret admits a new file. A permanent name appears only by publishing
// a complete file, so a reader never sees a part of one.
//
// @ requires 0 <= temporaries
// @ ensures res != RefuseSecret ==> c == Temporary && temporaries < MaxTemporary
// @ ensures res == RefuseSecret || res == InMemory
// @ decreases
func CreateSecret(c SecretName, temporaries int) (res SecretStep) {
	if c == Temporary && temporaries < MaxTemporary {
		return InMemory
	}
	return RefuseSecret
}

// WriteSecret admits a write or a truncation that ends at the given size.
//
// @ ensures res == InMemory ==> c == Temporary && 0 <= offset && 0 <= length && offset + length <= MaxSecretFile
// @ ensures res == RefuseSecret || res == InMemory
// @ decreases
func WriteSecret(c SecretName, offset, length int64) (res SecretStep) {
	if c != Temporary || offset < 0 || length < 0 || offset > MaxSecretFile || length > MaxSecretFile-offset {
		return RefuseSecret
	}
	return InMemory
}

// PublishSecret decides a rename. A temporary file replaces or creates the
// permanent one. A permanent file may be moved aside: the database keeps it
// until its replacement is published or it is removed.
//
// @ requires 0 <= permanents
// @ ensures res == SaveSecret ==> from == Temporary && to == Permanent && (replaces || permanents < MaxPermanent)
// @ ensures res == InMemory ==> from == Permanent && to == Temporary
// @ ensures from == Foreign || to == Foreign || from == to ==> res == RefuseSecret
// @ ensures res != DropSecret
// @ decreases
func PublishSecret(from, to SecretName, replaces bool, permanents int) (res SecretStep) {
	switch {
	case from == Temporary && to == Permanent && (replaces || permanents < MaxPermanent):
		return SaveSecret
	case from == Permanent && to == Temporary:
		return InMemory
	}
	return RefuseSecret
}

// RemoveSecret decides a removal.
//
// @ ensures c == Permanent ==> res == DropSecret
// @ ensures c == Temporary ==> res == InMemory
// @ ensures c != Permanent && c != Temporary ==> res == RefuseSecret
// @ decreases
func RemoveSecret(c SecretName) (res SecretStep) {
	switch {
	case c == Permanent:
		return DropSecret
	case c == Temporary:
		return InMemory
	}
	return RefuseSecret
}
