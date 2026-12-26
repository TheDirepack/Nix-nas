package osupdate

import (
	"errors"
	"os"
)

// The database that signs everyone in. A new Authentik changes its tables at the
// first start, and the previous one may not start with them.
const (
	database         = "authentik"
	restoredDatabase = "authentik_restored"
	failedDatabase   = "authentik_failed"
	migrationsQuery  = "SELECT md5(string_agg(app || '.' || name, ',' ORDER BY app, name)) FROM django_migrations"
)

// databaseUnits use the database of Authentik, or start something that does. The
// activation and the restart of the protected services start them again. A
// pattern matches nothing where a feature is off, which is no error.
var databaseUnits = []string{"authentik.service", "authentik-worker.service", "authentik-migrate.service",
	"nas-identity-sync.*", "nas-syncthing-sync.*", "nas-managed-services-*", "nas-caddy-select.path"}

func postgres(tool string, args ...string) []string {
	return append([]string{"-u", "postgres", "--", tool}, args...)
}

// migrations identifies the version of the tables.
func (u *updater) migrations() (string, error) {
	found, err := u.output("runuser", postgres("psql", "-XAtc", migrationsQuery, database)...)
	if err == nil && found == "" {
		err = errors.New("the Authentik database names no migration")
	}
	return found, err
}

// dumpDatabase keeps the Authentik database for a rollback.
func (t *transaction) dumpDatabase(path string) error {
	var err error
	if t.migrated, err = t.migrations(); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- fixed name in the state directory of root
	if err != nil {
		return err
	}
	cmd := t.command(t.ctx, "runuser", postgres("pg_dump", "--format=custom", database)...)
	cmd.Stdout = file
	err = t.finish(cmd, cmd.Run())
	if err = errors.Join(err, file.Sync(), file.Close()); err != nil {
		return errors.Join(err, os.Remove(path))
	}
	t.database = path
	return t.journal.SetField(fieldDatabase, path)
}

// restoreDatabase brings the captured database back when the candidate changed
// its tables. The copy is complete before it replaces anything.
func (t *transaction) restoreDatabase() error {
	if now, err := t.migrations(); err == nil && now == t.migrated {
		return nil
	}
	t.say("The new version changed the tables of Authentik. Restoring the database of before the update...")
	if err := t.updater.run("systemctl", append([]string{"stop"}, databaseUnits...)...); err != nil {
		return err
	}
	dump, err := os.Open(t.database)
	if err != nil {
		return err
	}
	defer dump.Close()
	for _, command := range [][]string{
		{"dropdb", "--if-exists", restoredDatabase},
		{"dropdb", "--if-exists", failedDatabase},
		// PostgreSQL does not copy template1 after a change of glibc.
		{"createdb", "--template", "template0", "--owner", database, restoredDatabase},
		{"pg_restore", "--dbname", restoredDatabase, "--exit-on-error"},
		// Both names change in one transaction, so a power cut leaves one of the
		// two databases in use.
		{"psql", "-Xqv", "ON_ERROR_STOP=1",
			"-c", "ALTER DATABASE " + database + " ALLOW_CONNECTIONS false",
			"-c", "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '" + database + "'",
			"-c", "BEGIN; ALTER DATABASE " + database + " RENAME TO " + failedDatabase + "; ALTER DATABASE " +
				restoredDatabase + " RENAME TO " + database + "; COMMIT", "postgres"},
	} {
		cmd := t.command(t.ctx, "runuser", postgres(command[0], command[1:]...)...)
		if command[0] == "pg_restore" {
			cmd.Stdin = dump
		}
		if err := t.finish(cmd, cmd.Run()); err != nil {
			return err
		}
	}
	if err := t.updater.run("runuser", postgres("dropdb", "--force", failedDatabase)...); err != nil {
		t.warn("The database %s of the new version could not be removed: %v", failedDatabase, err)
	}
	return nil
}
