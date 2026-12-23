package cockpitapi

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/setupconfig"
)

type administratorFields struct {
	Username string `json:"username"`
	Name     string `json:"name"`
	Email    string `json:"email"`
	Password string `json:"password"`
}

// FirstStartRequest is a fully validated first-start submission. Its
// credentials are checked by setupconfig and never leave this value except
// into the private password file.
type FirstStartRequest struct {
	password      string
	administrator administratorFields
	digest        PlanDigest
	devices       Devices
	allow         bool
	confirm       bool
	encrypt       bool
}

// NewFirstStartRequest validates every field of a submission.
func NewFirstStartRequest(password string, administrator json.RawMessage, digest string, devices []string, allowDestructive, confirmReapply, encryptStorage bool) (FirstStartRequest, error) {
	var request FirstStartRequest
	switch {
	case password == "":
		return request, errors.New("password is required")
	case utf8.RuneCountInString(password) > 4096 || containsNUL(password):
		return request, errors.New("password must be a string no longer than 4096 characters")
	case strings.ContainsAny(password, "\r\n"):
		return request, errors.New("KeePassXC database password must be a single line")
	}
	if len(administrator) == 0 {
		administrator = json.RawMessage("null")
	}
	text, err := json.Marshal(map[string]any{"keepass": password, "administrator": administrator})
	if err != nil {
		return request, errors.New("First-start administrator details are invalid")
	}
	parsed, err := setupconfig.ParseFirstStartSecrets(text)
	clear(text)
	if err != nil {
		var setupErr *setupconfig.SetupError
		if errors.As(err, &setupErr) {
			return request, errors.New(setupErr.Msg)
		}
		return request, err
	}
	secret.DestroyAll(parsed.KeePass, parsed.Administrator.Password)
	decoder := json.NewDecoder(bytes.NewReader(administrator))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request.administrator); err != nil {
		return request, errors.New("First-start administrator details are invalid")
	}
	if request.digest, err = NewPlanDigest(digest); err != nil {
		return request, err
	}
	if request.devices, err = NewDevices(devices); err != nil {
		return request, err
	}
	request.password, request.allow, request.confirm, request.encrypt = password, allowDestructive, confirmReapply, encryptStorage
	return request, nil
}

// firstStartBody is the exact setup-wizard submission; every field is required.
type firstStartBody struct {
	Password      *string         `json:"password"`
	Administrator json.RawMessage `json:"administrator"`
	PlanDigest    *string         `json:"planDigest"`
	Devices       *[]string       `json:"devices"`
	Allow         *bool           `json:"allowDestructiveStorage"`
	Encrypt       *bool           `json:"encryptStorage"`
	Confirm       *bool           `json:"confirmPasswordReapply"`
}

// DecodeFirstStartBody parses a setup API submission. Unknown or missing
// fields are rejected.
func DecodeFirstStartBody(body []byte) (FirstStartRequest, error) {
	var wire firstStartBody
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil || wire.Password == nil || len(wire.Administrator) == 0 || wire.PlanDigest == nil ||
		wire.Devices == nil || wire.Allow == nil || wire.Encrypt == nil || wire.Confirm == nil {
		return FirstStartRequest{}, errors.New("First-start submission fields are invalid or incomplete")
	}
	return NewFirstStartRequest(*wire.Password, wire.Administrator, *wire.PlanDigest, *wire.Devices, *wire.Allow, *wire.Confirm, *wire.Encrypt)
}

func (a *App) startFirstStartUnit(job JobID, requestPath, passwordPath string, devices Devices) error {
	command := []string{
		"systemd-run",
		"--unit", "nas-first-start-" + job.String() + ".service",
		"--collect",
		"--property=Type=exec",
		"--property=User=root",
		"--property=Group=root",
		"--property=UMask=0077",
		"--property=NoNewPrivileges=yes",
		"--property=PrivateTmp=yes",
		"--property=DevicePolicy=closed",
		"--property=DeviceAllow=/dev/zfs rw",
	}
	for _, device := range devices.Strings() {
		command = append(command, "--property=DeviceAllow="+device+" rw")
	}
	command = append(command,
		"--property=ProtectHome=read-only",
		"--property=ProtectSystem=strict",
		"--property=RuntimeDirectory=nas-secret-runtime",
		"--property=RuntimeDirectoryMode=0700",
		"--property=RuntimeDirectoryPreserve=yes",
		"--property=ReadWritePaths=/etc /var/lib/nas-control-plane /var/lib/nas-setup /var/lib/nas-first-start /run/nas-secret-runtime /run/nas-operations /run/lock /run/nas-first-start",
		"--property=ReadWritePaths=-"+a.Cfg.ZFSRoot,
		// The submitted job is the Cockpit-authorized root setup execution
		// path; without this flag require_setup_operator fails closed for root.
		"--property=Environment=NAS_SETUP_ALLOW_ROOT=1",
		"--property=Environment=NAS_PUBLIC_HOST="+a.Cfg.PublicHost,
		"--property=Environment=NAS_AUTHENTIK_BOOTSTRAP_TOKEN_FILE=/run/nas-secrets/authentik/bootstrap-token",
		"--",
		a.setupEntry(),
		"run-first-start-job",
		"--request-file", requestPath,
		"--password-file", passwordPath,
	)
	_, err := a.runChecked(command, nascommon.RunOptions{Timeout: seconds(30)})
	return err
}

func writePrivateNew(path string, content []byte) error {
	// #nosec G304 -- caller creates a job-specific staging file exclusively, without following links.
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(content)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(path)
		return err
	}
	return nascommon.FsyncDirectory(filepath.Dir(path))
}

func jsonLine(value any) ([]byte, error) {
	raw, err := marshalPlain(value)
	return append(raw, '\n'), err
}

// resolvePath resolves symlinks as far as the path exists.
func resolvePath(path string) string {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return path
	}
	if resolved, err := filepath.EvalSymlinks(absolute); err == nil {
		return resolved
	}
	parent := filepath.Dir(absolute)
	if parent == absolute {
		return absolute
	}
	return filepath.Join(resolvePath(parent), filepath.Base(absolute))
}

func digestEqual(have string, want PlanDigest) bool {
	return subtle.ConstantTimeCompare([]byte(have), []byte(want.String())) == 1
}

func firstNonEmpty(fallback string, values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return fallback
}

// StartOutcome is a submitted job or an already-complete setup.
type StartOutcome struct {
	submitted *JobID
	complete  *PreparedStart
}

func (o StartOutcome) MarshalJSON() ([]byte, error) {
	if o.submitted != nil {
		return marshalPlain(map[string]any{"schemaVersion": 1, "jobId": o.submitted.String(), "status": "submitted"})
	}
	return o.complete.MarshalJSON()
}

// StartFirstStart checks a submission against the current plan, stages the
// private job files and starts the transient worker unit.
func (a *App) StartFirstStart(request FirstStartRequest) (StartOutcome, error) {
	prepared, err := a.firstStartStatus()
	if err != nil {
		return StartOutcome{}, err
	}
	if prepared.Complete() {
		return StartOutcome{complete: &prepared}, nil
	}
	if prepared.Status != "ready" {
		return StartOutcome{}, errors.New(firstNonEmpty("First-start configuration is not ready", prepared.Message, prepared.Error))
	}
	if !digestEqual(prepared.PlanDigest, request.digest) {
		return StartOutcome{}, errors.New("The confirmed first-start plan is stale; refresh and review the current plan")
	}
	planned, requested := slices.Clone(prepared.Devices), request.devices.Strings()
	slices.Sort(planned)
	slices.Sort(requested)
	if !slices.Equal(requested, planned) {
		return StartOutcome{}, errors.New("Confirmed first-start storage devices do not match the reviewed plan")
	}
	if prepared.RequiresDestructive && !request.allow {
		return StartOutcome{}, errors.New("Confirm destructive storage creation before continuing")
	}

	jobID, err := NewJobID(tokenHex(12))
	if err != nil {
		return StartOutcome{}, err
	}
	reservation, err := a.ReserveOperation("first-start-v2", firstStartOps)
	if err != nil {
		return StartOutcome{}, busyToAPIError(err)
	}
	// ReserveOperation only probes the lock and the worker's journal open stays
	// authoritative; rechecking narrows the window before secrets are staged.
	reserved, err := a.firstStartStatus()
	if err != nil {
		_ = a.CancelReservation(reservation.Token)
		return StartOutcome{}, err
	}
	if reserved.Status != "ready" || !digestEqual(reserved.PlanDigest, request.digest) {
		_ = a.CancelReservation(reservation.Token)
		return StartOutcome{}, errors.New(firstNonEmpty("The first-start plan changed before submission; refresh and review it", reserved.Message))
	}

	root := a.Cfg.RequestRoot
	requestPath := filepath.Join(root, jobID.String()+".json")
	passwordPath := filepath.Join(root, jobID.String()+".password")
	fail := func(err error) (StartOutcome, error) {
		_ = os.Remove(requestPath)
		_ = os.Remove(passwordPath)
		_ = a.CancelReservation(reservation.Token)
		return StartOutcome{}, err
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return fail(err)
	}
	// #nosec G302 -- root is the private first-start request directory.
	if err := os.Chmod(root, 0o700); err != nil {
		return fail(err)
	}
	jobText, err := jsonLine(map[string]any{
		"schemaVersion":           1,
		"jobId":                   jobID.String(),
		"reservationToken":        reservation.Token,
		"config":                  resolvePath(a.Cfg.FirstRunConfig),
		"planDigest":              request.digest.String(),
		"devices":                 request.devices.Strings(),
		"allowDestructiveStorage": request.allow,
		"confirmPasswordReapply":  request.confirm,
		"encryptStorage":          request.encrypt,
	})
	if err != nil {
		return fail(err)
	}
	if err := writePrivateNew(requestPath, jobText); err != nil {
		return fail(err)
	}
	secretText, err := jsonLine(map[string]any{"keepass": request.password, "administrator": request.administrator})
	if err != nil {
		return fail(err)
	}
	err = writePrivateNew(passwordPath, secretText)
	clear(secretText)
	if err != nil {
		return fail(err)
	}
	// The record comes first, so that a worker that writes to disks can always be
	// found again.
	if err := a.recordActiveSetupJob(jobID); err != nil {
		return fail(err)
	}
	if err := a.startFirstStartUnit(jobID, requestPath, passwordPath, request.devices); err != nil {
		a.clearActiveSetupJob()
		return fail(err)
	}
	return StartOutcome{submitted: &jobID}, nil
}

func busyToAPIError(err error) error {
	var busy *oplock.OperationBusyError
	if errors.As(err, &busy) {
		return apiErrorf("%s", busy.Message)
	}
	return err
}

// ReconcileFirstStart records an operator's manual-recovery note through nas-setup.
func (a *App) ReconcileFirstStart(note Note) (json.RawMessage, error) {
	argv := []string{a.setupEntry(), "reconcile-first-run", "--note", note.String()}
	result, err := a.run(argv, nascommon.RunOptions{Timeout: seconds(60)})
	if err != nil {
		return nil, err
	}
	if result.ReturnCode != 0 {
		return nil, a.operationError(argv[:2], result)
	}
	if !isJSONObject([]byte(result.Stdout)) {
		return nil, apiErrorf("nas-setup returned invalid recovery JSON")
	}
	return json.RawMessage(strings.TrimSpace(result.Stdout)), nil
}
