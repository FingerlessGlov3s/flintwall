package update

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/update/sign"
)

// ActionPaths implements recon.ActionSource.
func (s *Subsystem) ActionPaths() []string { return []string{system.UpdatePath, system.UpdateBEPath} }

var (
	stagedName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,200}\.fwi$`)
	keyID      = regexp.MustCompile(`^[0-9A-Fa-f]{16}$`)
	keyName    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// ErrUnbuilt is the refusal of an argument whose backend a later step of the update flow builds.
func unbuilt(what, step string) error {
	return fmt.Errorf("E-UPDATE-UNBUILT: %s is built with %s, and is refused until then", what, step)
}

// Action implements recon.ActionSource. The engine has checked the permission: trust-key and
// distrust-key need update, and check and verify only read (users.go, A-138).
func (s *Subsystem) Action(ctx context.Context, path, name string, _ *schema.EffRow, selector string, args map[string]any) (map[string]any, error) {
	if path != system.UpdatePath && path != system.UpdateBEPath {
		return nil, recon.ErrNoAction
	}
	if s.inert() {
		return nil, unavailable("E-UPDATE-1", "this daemon has no fw-update (--fw-update), so it can't do this")
	}
	env := recon.ActionEnvFrom(ctx)
	if path == system.UpdateBEPath {
		return s.beAction(ctx, env, name, selector, args)
	}
	str := func(k string) string { v, _ := args[k].(string); return v }
	switch name {
	case "check":
		if env == nil || env.Running == nil {
			return nil, errors.New("no way back to the engine")
		}
		st, ok := settingsOf(env.Running())
		if !ok {
			return nil, errors.New("/system/update has no row")
		}
		offline := ""
		if f := str("file"); f != "" {
			if f != indexName {
				return nil, badArg("file", "E-UPDATE-2", "file %q: the staged index is index.json, with index.json.minisig beside it", f)
			}
			for _, n := range []string{indexName, indexSigName} {
				if fi, err := os.Lstat(filepath.Join(s.o.Staging, n)); err != nil || !fi.Mode().IsRegular() {
					return nil, refused("E-UPDATE-INDEX-FETCH", "%s isn't staged: upload index.json and index.json.minisig, or copy them from a USB volume with install file=usb:<device>/index.json", n)
				}
			}
			offline = filepath.Join(s.o.Staging, indexName)
		}
		res, err := s.runCheck(ctx, env, st, "asked for", offline)
		// A check that failed is a failed action: an error status over the API and a non-zero exit
		// in the CLI, whatever it learned on the way. What it learned is in the status and in the
		// alarms, so nothing is lost by the error.
		if err != nil {
			return nil, err
		}
		return jsonMap(res)
	case "install":
		return s.installAction(ctx, env, str, args)
	case "cancel":
		return s.cancel(ctx, env, byOf(env))
	case "keep", "revert":
		return s.endTrial(ctx, env, name, args)
	case "self-test":
		return s.selfTest(ctx, env, args)
	case "upload":
		return s.upload(ctx, env, args)
	case "remove-staged":
		return s.removeStaged(str("name"))
	case "scan-usb":
		return s.scanUSB(ctx)
	case "retry":
		acks, err := ackList(args["ack"])
		if err != nil {
			return nil, err
		}
		return s.retry(ctx, env, str("be"), acks, byOf(env))
	case "verify":
		return s.verify(ctx, str("file"), args["deep"])
	case "trust-key":
		return s.trustKey(ctx, env, args)
	case "distrust-key":
		return s.distrustKey(ctx, env, str("id"))
	}
	return nil, recon.ErrNoAction
}

func byOf(env *recon.ActionEnv) string {
	if env != nil && env.User != "" {
		return env.User
	}
	return "system"
}

// ackList reads an acknowledgement list argument: what preflight asked for, and the core's own
// no-backup.
func ackList(v any) ([]string, error) {
	var out []string
	add := func(x string) error {
		x = strings.TrimSpace(x)
		if x == "" {
			return nil
		}
		if !ackName.MatchString(x) {
			return badArg("ack", "E-UPDATE-3", "ack %q: must be an acknowledgement's name such as no-watchdog", x)
		}
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
		return nil
	}
	switch v := v.(type) {
	case nil:
	case string:
		for _, x := range strings.Split(v, ",") {
			if err := add(x); err != nil {
				return nil, err
			}
		}
	case []string:
		for _, x := range v {
			if err := add(x); err != nil {
				return nil, err
			}
		}
	case []any:
		for _, x := range v {
			xs, _ := x.(string)
			if err := add(xs); err != nil {
				return nil, err
			}
		}
	default:
		return nil, badArg("ack", "E-UPDATE-3", "ack: must be a list of acknowledgements")
	}
	if len(out) > 16 {
		return nil, badArg("ack", "E-UPDATE-3", "ack: at most 16")
	}
	return out, nil
}

func (s *Subsystem) installAction(ctx context.Context, env *recon.ActionEnv, str func(string) string, args map[string]any) (map[string]any, error) {
	if env == nil || env.Running == nil {
		return nil, errors.New("no way back to the engine")
	}
	st, ok := settingsOf(env.Running())
	if !ok {
		return nil, errors.New("/system/update has no row")
	}
	acks, err := ackList(args["ack"])
	if err != nil {
		return nil, err
	}
	at, err := ParseAt(str("at"), s.o.Now())
	if err != nil {
		return nil, err
	}
	check, _ := args["check"].(bool)
	prepare, _ := args["prepare"].(bool)
	file, how := str("file"), ""
	if strings.HasPrefix(file, "usb:") {
		var err error
		recon.Report(ctx, 0, 1, "files", "copying "+file+" from the USB volume")
		if file, err = s.fromUSB(ctx, file, byOf(env)); err != nil {
			return nil, err
		}
		recon.Report(ctx, 1, 1, "files", "copied "+file+" from the USB volume")
		how = "usb"
	}
	return s.install(ctx, env, st, InstallArgs{File: file, How: how, Version: str("version"), Check: check, Prepare: prepare, At: at, Acks: acks, By: byOf(env)})
}

// verify runs fw-update verify on a staged file: the signature, the manifest and the preflight, as
// an install would, changing nothing.
func (s *Subsystem) verify(ctx context.Context, file string, deep any) (map[string]any, error) {
	b, _ := deep.(bool)
	// What fw-update does here is the core's own work, not the request's: a client that goes away must
	// not kill it where it stands, with the running version still mounted.
	ctx = context.WithoutCancel(ctx)
	if b || file == "" {
		if !s.verifyRoot.CompareAndSwap(false, true) {
			return nil, &stateError{"E-UPDATE-BUSY", "a verify of the running version is already running: wait for it"}
		}
		defer s.verifyRoot.Store(false)
		return s.verifyRootFiles(ctx, b)
	}
	if !s.verifyFile.CompareAndSwap(false, true) {
		return nil, &stateError{"E-UPDATE-BUSY", "a verify of a staged file is already running: wait for it"}
	}
	defer s.verifyFile.Store(false)
	vctx, vcancel := context.WithTimeout(ctx, 10*time.Minute)
	defer vcancel()
	ctx = vctx
	if !stagedName.MatchString(file) {
		return nil, badArg("file", "E-UPDATE-2", "file %q: must be a staged release file's name, letters, digits, dots, - and _, ending in .fwi", file)
	}
	p := filepath.Join(s.o.Staging, file)
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, badArg("file", "E-UPDATE-4", "file %q isn't staged: %v", file, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, badArg("file", "E-UPDATE-4", "file %q isn't a regular file", file)
	}
	out, errOut, err := s.o.Exec(ctx, s.o.FWUpdate, "verify", p)
	if err != nil {
		msg := strings.TrimSpace(string(errOut))
		if msg == "" {
			msg = err.Error()
		}
		return nil, refused("E-UPDATE-VERIFY", "%s", msg)
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		return nil, fmt.Errorf("fw-update verify printed something that isn't its result: %w", err)
	}
	return m, nil
}

func (s *Subsystem) trustKey(ctx context.Context, env *recon.ActionEnv, args map[string]any) (map[string]any, error) {
	key, _ := args["key"].(string)
	key = strings.TrimSpace(key)
	// Parsed here too, so what reaches the root program is a key and nothing else.
	if _, err := sign.ParsePublicKey(key); err != nil {
		return nil, badArg("key", "E-UPDATE-KEY", "key: %v", err)
	}
	var channels []string
	switch v := args["channels"].(type) {
	case nil:
	case string:
		channels = strings.Split(v, ",")
	case []any:
		for _, c := range v {
			if cs, ok := c.(string); ok {
				channels = append(channels, cs)
			}
		}
	case []string:
		channels = v
	default:
		return nil, badArg("channels", "E-UPDATE-KEY", "channels: must be a list of testing and stable")
	}
	if len(channels) == 0 {
		channels = []string{"testing"}
	}
	for i, c := range channels {
		channels[i] = strings.TrimSpace(c)
		if channels[i] != "testing" && channels[i] != "stable" {
			return nil, badArg("channels", "E-UPDATE-KEY", "channels: %q isn't testing or stable", c)
		}
	}
	slices.Sort(channels)
	channels = slices.Compact(channels)
	argv := []string{"trust-key", "-channels", strings.Join(channels, ",")}
	if b, _ := args["index"].(bool); b {
		argv = append(argv, "-index")
	}
	if n, _ := args["name"].(string); n != "" {
		if !keyName.MatchString(n) {
			return nil, badArg("name", "E-UPDATE-5", "name %q: must be letters, digits, dots, - and _", n)
		}
		argv = append(argv, "-name", n)
	}
	argv = append(argv, "--", key)
	return s.keyCommand(ctx, env, argv)
}

func (s *Subsystem) distrustKey(ctx context.Context, env *recon.ActionEnv, id string) (map[string]any, error) {
	if !keyID.MatchString(id) {
		return nil, badArg("id", "E-UPDATE-6", "id %q: must be a key id, 16 hex digits", id)
	}
	return s.keyCommand(ctx, env, []string{"distrust-key", strings.ToUpper(id)})
}

// keyCommand runs a key command of fw-update, which changes the operator keys on the state dataset,
// and re-reads the status so the key list shows it.
func (s *Subsystem) keyCommand(ctx context.Context, env *recon.ActionEnv, argv []string) (map[string]any, error) {
	cctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	out, errOut, err := s.o.Exec(cctx, s.o.FWUpdate, argv...)
	if err != nil {
		msg := strings.TrimSpace(string(errOut))
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("fw-update %s: %s", argv[0], msg)
	}
	s.refreshStatus(ctx)
	s.refreshAlerts(ctx, env)
	return map[string]any{"result": strings.TrimSpace(string(out))}, nil
}
