package repotest

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The image's boot pieces for the update flow are shell and cannot be run here, so what ties them to the
// Go code is checked as text: a flag the init script passes to the core must be one the core defines (an
// undefined flag stops the daemon at start, on the box, with nothing else wrong), the updater's uid in
// the image script is the one the core's rules match, and fw-modules reads the two files the core writes.
// The run is OS test 03 and 19; this is the part that needs no VM.

func readRepo(t *testing.T, parts ...string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(append([]string{repoRoot(t)}, parts...)...))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var (
	initFlag   = regexp.MustCompile(`(?:^|[\s"'])--([a-z][a-z0-9-]*)=`)
	definedFlg = regexp.MustCompile(`flag\.(?:String|Bool|Int|Int64|Duration|Uint|Float64)(?:Var)?\((?:[^"\n]*?,\s*)?"([a-z][a-z0-9-]*)"`)
)

// undefinedFlags returns the flags the init script passes that main does not define.
func undefinedFlags(script, main string) []string {
	have := map[string]bool{}
	for _, m := range definedFlg.FindAllStringSubmatch(main, -1) {
		have[m[1]] = true
	}
	var out []string
	for _, m := range initFlag.FindAllStringSubmatch(script, -1) {
		if !have[m[1]] {
			out = append(out, m[1])
		}
	}
	return out
}

func TestInitScriptPassesOnlyFlagsTheCoreDefines(t *testing.T) {
	script := readRepo(t, "image", "overlay", "etc", "init.d", "flintwalld")
	// Every source file of the core defines flags (addon.go has the addon ones), not main.go alone.
	main := ""
	files, err := filepath.Glob(filepath.Join(repoRoot(t), "cmd", "flintwalld", "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no sources of the core: %v", err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		main += string(b) + "\n"
	}
	if len(definedFlg.FindAllStringSubmatch(main, -1)) < 20 || len(initFlag.FindAllStringSubmatch(script, -1)) < 20 {
		t.Fatal("found too few flags: this check isn't checking anything")
	}
	for _, f := range []string{"boot-conf", "modules-allow", "ha-state-dir", "fw-update"} {
		if !regexp.MustCompile(`--` + f + `=`).MatchString(script) {
			t.Errorf("the init script does not pass --%s", f)
		}
	}
	if bad := undefinedFlags(script, main); len(bad) != 0 {
		t.Errorf("the init script passes flags flintwalld does not define: %v", bad)
	}
}

// The check can fail: an undefined flag is found, and a defined one is not.
func TestUndefinedFlagCheckCanFail(t *testing.T) {
	main := `flag.StringVar(&x, "boot-conf", "", "h")` + "\n" + `flag.Bool("quiet", false, "h")`
	if got := undefinedFlags(`_a="$_a --boot-conf=/c --quiet=true --bootconf=/x"`, main); len(got) != 1 || got[0] != "bootconf" {
		t.Errorf("%v", got)
	}
	if got := undefinedFlags(`_a="--boot-conf=/c"`, main); len(got) != 0 {
		t.Errorf("%v", got)
	}
}

var updateUID = regexp.MustCompile(`(?m)^UPDATE_UID=([0-9]+)`)

func TestUpdaterUserInTheImageIsTheOneTheCoreMatches(t *testing.T) {
	script := readRepo(t, "image", "build", "build-rootfs.sh")
	via := readRepo(t, "internal", "recon", "update", "via.go")
	m := updateUID.FindStringSubmatch(script)
	g := regexp.MustCompile(`(?m)^const UpdaterUID = ([0-9]+)`).FindStringSubmatch(via)
	if m == nil || g == nil {
		t.Fatalf("the uid is not in both places: %v %v", m, g)
	}
	if m[1] != g[1] {
		t.Errorf("build-rootfs.sh makes flintwall-update uid %s, and the core's rules match uid %s", m[1], g[1])
	}
	if n, _ := strconv.Atoi(m[1]); n == 0 {
		t.Error("uid 0")
	}
	for _, want := range []string{`flintwall-update:x:$UPDATE_UID:$UPDATE_UID:`, `flintwall-update:x:$UPDATE_UID:"`, `flintwall-update:!::0`} {
		if !regexp.MustCompile(regexp.QuoteMeta(want)).MatchString(script) {
			t.Errorf("build-rootfs.sh does not write %q", want)
		}
	}
}

func TestModulesServiceReadsWhatTheCoreWrites(t *testing.T) {
	svc := readRepo(t, "image", "overlay", "etc", "init.d", "fw-modules")
	core := readRepo(t, "internal", "recon", "platform", "bootconf.go")
	for _, c := range []struct{ svcHas, coreHas string }{
		{"PRELOAD_MODULES=", `keyPreload = "PRELOAD_MODULES"`},
		{"/config/bootstrap/boot.conf", ""},
		{"/config/bootstrap/modules.in-use", `"modules.in-use"`},
	} {
		if !regexp.MustCompile(regexp.QuoteMeta(c.svcHas)).MatchString(svc) {
			t.Errorf("fw-modules does not read %s", c.svcHas)
		}
		if c.coreHas != "" && !regexp.MustCompile(regexp.QuoteMeta(c.coreHas)).MatchString(core) {
			t.Errorf("the core does not write %s", c.coreHas)
		}
	}
	// A name the image does not allow is never loaded, whatever the file says, and says so.
	for _, want := range []string{"modules.allow", "does not allow"} {
		if !regexp.MustCompile(regexp.QuoteMeta(want)).MatchString(svc) {
			t.Errorf("fw-modules lost its allowlist check (%q)", want)
		}
	}
	// fw-seal reads the key through the one function in common, which reads boot.conf as the core does
	seal := readRepo(t, "image", "overlay", "etc", "init.d", "fw-seal")
	common := readRepo(t, "image", "overlay", "usr", "libexec", "flintwall", "common")
	if !regexp.MustCompile(`module_lock_value`).MatchString(seal) || !regexp.MustCompile(`MODULE_LOCK=`).MatchString(common) || !regexp.MustCompile(`keyLock\s+= "MODULE_LOCK"`).MatchString(core) {
		t.Error("fw-seal and the core do not agree on MODULE_LOCK")
	}
}
