package snmpd

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"flintwall.org/flintwall/internal/schema/services"
)

// TemperatureOID is where temperature serves the hottest thermal zone, under the documentation
// enterprise number Flintwall's own objects are rooted at.
const TemperatureOID = ".1.3.6.1.4.1.32473.1.1"

// ExtendNames are the status programs asked for, each once, in order, and only the ones Flintwall
// provides: a name that isn't in the fixed list is left out, whatever the config holds, so no
// command a user writes can reach snmpd.
func ExtendNames(want []string) []string {
	var out []string
	for _, n := range services.ExtendPrograms {
		if slices.Contains(want, n) {
			out = append(out, n)
		}
	}
	return out
}

// sq quotes a word for the shell.
func sq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// extendScript is one status program. Each prints one line, reads and changes nothing, and says
// "none" rather than failing when what it reads isn't there.
func (s *Subsystem) extendScript(name string) string {
	const head = "#!/bin/sh\n# Written by flintwalld. A change here is put back.\n"
	switch name {
	case "conntrack":
		d := sq(s.o.Proc + "/sys/net/netfilter")
		return head + "d=" + d + "\n" +
			`[ -r "$d/nf_conntrack_count" ] && [ -r "$d/nf_conntrack_max" ] || { echo none; exit 0; }` + "\n" +
			`echo "$(cat "$d/nf_conntrack_count") $(cat "$d/nf_conntrack_max")"` + "\n"
	case "version":
		return head + "k=$(cat " + sq(s.o.Proc+"/sys/kernel/osrelease") + " 2>/dev/null)\n" +
			`r=$(. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME")` + "\n" +
			`echo "kernel ${k:-unknown}, ${r:-unknown}"` + "\n"
	case "alarms", "update-state", "ntp-offset", "ha-role":
		// Values the core writes every few seconds (RunFeeds) from its own statuses. One that is not
		// there, or is older than FeedStale, is "none": a core that stopped is not read as its last word.
		f := sq(filepath.ToSlash(filepath.Join(s.o.Dir, "feed", name)))
		return head + "f=" + f + "\n" +
			`[ -r "$f" ] || { echo none; exit 0; }` + "\n" +
			fmt.Sprintf(`m=$(stat -c %%Y "$f" 2>/dev/null) && [ $(( $(date +%%s) - m )) -le %d ] || { echo none; exit 0; }`, FeedStale) + "\n" +
			`cat "$f"` + "\n"
	case "pool-health":
		z := sq(s.o.Zpool)
		return head + "command -v " + z + " >/dev/null 2>&1 || { echo none; exit 0; }\n" +
			z + ` list -H -o name,health 2>/dev/null | awk '{ printf "%s%s=%s", (n++ ? " " : ""), $1, $2 } END { if (!n) printf "none"; print "" }'` + "\n"
	}
	return head + "echo none\n"
}

// temperatureScript is snmpd's pass protocol for one object: the hottest thermal zone, in thousandths
// of a degree Celsius. With no zone it answers nothing, which is noSuchInstance.
func (s *Subsystem) temperatureScript() string {
	oid := TemperatureOID + ".1.0"
	return "#!/bin/sh\n# Written by flintwalld. A change here is put back.\n" +
		"oid=" + sq(oid) + "\n" +
		"max=\n" +
		"for f in " + sq(s.o.Sys+"/class/thermal/") + "thermal_zone*/temp; do\n" +
		`  [ -r "$f" ] || continue` + "\n" +
		`  v=$(cat "$f" 2>/dev/null) || continue` + "\n" +
		`  case "$v" in ''|*[!0-9-]*) continue ;; esac` + "\n" +
		`  if [ -z "$max" ] || [ "$v" -gt "$max" ]; then max=$v; fi` + "\n" +
		"done\n" +
		`[ -n "$max" ] || exit 0` + "\n" +
		`case "$1" in` + "\n" +
		`  -g) [ "$2" = "$oid" ] || exit 0 ;;` + "\n" +
		// -n: the next object after the one asked for. Ours follows only a name that is a prefix of it.
		`  -n) case "$oid" in "$2"?*) ;; *) exit 0 ;; esac ;;` + "\n" +
		`  *) exit 0 ;;` + "\n" +
		"esac\n" +
		`printf '%s\ninteger\n%s\n' "$oid" "$max"` + "\n"
}

// writeScripts puts the status programs where the config names them, and removes what isn't wanted
// any more.
func (s *Subsystem) writeScripts(scripts map[string]string) error {
	dir := filepath.Join(s.o.Dir, "extend")
	if len(scripts) == 0 {
		return os.RemoveAll(dir)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	have, _ := os.ReadDir(dir)
	for _, f := range have {
		if _, ok := scripts[f.Name()]; !ok {
			os.Remove(filepath.Join(dir, f.Name()))
		}
	}
	for name, text := range scripts {
		if err := writeFile(filepath.Join(dir, name), []byte(text), 0o755); err != nil {
			return err
		}
	}
	return nil
}

var engineRE = regexp.MustCompile(`[^0-9a-fA-F]`)

// agentEngineID asks snmpd for its engine id over the Unix socket, for an id it made itself.
func (s *Subsystem) agentEngineID(ctx context.Context) (string, error) {
	cmd := exec.CommandContext(ctx, s.o.Snmpget, "-Oqvx", "-r", "1", "-t", "2", "unix:"+filepath.ToSlash(s.socket()), ".1.3.6.1.6.3.10.2.1.1.0")
	cmd.Env = append(os.Environ(), "SNMPCONFPATH="+s.client(), "MIBS=", "SNMP_PERSISTENT_DIR="+filepath.Join(s.client(), "persist"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("snmpget: %v: %s", err, strings.TrimSpace(string(out)))
	}
	id := strings.ToLower(engineRE.ReplaceAllString(string(out), ""))
	if len(id) < 10 {
		return "", fmt.Errorf("snmpget answered %q", strings.TrimSpace(string(out)))
	}
	return id, nil
}
