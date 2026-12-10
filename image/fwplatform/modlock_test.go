package main

import (
	"strings"
	"testing"
)

// A-2745: module-lock and preload-modules in an answer file reach net.conf, and from there the first
// config's /system/settings row. At the defaults they write nothing, so a production answer is unchanged.
func TestAnswerModuleLockKeys(t *testing.T) {
	a, err := ParseAnswer(strings.NewReader(answerText()))
	if err != nil {
		t.Fatal(err)
	}
	if a.ModuleLock != "yes" || a.PreloadModules != "in-use" {
		t.Errorf("defaults: %q %q", a.ModuleLock, a.PreloadModules)
	}
	if strings.Contains(a.NetConf(), "MODULE_LOCK") || strings.Contains(a.NetConf(), "PRELOAD_MODULES") {
		t.Errorf("the defaults are written: %s", a.NetConf())
	}
	a, err = ParseAnswer(strings.NewReader(answerText("module-lock=no", "preload-modules=all")))
	if err != nil {
		t.Fatal(err)
	}
	if got := a.NetConf(); !strings.Contains(got, "MODULE_LOCK=no\n") || !strings.Contains(got, "PRELOAD_MODULES=all\n") {
		t.Errorf("net.conf: %s", got)
	}
	a, err = ParseAnswer(strings.NewReader(answerText("module-lock=yes", "preload-modules=in-use")))
	if err != nil || strings.Contains(a.NetConf(), "MODULE_LOCK") {
		t.Errorf("an explicit default: %v %s", err, a.NetConf())
	}
	for _, bad := range []string{"module-lock=maybe", "preload-modules=some", "module-lock=", "module-lock=no\nmodule-lock=yes"} {
		if _, err := ParseAnswer(strings.NewReader(answerText(strings.Split(bad, "\n")...))); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestFirstConfigCarriesTheModuleSettings(t *testing.T) {
	row, err := SettingsRow("no", "all")
	if err != nil || row == nil {
		t.Fatalf("%v %v", row, err)
	}
	data, err := FirstConfigWith("none", "box", "none", nil, nil, row)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"/system/settings"`, `"module-lock": false`, `"preload-modules": "all"`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("first config lacks %s", want)
		}
	}
	// Controls: the defaults make no row, and a bad value is refused.
	if r, err := SettingsRow("yes", "in-use"); r != nil || err != nil {
		t.Errorf("defaults: %v %v", r, err)
	}
	data, _ = FirstConfigWith("none", "box", "none", nil, nil, nil)
	if strings.Contains(string(data), "/system/settings") {
		t.Error("a row at the defaults")
	}
	if _, err := SettingsRow("sometimes", ""); err == nil {
		t.Error("a bad lock accepted")
	}
}
