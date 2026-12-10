package logd

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// GroupFileName is the file beside logd's control socket in which the core says which NFLOG group
// logd may bind. logd's parent, which holds CAP_NET_ADMIN, binds for its worker only the group named
// there, and the directory is root's, so the worker (the parent's uid) cannot change it (L-14).
const GroupFileName = "logd-nflog-group"

// GroupFilePath is where the group file goes for a control socket.
func GroupFilePath(socket string) string {
	return filepath.Join(filepath.Dir(socket), GroupFileName)
}

// WriteGroupFile says which group logd may bind, atomically, readable by all and written by root.
func WriteGroupFile(path string, group int) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(strconv.Itoa(group)+"\n"), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// ReadGroupFile is the group the file names, "" if there is none.
func ReadGroupFile(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
