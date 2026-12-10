// Package chronylog counts the clock steps in chronyd's log as the file grows, and keeps the file
// small. The NTP client's status and the clock's alarm both read it; one counter per path is shared, so
// neither reads the whole file each time and the file does not grow for ever.
package chronylog

import (
	"io"
	"os"
	"regexp"
	"strconv"
	"sync"
)

const (
	// Max is the size past which the file is cut back to Keep, in place: chronyd appends to it, so a
	// truncation in place keeps its descriptor good where a rename would not.
	Max  = 1 << 20
	Keep = 256 << 10
	// chunk bounds what one read takes from a file that grew by more than that between reads.
	chunk = 4 << 20
)

var stepRE = regexp.MustCompile(`System clock (wrong by|was stepped by) ([-+0-9.]+) seconds`)

// Log is one chronyd log file.
type Log struct {
	path string
	mu   sync.Mutex
	off  int64
	n    int
	kind string
	secs string
}

var (
	regMu sync.Mutex
	reg   = map[string]*Log{}
)

// For is the shared counter of the file at path.
func For(path string) *Log {
	regMu.Lock()
	defer regMu.Unlock()
	l := reg[path]
	if l == nil {
		l = &Log{path: path}
		reg[path] = l
	}
	return l
}

// Steps is how many steps the log has had since this counter began (the ones in the file when it first
// read it, and every one since, whatever has been cut from the file), and the last one's kind ("wrong
// by" or "was stepped by") and size in seconds as written. The count never goes down.
func (l *Log) Steps() (n int, kind, secs string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.update()
	return l.n, l.kind, l.secs
}

func (l *Log) update() {
	f, err := os.OpenFile(l.path, os.O_RDWR, 0)
	if err != nil {
		f, err = os.Open(l.path)
		if err != nil {
			return
		}
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return
	}
	size := fi.Size()
	if size < l.off {
		l.off = 0 // replaced or emptied by something else
	}
	if size-l.off > chunk {
		l.off = size - chunk
	}
	if size > l.off {
		buf := make([]byte, size-l.off)
		m, _ := f.ReadAt(buf, l.off)
		buf = buf[:m]
		// Only whole lines: a line chronyd is still writing is read next time.
		end := len(buf)
		for end > 0 && buf[end-1] != '\n' {
			end--
		}
		for _, s := range stepRE.FindAllSubmatch(buf[:end], -1) {
			l.n++
			l.kind, l.secs = string(s[1]), string(s[2])
		}
		l.off += int64(end)
	}
	if size > Max && l.off == size {
		l.cut(f, size)
	}
}

// cut keeps the last Keep bytes, from a line start. Everything cut has been counted.
func (l *Log) cut(f *os.File, size int64) {
	buf := make([]byte, Keep)
	m, err := f.ReadAt(buf, size-Keep)
	if err != nil && err != io.EOF {
		return
	}
	buf = buf[:m]
	for i, c := range buf {
		if c == '\n' {
			buf = buf[i+1:]
			break
		}
	}
	if err := f.Truncate(0); err != nil {
		return
	}
	if _, err := f.WriteAt(buf, 0); err != nil {
		return
	}
	l.off = int64(len(buf))
}

// Seconds is the last step's size, or 0.
func Seconds(secs string) float64 {
	v, _ := strconv.ParseFloat(secs, 64)
	return v
}
