// Command updsrv serves a directory of release files over plain HTTP for the lab's update tests: the
// net tests run it in a namespace as a release mirror. It answers Range requests (a download resumes),
// and writes one line a request to its log: the client's address, the path, the status and where the
// answer began. It is a test tool and never goes on a box.
//
//	updsrv -dir <dir> -log <file> -listen tcp4:203.0.113.9:8080 [-listen tcp6:[2001:db8:ffff::9]:8080]
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

type listens []string

func (l *listens) String() string     { return strings.Join(*l, ",") }
func (l *listens) Set(v string) error { *l = append(*l, v); return nil }

func main() {
	dir := flag.String("dir", ".", "the directory to serve")
	logPath := flag.String("log", "", "where to write one line a request")
	var ls listens
	flag.Var(&ls, "listen", "network:address:port, such as tcp4:203.0.113.9:8080 or tcp6:[2001:db8:ffff::9]:8080 (repeat)")
	flag.Parse()
	if len(ls) == 0 {
		log.Fatal("updsrv: no -listen")
	}
	var lf *os.File
	if *logPath != "" {
		var err error
		if lf, err = os.OpenFile(*logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err != nil {
			log.Fatal(err)
		}
	}
	var mu sync.Mutex
	logf := func(format string, a ...any) {
		if lf == nil {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprintf(lf, format+"\n", a...)
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		name := filepath.Base(r.URL.Path)
		f, err := os.Open(filepath.Join(*dir, name))
		if err != nil {
			http.NotFound(w, r)
			logf("%s GET %s 404", host, name)
			return
		}
		defer f.Close()
		st, _ := f.Stat()
		start, code := int64(0), http.StatusOK
		if rg := r.Header.Get("Range"); strings.HasPrefix(rg, "bytes=") {
			if from, _, ok := strings.Cut(strings.TrimPrefix(rg, "bytes="), "-"); ok {
				if n, err := strconv.ParseInt(from, 10, 64); err == nil && n >= 0 && n < st.Size() {
					start, code = n, http.StatusPartialContent
				}
			}
		}
		f.Seek(start, 0)
		w.Header().Set("Accept-Ranges", "bytes")
		w.Header().Set("Content-Length", strconv.FormatInt(st.Size()-start, 10))
		if code == http.StatusPartialContent {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, st.Size()-1, st.Size()))
		}
		w.WriteHeader(code)
		logf("%s GET %s %d range-from=%d", host, name, code, start)
		buf := make([]byte, 64<<10)
		for {
			n, err := f.Read(buf)
			if n > 0 {
				if _, werr := w.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	})
	errc := make(chan error, len(ls))
	for _, l := range ls {
		netw, addr, ok := strings.Cut(l, ":")
		if !ok {
			log.Fatalf("updsrv: -listen %q: network:address", l)
		}
		ln, err := net.Listen(netw, addr)
		if err != nil {
			log.Fatal(err)
		}
		go func() { errc <- http.Serve(ln, h) }()
	}
	log.Fatal(<-errc)
}
