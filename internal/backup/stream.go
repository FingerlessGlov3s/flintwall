package backup

import (
	"bufio"
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"flintwall.org/flintwall/internal/store"
)

// The streamed file, version 3 (A-2666, A-2710). After the header come frames: a 4-byte big-endian
// length and that many bytes of XChaCha20-Poly1305 ciphertext. The key is argon2id of the passphrase
// and the file's own salt; a frame's nonce is the header's 16-byte nonce prefix and the frame's
// sequence number (8 bytes, big-endian, from 0), and its additional data is the SHA-256 of the
// header's bytes. So a frame moved, dropped, repeated, or taken from another file, fails its tag.
// Inside, the first byte is the kind: a piece of the payload, a piece of one volume's stream after
// its 4-byte index, or the end, which counts what came before it and is the last thing in the file.
const (
	// StreamVersion is the version of a file with frames.
	StreamVersion = 3
	// FrameSize is the most plaintext a frame written here holds, its kind byte and index included.
	FrameSize = 1 << 20
	// A reader takes the header's frame size only in this range, so a hostile header can't make it
	// hold more than maxFrameSize in memory.
	minFrameSize = 4 << 10
	maxFrameSize = 4 << 20
	// maxPayload is the most payload JSON a streamed file may carry: the config, the users' state and
	// the list of volumes, never the streams.
	maxPayload     = 64 << 20
	noncePrefixLen = 16
	tagLen         = 16 // Poly1305
	framing        = "frames-1"
)

// The kinds of frame.
const (
	kindPayload byte = 1
	kindVolume  byte = 2
	kindEnd     byte = 3
)

// ErrDamaged is a streamed file whose frames do not add up: changed, cut short, reordered, or with
// something after its end.
var ErrDamaged = errors.New("the backup file is damaged")

func damaged(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrDamaged, fmt.Sprintf(format, a...))
}

// endRecord is the end frame's body.
type endRecord struct {
	Frames       uint64  `json:"frames"`
	PayloadBytes int64   `json:"payload-bytes"`
	VolumeBytes  []int64 `json:"volume-bytes"`
}

func frameAD(hb []byte) []byte {
	sum := sha256.Sum256(hb)
	return append([]byte("fwbak-frame:"), sum[:]...)
}

func frameNonce(prefix []byte, seq uint64) []byte {
	n := make([]byte, noncePrefixLen+8)
	copy(n, prefix)
	binary.BigEndian.PutUint64(n[noncePrefixLen:], seq)
	return n
}

// Writer makes a streamed file. NewWriter writes the header and the payload; then each volume's
// stream goes in, in the payload's order, with Volume; Close writes the end frame. Nothing but one
// frame is held in memory.
type Writer struct {
	w        io.Writer
	aead     cipher.AEAD
	prefix   []byte
	ad       []byte
	seq      uint64
	plain    []byte // the frame being filled: kind, index, data
	out      []byte // length and ciphertext
	volumes  int
	next     int
	payload  int64
	volBytes []int64
	written  int64
	err      error
}

// NewWriter starts a streamed file of the payload, whose Datasets list the volumes to follow and
// hold no stream. The header returned is the one written.
func NewWriter(w io.Writer, h Header, p Payload, passphrase string) (*Writer, Header, error) {
	if len(passphrase) < MinPassphrase {
		return nil, h, fmt.Errorf("the passphrase must be at least %d bytes", MinPassphrase)
	}
	for _, d := range p.Datasets {
		if len(d.Stream) > 0 {
			return nil, h, errors.New("a streamed file takes the volumes' streams through Volume, not in the payload")
		}
	}
	key, err := store.NewPassKey(passphrase)
	if err != nil {
		return nil, h, err
	}
	aead, err := key.AEAD()
	if err != nil {
		return nil, h, err
	}
	prefix := make([]byte, noncePrefixLen)
	if _, err := rand.Read(prefix); err != nil {
		return nil, h, err
	}
	h.Format, h.Version, h.Salt, h.Cipher = FormatName, StreamVersion, key.Salt, "xchacha20poly1305"
	h.Framing, h.NoncePrefix, h.FrameSize = framing, base64.StdEncoding.EncodeToString(prefix), FrameSize
	h.Datasets, h.DatasetBytes = len(p.Datasets), 0
	h.Time = h.Time.UTC().Truncate(time.Second)
	hb, err := json.Marshal(h)
	if err != nil {
		return nil, h, err
	}
	plain, err := json.Marshal(p)
	if err != nil {
		return nil, h, err
	}
	if len(plain) > maxPayload {
		return nil, h, fmt.Errorf("the config and the users' state are %d bytes, more than the %d a backup holds", len(plain), maxPayload)
	}
	bw := &Writer{w: w, aead: aead, prefix: prefix, ad: frameAD(hb), volumes: len(p.Datasets),
		plain: make([]byte, 0, FrameSize), out: make([]byte, 0, 4+FrameSize+tagLen)}
	var head bytes.Buffer
	head.WriteString(Magic)
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(hb)))
	head.Write(n[:])
	head.Write(hb)
	if err := bw.raw(head.Bytes()); err != nil {
		return nil, h, err
	}
	// The payload, a frame at a time; an empty payload can't happen (the config is never empty).
	for len(plain) > 0 {
		take := min(len(plain), FrameSize-1)
		bw.plain = append(bw.plain[:0], kindPayload)
		bw.plain = append(bw.plain, plain[:take]...)
		if err := bw.seal(); err != nil {
			return nil, h, err
		}
		bw.payload += int64(take)
		plain = plain[take:]
	}
	return bw, h, nil
}

func (w *Writer) raw(b []byte) error {
	if w.err != nil {
		return w.err
	}
	n, err := w.w.Write(b)
	w.written += int64(n)
	if err == nil && n < len(b) {
		err = io.ErrShortWrite
	}
	w.err = err
	return err
}

// seal writes the frame in plain and moves to the next sequence number.
func (w *Writer) seal() error {
	if w.err != nil {
		return w.err
	}
	w.out = append(w.out[:0], 0, 0, 0, 0)
	w.out = w.aead.Seal(w.out, frameNonce(w.prefix, w.seq), w.plain, w.ad)
	binary.BigEndian.PutUint32(w.out[:4], uint32(len(w.out)-4))
	w.seq++
	return w.raw(w.out)
}

// volWriter frames what is written to it as the current volume's.
type volWriter struct {
	w     *Writer
	index [4]byte
	n     int64
}

func (v *volWriter) start() {
	v.w.plain = append(v.w.plain[:0], kindVolume)
	v.w.plain = append(v.w.plain, v.index[:]...)
}

func (v *volWriter) Write(p []byte) (int, error) {
	done := 0
	for len(p) > 0 {
		if v.w.err != nil {
			return done, v.w.err
		}
		room := FrameSize - len(v.w.plain)
		take := min(room, len(p))
		v.w.plain = append(v.w.plain, p[:take]...)
		p, done, v.n = p[take:], done+take, v.n+int64(take)
		if len(v.w.plain) == FrameSize {
			if err := v.w.seal(); err != nil {
				return done, err
			}
			v.start()
		}
	}
	return done, nil
}

// Volume puts the next volume's stream in: send writes it to the writer it is given (a zfs send's
// output, say). An empty stream is refused, as no zfs send is empty.
func (w *Writer) Volume(send func(io.Writer) error) (int64, error) {
	if w.err != nil {
		return 0, w.err
	}
	if w.next >= w.volumes {
		return 0, fmt.Errorf("the backup lists %d volumes and a stream for one more was given", w.volumes)
	}
	v := &volWriter{w: w}
	binary.BigEndian.PutUint32(v.index[:], uint32(w.next))
	v.start()
	if err := send(v); err != nil {
		w.err = err
		return v.n, err
	}
	if v.n == 0 {
		w.err = fmt.Errorf("the stream of volume %d was empty", w.next+1)
		return 0, w.err
	}
	if len(w.plain) > 5 {
		if err := w.seal(); err != nil {
			return v.n, err
		}
	}
	w.volBytes = append(w.volBytes, v.n)
	w.next++
	return v.n, nil
}

// Close writes the end frame. It is refused when a listed volume had no stream.
func (w *Writer) Close() error {
	if w.err != nil {
		return w.err
	}
	if w.next != w.volumes {
		w.err = fmt.Errorf("the backup lists %d volumes and %d streams were given", w.volumes, w.next)
		return w.err
	}
	vb := w.volBytes
	if vb == nil {
		vb = []int64{}
	}
	body, err := json.Marshal(endRecord{Frames: w.seq, PayloadBytes: w.payload, VolumeBytes: vb})
	if err != nil {
		return err
	}
	w.plain = append(append(w.plain[:0], kindEnd), body...)
	if err := w.seal(); err != nil {
		return err
	}
	w.err = errors.New("the backup file is closed")
	return nil
}

// Written is how many bytes of file have been written.
func (w *Writer) Written() int64 { return w.written }

// VolumeBytes is how much stream each volume had, once written.
func (w *Writer) VolumeBytes() []int64 { return append([]int64(nil), w.volBytes...) }

// VolumeSource gives the volumes of an opened backup in order, and says whether the file was whole.
// Every byte it gives has been authenticated; Finish must succeed before what was read is used.
type VolumeSource interface {
	// Next is the next volume's index in the payload's list and its stream, or io.EOF when there
	// are no more.
	Next() (int, io.Reader, error)
	// Finish reads the rest of the file and checks its end: every frame authentic, in order, and
	// nothing missing or after the end.
	Finish() error
}

// File is a backup being read: of any version, from a reader, a frame at a time for version 3.
type File struct {
	Header Header
	hb     []byte
	r      *bufio.Reader

	// Versions 1 and 2: the body, read whole (they are at most MaxSize).
	body []byte

	// Version 3.
	aead      cipher.AEAD
	prefix    []byte
	ad        []byte
	frameSize int
	seq       uint64
	ct        []byte
	pt        []byte
	pending   *frame
	payload   Payload
	unlocked  bool
	vol       int // the next volume Next gives
	cur       *volReader
	payBytes  int64
	volBytes  []int64
	finished  bool
	err       error // sticky: once damaged, always damaged
}

type frame struct {
	kind  byte
	index int
	data  []byte
}

// ReadFrom reads a file's header. A file of version 1 or 2 is read whole, as those are bounded;
// version 3 is read as it is used.
func ReadFrom(r io.Reader) (*File, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	lead := make([]byte, len(Magic)+4)
	if _, err := io.ReadFull(br, lead); err != nil || string(lead[:len(Magic)]) != Magic {
		return nil, ErrFormat
	}
	n := binary.BigEndian.Uint32(lead[len(Magic):])
	if n == 0 || n > maxHeader {
		return nil, ErrFormat
	}
	hb := make([]byte, n)
	if _, err := io.ReadFull(br, hb); err != nil {
		return nil, ErrFormat
	}
	h, err := parseHeader(hb)
	if err != nil {
		return nil, err
	}
	f := &File{Header: h, hb: hb, r: br}
	if h.Version < StreamVersion {
		rest := MaxSize - len(lead) - len(hb)
		body, err := io.ReadAll(io.LimitReader(br, int64(rest)+1))
		if err != nil {
			return nil, err
		}
		if len(body) > rest {
			return nil, ErrFormat
		}
		f.body = body
		return f, nil
	}
	f.prefix, _ = base64.StdEncoding.DecodeString(h.NoncePrefix)
	f.frameSize = h.FrameSize
	f.ad = frameAD(hb)
	f.ct = make([]byte, 0, f.frameSize+tagLen)
	f.pt = make([]byte, 0, f.frameSize)
	return f, nil
}

// Unlock opens the file with the passphrase and gives its payload: for version 3, without the
// streams, which come from Next. A wrong passphrase, or a changed file, opens nothing.
func (f *File) Unlock(passphrase string) (Payload, error) {
	var p Payload
	if f.unlocked {
		return f.payload, errors.New("the backup is already open")
	}
	key, err := store.OpenPassKey(passphrase, f.Header.Salt)
	if err != nil {
		return p, ErrFormat
	}
	if f.Header.Version < StreamVersion {
		plain, err := key.Open(aad(f.hb), string(f.body))
		if err != nil {
			return p, ErrPassphrase
		}
		f.body = nil
		if err := json.Unmarshal(plain, &p); err != nil || len(p.Config) == 0 {
			return p, ErrFormat
		}
		for i := range p.Datasets {
			p.Datasets[i].Bytes = int64(len(p.Datasets[i].Stream))
			f.volBytes = append(f.volBytes, p.Datasets[i].Bytes)
		}
		f.payload, f.unlocked = p, true
		return p, nil
	}
	if f.aead, err = key.AEAD(); err != nil {
		return p, err
	}
	var plain []byte
	for {
		fr, err := f.read()
		if err != nil {
			if f.seq <= 1 && errors.Is(err, errAuth) {
				// The first frame: a wrong passphrase looks like this, as does a changed file.
				f.err = ErrPassphrase
				return p, ErrPassphrase
			}
			return p, err
		}
		if fr.kind != kindPayload {
			if len(plain) == 0 {
				return p, f.fail(damaged("it does not start with its config"))
			}
			f.pending = fr
			break
		}
		if len(plain)+len(fr.data) > maxPayload {
			return p, f.fail(damaged("its config is more than the %d bytes a backup holds", maxPayload))
		}
		plain = append(plain, fr.data...)
	}
	f.payBytes = int64(len(plain))
	if err := json.Unmarshal(plain, &p); err != nil || len(p.Config) == 0 {
		return p, f.fail(damaged("its config can't be read"))
	}
	if len(p.Datasets) != f.Header.Datasets {
		return p, f.fail(damaged("its header counts %d volumes and it lists %d", f.Header.Datasets, len(p.Datasets)))
	}
	for _, d := range p.Datasets {
		if len(d.Stream) > 0 {
			return p, f.fail(damaged("a volume's stream is inside its config"))
		}
	}
	f.payload, f.unlocked = p, true
	return p, nil
}

var errAuth = errors.New("a frame failed authentication")

func (f *File) fail(err error) error {
	if f.err == nil {
		f.err = err
	}
	return f.err
}

// read reads and authenticates the next frame.
func (f *File) read() (*frame, error) {
	if f.err != nil {
		return nil, f.err
	}
	var lb [4]byte
	if _, err := io.ReadFull(f.r, lb[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, f.fail(damaged("it ends at frame %d, before its end: it was cut short", f.seq))
		}
		return nil, f.fail(fmt.Errorf("reading the backup: %w", err))
	}
	n := int(binary.BigEndian.Uint32(lb[:]))
	if n < 1+tagLen || n > f.frameSize+tagLen {
		return nil, f.fail(damaged("frame %d claims %d bytes, outside what a frame can be", f.seq, n))
	}
	f.ct = f.ct[:n]
	if _, err := io.ReadFull(f.r, f.ct); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, f.fail(damaged("it ends inside frame %d: it was cut short", f.seq))
		}
		return nil, f.fail(fmt.Errorf("reading the backup: %w", err))
	}
	// One plaintext buffer for every frame: a frame's bytes are used (copied into the payload, or
	// handed out by a volume's reader) before the next frame is read, so memory is one frame however
	// big the file.
	plain, err := f.aead.Open(f.pt[:0], frameNonce(f.prefix, f.seq), f.ct, f.ad)
	seq := f.seq
	f.seq++
	if err != nil {
		f.fail(fmt.Errorf("%w: frame %d failed authentication: the file was changed, or frames were moved, dropped or repeated: %w", ErrDamaged, seq, errAuth))
		return nil, f.err
	}
	if len(plain) == 0 {
		return nil, f.fail(damaged("frame %d is empty", seq))
	}
	fr := &frame{kind: plain[0], data: plain[1:]}
	switch fr.kind {
	case kindPayload, kindEnd:
	case kindVolume:
		if len(fr.data) < 5 {
			return nil, f.fail(damaged("frame %d is a volume's with no data", seq))
		}
		fr.index = int(binary.BigEndian.Uint32(fr.data[:4]))
		fr.data = fr.data[4:]
	default:
		return nil, f.fail(damaged("frame %d is of no kind this reads", seq))
	}
	return fr, nil
}

func (f *File) take() (*frame, error) {
	if fr := f.pending; fr != nil {
		f.pending = nil
		return fr, nil
	}
	return f.read()
}

// volReader gives one volume's bytes, a frame at a time, each authenticated before it is given.
type volReader struct {
	f     *File
	index int
	buf   []byte
	n     int64
	done  bool
}

func (v *volReader) Read(p []byte) (int, error) {
	for len(v.buf) == 0 {
		if v.done {
			return 0, io.EOF
		}
		fr, err := v.f.take()
		if err != nil {
			return 0, err
		}
		if fr.kind != kindVolume || fr.index != v.index {
			if fr.kind == kindVolume && fr.index < v.index {
				return 0, v.f.fail(damaged("volume %d comes again after volume %d", fr.index+1, v.index+1))
			}
			v.f.pending, v.done = fr, true
			v.f.volBytes = append(v.f.volBytes, v.n)
			return 0, io.EOF
		}
		v.buf = fr.data
	}
	n := copy(p, v.buf)
	v.buf, v.n = v.buf[n:], v.n+int64(n)
	return n, nil
}

// drain reads the current volume to its end.
func (f *File) drain() error {
	if f.cur == nil {
		return nil
	}
	if _, err := io.Copy(io.Discard, f.cur); err != nil {
		return err
	}
	f.cur = nil
	return nil
}

// Next gives the next volume's stream. The previous one is read to its end first, if it wasn't.
func (f *File) Next() (int, io.Reader, error) {
	if !f.unlocked {
		return 0, nil, errors.New("the backup is not open")
	}
	if f.Header.Version < StreamVersion {
		if f.vol >= len(f.payload.Datasets) {
			return 0, nil, io.EOF
		}
		i := f.vol
		f.vol++
		return i, bytes.NewReader(f.payload.Datasets[i].Stream), nil
	}
	if err := f.drain(); err != nil {
		return 0, nil, err
	}
	if f.vol >= len(f.payload.Datasets) {
		return 0, nil, io.EOF
	}
	fr, err := f.take()
	if err != nil {
		return 0, nil, err
	}
	if fr.kind != kindVolume || fr.index != f.vol {
		return 0, nil, f.fail(damaged("volume %d of %d is missing", f.vol+1, len(f.payload.Datasets)))
	}
	f.cur = &volReader{f: f, index: f.vol, buf: fr.data, n: 0}
	f.vol++
	return fr.index, f.cur, nil
}

// Finish reads what is left, volumes not asked for included, and checks the end frame and that
// nothing follows it. Only after it succeeds is what was read known to be the whole file.
func (f *File) Finish() error {
	if !f.unlocked {
		return errors.New("the backup is not open")
	}
	if f.Header.Version < StreamVersion || f.finished {
		return nil
	}
	for {
		_, _, err := f.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
	}
	if err := f.drain(); err != nil {
		return err
	}
	fr, err := f.take()
	if err != nil {
		return err
	}
	if fr.kind != kindEnd {
		return f.fail(damaged("frame %d comes where its end should be", f.seq-1))
	}
	var end endRecord
	if err := json.Unmarshal(fr.data, &end); err != nil {
		return f.fail(damaged("its end can't be read"))
	}
	if end.Frames != f.seq-1 || end.PayloadBytes != f.payBytes || len(end.VolumeBytes) != len(f.volBytes) {
		return f.fail(damaged("its end counts %d frames and %d volumes, and %d and %d were read", end.Frames, len(end.VolumeBytes), f.seq-1, len(f.volBytes)))
	}
	for i, n := range end.VolumeBytes {
		if n != f.volBytes[i] {
			return f.fail(damaged("its end says volume %d is %d bytes and %d were read", i+1, n, f.volBytes[i]))
		}
	}
	var one [1]byte
	if n, _ := io.ReadFull(f.r, one[:]); n != 0 {
		return f.fail(damaged("there is more after its end"))
	}
	f.finished = true
	return nil
}

// VolumeBytes is each volume's stream size, as read (all of them once Finish has succeeded).
func (f *File) VolumeBytes() []int64 { return append([]int64(nil), f.volBytes...) }
