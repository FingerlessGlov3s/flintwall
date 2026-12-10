package cli

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
)

// uploadChunk is how much of standard input one call carries: well under the API's limit once it is
// base64, and under the 8 MiB a call may hold.
const uploadChunk = 4 << 20

// uploadStdin sends standard input as the chunks of an upload action, with offsets, so a file
// reaches a box with no SFTP and no extra service: ssh <box> /system/update upload name=f.fwi < f.fwi.
// A refusal stops it with where the box has the file to, so the rest can be sent from there.
func (c *CLI) uploadStdin(target string, body map[string]any, wantJSON bool) error {
	if c.o.Term != nil {
		return usageErr("upload with no data= reads the file from standard input: give it a file (<file) or data=")
	}
	delete(body, "data")
	buf := make([]byte, uploadChunk)
	var offset int64
	var last Response
	for {
		n, err := io.ReadFull(c.in, buf)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return err
		}
		if n == 0 && offset == 0 {
			return usageErr("standard input is empty: nothing to upload")
		}
		_, perr := c.in.Peek(1)
		done := perr != nil || n < uploadChunk
		chunk := map[string]any{}
		for k, v := range body {
			chunk[k] = v
		}
		chunk["offset"] = offset
		chunk["data"] = base64.StdEncoding.EncodeToString(buf[:n])
		if done {
			chunk["done"] = true
		}
		r, derr := c.c.Do(http.MethodPost, target, chunk, false)
		if derr != nil {
			return fmt.Errorf("%w (the box has the first %d bytes: send the rest from offset %d)", derr, offset, offset)
		}
		if err := fromResponse(r); err != nil {
			return fmt.Errorf("%w (offset %d)", err, offset)
		}
		last = r
		offset += int64(n)
		if done {
			break
		}
	}
	if wantJSON {
		c.out.Write(last.Body)
		return nil
	}
	var out map[string]any
	if last.JSON(&out) == nil {
		c.printMap(out, "")
	}
	return nil
}
