// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Igor Toledo.

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Limits of the RESP3 reader. The peer is authenticated, but it is still
// treated as hostile: nothing it sends can make this program allocate more
// than a small, fixed amount of memory or read more than maxSessionBytes.
const (
	maxLineLen      = 1024      // one protocol line, without the CRLF
	maxBlobLen      = 64 << 10  // declared length of a single blob
	maxDepth        = 8         // nesting of aggregates
	maxElements     = 4096      // elements of all aggregates and attribute frames in the session
	maxSkipped      = 64        // push frames skipped before a reply
	maxSessionBytes = 256 << 10 // everything read from the peer
	maxTextLen      = 256       // bytes of an error message that are kept
)

var (
	errTooMuchData = errors.New("agent sent more data than allowed")
	errMalformed   = errors.New("malformed RESP3 reply")
)

// reply is the summary of one top-level RESP3 value. Only what the caller
// needs is kept: the type, the integer of a number, the text of an error.
type reply struct {
	kind byte
	num  int64
	text string
}

// isError reports whether the reply is a simple error or a blob error.
func (r reply) isError() bool { return r.kind == '-' || r.kind == '!' }

// cappedReader fails, instead of reporting a clean end of stream, once the
// byte allowance is used up.
type cappedReader struct {
	r    io.Reader
	left int64
}

func (c *cappedReader) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, errTooMuchData
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	return n, err
}

type respReader struct {
	br       *bufio.Reader
	elements int
}

func newRespReader(r io.Reader) *respReader {
	return &respReader{br: bufio.NewReaderSize(&cappedReader{r: r, left: maxSessionBytes}, 4096)}
}

// readLine returns one line without its CRLF. The slice is only valid until
// the next read.
func (r *respReader) readLine() ([]byte, error) {
	line, err := r.br.ReadSlice('\n')
	if err != nil {
		if errors.Is(err, bufio.ErrBufferFull) {
			return nil, fmt.Errorf("%w: line too long", errMalformed)
		}
		if errors.Is(err, io.EOF) {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	if len(line) < 2 || line[len(line)-2] != '\r' {
		return nil, fmt.Errorf("%w: line without CRLF", errMalformed)
	}
	line = line[:len(line)-2]
	if len(line) > maxLineLen {
		return nil, fmt.Errorf("%w: line too long", errMalformed)
	}
	return line, nil
}

// parseInt accepts only a canonical decimal integer of limited size.
func parseInt(b []byte) (int64, error) {
	digits := b
	if len(digits) > 0 && digits[0] == '-' {
		digits = digits[1:]
	}
	if len(digits) == 0 || len(digits) > 18 {
		return 0, fmt.Errorf("%w: bad integer", errMalformed)
	}
	for _, c := range digits {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("%w: bad integer", errMalformed)
		}
	}
	return strconv.ParseInt(string(b), 10, 64)
}

// expectCRLF consumes the terminator that follows a blob.
func (r *respReader) expectCRLF() error {
	var crlf [2]byte
	if _, err := io.ReadFull(r.br, crlf[:]); err != nil {
		return eofIsUnexpected(err)
	}
	if crlf[0] != '\r' || crlf[1] != '\n' {
		return fmt.Errorf("%w: blob without CRLF", errMalformed)
	}
	return nil
}

func eofIsUnexpected(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// charge takes n units from the element allowance of the session.
func (r *respReader) charge(n int64) error {
	r.elements += int(n)
	if r.elements > maxElements {
		return fmt.Errorf("%w: too many elements", errMalformed)
	}
	return nil
}

// readValue reads one complete value, nested values included, and discards
// everything except the summary of the outermost one.
//
// An attribute frame is not a value: it is metadata that precedes the value
// it decorates, at any nesting level, and it does not count as an element of
// the enclosing aggregate. Attributes are read and dropped here, so the
// summary returned is always that of a real value and never has kind '|'.
func (r *respReader) readValue(depth int) (reply, error) {
	if depth > maxDepth {
		return reply{}, fmt.Errorf("%w: nesting too deep", errMalformed)
	}
	var (
		kind byte
		body []byte
	)
	// A loop, not recursion: a run of attributes must not grow the stack.
	for {
		line, err := r.readLine()
		if err != nil {
			return reply{}, err
		}
		if len(line) == 0 {
			return reply{}, fmt.Errorf("%w: empty line", errMalformed)
		}
		kind, body = line[0], line[1:]
		if kind != '|' {
			break
		}
		n, err := parseInt(body) // also rejects the streamed form "|?"
		if err != nil {
			return reply{}, err
		}
		if n < 0 || n > maxElements {
			return reply{}, fmt.Errorf("%w: aggregate size out of range", errMalformed)
		}
		// The frame itself costs one unit, so that empty attributes are
		// bounded too; its key/value pairs cost one unit per value.
		if err := r.charge(1 + 2*n); err != nil {
			return reply{}, err
		}
		for i := int64(0); i < 2*n; i++ {
			if _, err := r.readValue(depth + 1); err != nil {
				return reply{}, err
			}
		}
	}

	switch kind {
	case '+', ',', '(', '#', '_':
		// simple string, double, big number, boolean, null: content unused
		return reply{kind: kind}, nil

	case '-':
		if len(body) > maxTextLen {
			body = body[:maxTextLen]
		}
		return reply{kind: kind, text: string(body)}, nil

	case ':':
		n, err := parseInt(body)
		if err != nil {
			return reply{}, err
		}
		return reply{kind: kind, num: n}, nil

	case '$', '!', '=':
		n, err := parseInt(body) // also rejects the streamed form "$?"
		if err != nil {
			return reply{}, err
		}
		if n == -1 && kind == '$' {
			return reply{kind: '_'}, nil // RESP2 null blob
		}
		if n < 0 || n > maxBlobLen {
			return reply{}, fmt.Errorf("%w: blob length out of range", errMalformed)
		}
		out := reply{kind: kind}
		if kind == '!' {
			var keep [maxTextLen]byte
			k := int(min(n, maxTextLen))
			if _, err := io.ReadFull(r.br, keep[:k]); err != nil {
				return reply{}, eofIsUnexpected(err)
			}
			out.text = string(keep[:k])
			n -= int64(k)
		}
		if _, err := r.br.Discard(int(n)); err != nil {
			return reply{}, eofIsUnexpected(err)
		}
		if err := r.expectCRLF(); err != nil {
			return reply{}, err
		}
		return out, nil

	case '*', '~', '>', '%':
		n, err := parseInt(body) // also rejects the streamed form "*?"
		if err != nil {
			return reply{}, err
		}
		if n == -1 && kind == '*' {
			return reply{kind: '_'}, nil // RESP2 null array
		}
		if n < 0 || n > maxElements {
			return reply{}, fmt.Errorf("%w: aggregate size out of range", errMalformed)
		}
		if kind == '%' {
			n *= 2 // a map carries key/value pairs
		}
		if err := r.charge(n); err != nil {
			return reply{}, err
		}
		for i := int64(0); i < n; i++ {
			if _, err := r.readValue(depth + 1); err != nil {
				return reply{}, err
			}
		}
		return reply{kind: kind}, nil
	}
	return reply{}, fmt.Errorf("%w: unknown type byte 0x%02x", errMalformed, kind)
}

// readReply returns the next command reply. Push frames, which are not
// replies, are skipped. Attribute frames never show up here: readValue drops
// them together with the value they precede, so an attribute that decorates
// a push frame goes away with that frame.
func (r *respReader) readReply() (reply, error) {
	for skipped := 0; skipped <= maxSkipped; skipped++ {
		v, err := r.readValue(0)
		if err != nil {
			return reply{}, err
		}
		if v.kind == '>' {
			continue
		}
		return v, nil
	}
	return reply{}, fmt.Errorf("%w: too many out-of-band frames", errMalformed)
}

// encodeCommand renders a command as a RESP array of blob strings.
func encodeCommand(args ...string) []byte {
	var b strings.Builder
	b.WriteString("*" + strconv.Itoa(len(args)) + "\r\n")
	for _, a := range args {
		b.WriteString("$" + strconv.Itoa(len(a)) + "\r\n" + a + "\r\n")
	}
	return []byte(b.String())
}
