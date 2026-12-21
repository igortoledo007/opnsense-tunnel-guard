// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Igor Toledo.

package main

import (
	"errors"
	"io"
	"strings"
	"testing"
)

func TestReadReplyValid(t *testing.T) {
	cases := []struct {
		name  string
		input string
		kind  byte
		num   int64
		text  string
	}{
		{"number", ":1\r\n", ':', 1, ""},
		{"zero", ":0\r\n", ':', 0, ""},
		{"negative number", ":-7\r\n", ':', -7, ""},
		{"simple string", "+OK\r\n", '+', 0, ""},
		{"simple error", "-ERR no\r\n", '-', 0, "ERR no"},
		{"blob error", "!6\r\nERR no\r\n", '!', 0, "ERR no"},
		{"blob string", "$5\r\nhello\r\n", '$', 0, ""},
		{"blob with CRLF inside", "$4\r\na\r\nb\r\n", '$', 0, ""},
		{"empty blob", "$0\r\n\r\n", '$', 0, ""},
		{"null", "_\r\n", '_', 0, ""},
		{"RESP2 null blob", "$-1\r\n", '_', 0, ""},
		{"RESP2 null array", "*-1\r\n", '_', 0, ""},
		{"boolean", "#t\r\n", '#', 0, ""},
		{"double", ",1.5\r\n", ',', 0, ""},
		{"big number", "(12345678901234567890\r\n", '(', 0, ""},
		{"verbatim", "=7\r\ntxt:abc\r\n", '=', 0, ""},
		{"array", "*2\r\n:1\r\n$1\r\nx\r\n", '*', 0, ""},
		{"set", "~1\r\n+a\r\n", '~', 0, ""},
		{"map", "%1\r\n+k\r\n*1\r\n:2\r\n", '%', 0, ""},
		{"nesting at the depth limit", strings.Repeat("*1\r\n", 8) + ":1\r\n", '*', 0, ""},
		{"push skipped", ">2\r\n+a\r\n+b\r\n:1\r\n", ':', 1, ""},
		{"attribute skipped", "|1\r\n+k\r\n+v\r\n:1\r\n", ':', 1, ""},
		{"attribute before a simple string", "|1\r\n+k\r\n+v\r\n+OK\r\n", '+', 0, ""},
		{"attribute before an error", "|1\r\n+k\r\n+v\r\n-ERR no\r\n", '-', 0, "ERR no"},
		{"empty attribute", "|0\r\n:3\r\n", ':', 3, ""},
		{"two attributes in a row", "|1\r\n+a\r\n+b\r\n|1\r\n+c\r\n+d\r\n:4\r\n", ':', 4, ""},
		{"attribute inside an attribute", "|1\r\n+k\r\n|1\r\n+x\r\n+y\r\n+v\r\n:6\r\n", ':', 6, ""},
		{"attribute before an aggregate", "|1\r\n+k\r\n+v\r\n*1\r\n:9\r\n", '*', 0, ""},
		{"attribute before a push", "|1\r\n+k\r\n+v\r\n>1\r\n+a\r\n:2\r\n", ':', 2, ""},
		{"push and attribute skipped", ">1\r\n+a\r\n|1\r\n+k\r\n+v\r\n>1\r\n+b\r\n-ERR x\r\n", '-', 0, "ERR x"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := newRespReader(strings.NewReader(c.input)).readReply()
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.kind != c.kind || got.num != c.num || got.text != c.text {
				t.Fatalf("got %+v, want kind %q num %d text %q", got, c.kind, c.num, c.text)
			}
		})
	}
}

func TestReadReplySequence(t *testing.T) {
	// A HELLO-like map followed by the reply that matters.
	input := "%2\r\n$6\r\nserver\r\n$5\r\nredis\r\n$7\r\nmodules\r\n*0\r\n:1\r\n"
	rd := newRespReader(strings.NewReader(input))
	first, err := rd.readReply()
	if err != nil || first.kind != '%' {
		t.Fatalf("first reply: %+v, %v", first, err)
	}
	second, err := rd.readReply()
	if err != nil || second.kind != ':' || second.num != 1 {
		t.Fatalf("second reply: %+v, %v", second, err)
	}
	if _, err := rd.readReply(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("third reply: err = %v, want unexpected EOF", err)
	}
}

// An attribute is metadata that precedes a value. Inside an aggregate it
// does not count as one of the elements: the value after it does.
func TestNestedAttributeIsNotAnElement(t *testing.T) {
	cases := []struct {
		name  string
		first string // one complete reply
		kind  byte
	}{
		{"array", "*1\r\n|1\r\n+k\r\n+v\r\n:5\r\n", '*'},
		{"array, second element", "*2\r\n:1\r\n|1\r\n+k\r\n+v\r\n:5\r\n", '*'},
		{"set", "~1\r\n|1\r\n+k\r\n+v\r\n:5\r\n", '~'},
		{"map key", "%1\r\n|1\r\n+k\r\n+v\r\n+key\r\n:5\r\n", '%'},
		{"map value", "%1\r\n+key\r\n|1\r\n+k\r\n+v\r\n:5\r\n", '%'},
		{"nested array", "*1\r\n*1\r\n|2\r\n+a\r\n+b\r\n+c\r\n+d\r\n:5\r\n", '*'},
		{"attribute value is an aggregate", "*1\r\n|1\r\n+k\r\n*2\r\n:7\r\n:8\r\n:5\r\n", '*'},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// As in the session: the reply to HELLO, then the server refuses
			// the PSK. The number inside the first reply must not be taken
			// for the acknowledgement.
			rd := newRespReader(strings.NewReader(c.first + "-ERR refused\r\n"))
			first, err := rd.readReply()
			if err != nil || first.kind != c.kind {
				t.Fatalf("first reply: %+v, %v", first, err)
			}
			second, err := rd.readReply()
			if err != nil || second.kind != '-' || second.text != "ERR refused" {
				t.Fatalf("second reply: %+v, %v; want the error", second, err)
			}

			// Alone, the first reply uses up the whole input.
			rd = newRespReader(strings.NewReader(c.first))
			if _, err := rd.readReply(); err != nil {
				t.Fatalf("first reply alone: %v", err)
			}
			if v, err := rd.readReply(); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("after the first reply: %+v, %v; want unexpected EOF", v, err)
			}
		})
	}
}

func TestReadReplyHostile(t *testing.T) {
	cases := map[string]string{
		"empty input":                  "",
		"empty line":                   "\r\n",
		"no CRLF":                      ":1\n",
		"truncated line":               ":1",
		"unknown type":                 "?1\r\n",
		"number with garbage":          ":1x\r\n",
		"number with plus":             ":+1\r\n",
		"empty number":                 ":\r\n",
		"number too long":              ":1234567890123456789012\r\n",
		"huge blob":                    "$999999999999\r\n",
		"blob over the limit":          "$65537\r\n",
		"negative blob":                "$-2\r\n",
		"null blob error":              "!-1\r\n",
		"streamed blob":                "$?\r\n;4\r\nabcd\r\n;0\r\n",
		"truncated blob":               "$10\r\nabc\r\n",
		"blob without CRLF":            "$3\r\nabcXY",
		"huge array":                   "*999999999999\r\n",
		"array over the limit":         "*4097\r\n",
		"negative array":               "*-2\r\n",
		"streamed array":               "*?\r\n:1\r\n.\r\n",
		"truncated array":              "*3\r\n:1\r\n",
		"map over the limit":           "%2049\r\n",
		"line too long":                "+" + strings.Repeat("a", 2000) + "\r\n",
		"line beyond buffer":           "+" + strings.Repeat("a", 100000) + "\r\n",
		"deep nesting":                 strings.Repeat("*1\r\n", 50) + ":1\r\n",
		"element flood":                strings.Repeat("*4096\r\n", 3),
		"endless pushes":               strings.Repeat(">1\r\n+a\r\n", 1000) + ":1\r\n",
		"more data than allowed":       strings.Repeat("$60000\r\n"+strings.Repeat("a", 60000)+"\r\n", 6),
		"only a dangling attribute":    "|1\r\n+k\r\n+v\r\n",
		"dangling nested attribute":    "*1\r\n|1\r\n+k\r\n+v\r\n",
		"endless empty attributes":     strings.Repeat("|0\r\n", 5000) + ":1\r\n",
		"endless nested attributes":    "*1\r\n" + strings.Repeat("|0\r\n", 5000) + ":1\r\n",
		"attribute over the limit":     "|2049\r\n",
		"negative attribute":           "|-1\r\n+k\r\n:1\r\n",
		"streamed attribute":           "|?\r\n+k\r\n+v\r\n.\r\n:1\r\n",
		"attribute at the depth limit": strings.Repeat("*1\r\n", 8) + "|1\r\n+k\r\n+v\r\n:1\r\n",
		"deep nesting in attributes":   strings.Repeat("|1\r\n+k\r\n", 50) + ":1\r\n",
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			rd := newRespReader(strings.NewReader(input))
			for i := 0; i < 10; i++ { // a valid prefix may be consumed first
				if _, err := rd.readReply(); err != nil {
					return
				}
			}
			t.Fatal("hostile input was accepted")
		})
	}
}

func TestErrorTextIsCapped(t *testing.T) {
	long := strings.Repeat("e", 1000)
	for name, input := range map[string]string{
		"simple": "-" + long + "\r\n",
		"blob":   "!1000\r\n" + long + "\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			got, err := newRespReader(strings.NewReader(input)).readReply()
			if err != nil {
				t.Fatal(err)
			}
			if !got.isError() || len(got.text) != maxTextLen {
				t.Fatalf("kind %q, text length %d, want an error of %d bytes", got.kind, len(got.text), maxTextLen)
			}
		})
	}
}

func TestEncodeCommand(t *testing.T) {
	got := string(encodeCommand("hset", "session-settings", "wireguard_psk", "abc"))
	want := "*4\r\n$4\r\nhset\r\n$16\r\nsession-settings\r\n$13\r\nwireguard_psk\r\n$3\r\nabc\r\n"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if got := string(encodeCommand("HELLO", "3")); got != "*2\r\n$5\r\nHELLO\r\n$1\r\n3\r\n" {
		t.Fatalf("HELLO encoded as %q", got)
	}
}

// oneByteReader delivers a single byte per call, the worst case for a parser
// that assumes whole messages arrive together.
type oneByteReader struct{ r io.Reader }

func (o oneByteReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return o.r.Read(p[:1])
}

func TestReadReplyFragmented(t *testing.T) {
	input := "%1\r\n$1\r\nk\r\n*2\r\n:1\r\n!3\r\nabc\r\n" + "!5\r\nERR x\r\n"
	rd := newRespReader(oneByteReader{strings.NewReader(input)})
	if v, err := rd.readReply(); err != nil || v.kind != '%' {
		t.Fatalf("first: %+v, %v", v, err)
	}
	if v, err := rd.readReply(); err != nil || v.kind != '!' || v.text != "ERR x" {
		t.Fatalf("second: %+v, %v", v, err)
	}
}

// FuzzReadReply checks that no input makes the reader panic, keep more text
// than allowed, count more elements than allowed or hand an out-of-band
// frame to the caller as if it were a reply.
func FuzzReadReply(f *testing.F) {
	for _, seed := range []string{
		":1\r\n", "-ERR\r\n", "!3\r\nabc\r\n", "$3\r\nabc\r\n", "*2\r\n:1\r\n:2\r\n",
		"%1\r\n+k\r\n+v\r\n", ">1\r\n+p\r\n:1\r\n", "|1\r\n+k\r\n+v\r\n:1\r\n",
		"*1\r\n|1\r\n+k\r\n+v\r\n:5\r\n", "|0\r\n|0\r\n:1\r\n", "%1\r\n|1\r\n+a\r\n+b\r\n+k\r\n:1\r\n",
		"$-1\r\n", "*-1\r\n", "$?\r\n", "_\r\n", "#t\r\n", ",1.5\r\n", "(1\r\n", "=3\r\nabc\r\n",
		"$999999999999\r\n", "*999999999999\r\n", strings.Repeat("*1\r\n", 20),
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		rd := newRespReader(strings.NewReader(string(data)))
		for i := 0; i < 4; i++ {
			v, err := rd.readReply()
			if err != nil {
				break
			}
			if len(v.text) > maxTextLen {
				t.Fatalf("kept %d bytes of text", len(v.text))
			}
			if v.kind == '|' || v.kind == '>' {
				t.Fatalf("out-of-band frame %q returned as a reply", v.kind)
			}
			if rd.elements > maxElements {
				t.Fatalf("counted %d elements", rd.elements)
			}
		}
	})
}
