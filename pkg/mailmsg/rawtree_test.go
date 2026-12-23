// This file is part of the happyDeliver (R) project.
// Copyright (c) 2025-2026 happyDomain
// Authors: Pierre-Olivier Mercier, et al.
//
// This program is offered under a commercial and under the AGPL license.
// For commercial licensing, contact us at <contact@happydomain.org>.
//
// For AGPL licensing:
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package mailmsg

import (
	"strings"
	"testing"
)

const rawTreeMessage = `From: a@example.com
Content-Type: multipart/mixed; boundary="outer"

preamble
--outer
Content-Type: multipart/signed; boundary=inner;
	protocol="application/pgp-signature"

--inner
Content-Type:   text/plain;  charset=utf-8

body  
-- 
sig

--inner  
Content-Type: application/pgp-signature

xx
--inner--
--outer

no header
--outer--
epilogue
`

func TestRawTree(t *testing.T) {
	for name, raw := range map[string]string{
		"lf":   rawTreeMessage,
		"crlf": strings.ReplaceAll(rawTreeMessage, "\n", "\r\n"),
	} {
		t.Run(name, func(t *testing.T) {
			msg, err := Parse([]byte(raw))
			if err != nil {
				t.Fatal(err)
			}
			root := msg.RawTree()
			if len(root.Children) != 2 || len(root.Children[0].Children) != 2 {
				t.Fatalf("got %d children, want 2 with 2 in the first", len(root.Children))
			}

			signed := root.Children[0].Children[0]
			want := "Content-Type:   text/plain;  charset=utf-8\n\nbody  \n-- \nsig\n"
			if got := strings.ReplaceAll(string(signed.Raw), "\r\n", "\n"); got != want {
				t.Errorf("signed part reads %q, want %q", got, want)
			}
			if name == "crlf" && strings.Count(string(signed.Raw), "\r\n") != strings.Count(string(signed.Raw), "\n") {
				t.Error("line breaks were changed")
			}
			if got := string(root.Children[1].RawBody); got != "no header" {
				t.Errorf("part without a header reads %q", got)
			}

			// The paths lead to the same parts in the decoded tree.
			if got := msg.Parts[signed.Path[0]].Parts[signed.Path[1]].MediaType; got != "text/plain" {
				t.Errorf("path %v leads to %q", signed.Path, got)
			}
			trimmed := ReplacePart(msg.Parts, root.Children[0].Children[1].Path, nil)
			if len(trimmed[0].Parts) != 1 || len(msg.Parts[0].Parts) != 2 {
				t.Error("removing a part must work on a copy")
			}
		})
	}
}

func TestRawTreeSinglePart(t *testing.T) {
	msg, err := Parse([]byte("From: a@example.com\nContent-Transfer-Encoding: base64\n\nYWJj\n"))
	if err != nil {
		t.Fatal(err)
	}
	root := msg.RawTree()
	if len(root.Path) != 1 || root.Path[0] != 0 || string(root.Payload()) != "abc" {
		t.Errorf("got path %v and payload %q", root.Path, root.Payload())
	}
}

func TestSplitMultipartTruncated(t *testing.T) {
	parts := splitMultipart([]byte("--b\n\none\n--b\n\ntw"), "b")
	if len(parts) != 2 || string(parts[1]) != "\ntw" {
		t.Errorf("got %q", parts)
	}
	if parts := splitMultipart([]byte("--b\n--b--\n"), "b"); len(parts) != 1 || len(parts[0]) != 0 {
		t.Errorf("empty part: got %q", parts)
	}
	if parts := splitMultipart([]byte("--bc\n\nx\n--bc--\n"), "b"); len(parts) != 0 {
		t.Errorf("a longer boundary was taken for ours: %q", parts)
	}
}
