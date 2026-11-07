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

package dmarc

// An ABNF interpreter (RFC 5234, with the %s and %i of RFC 7405), test-only,
// that reads the grammars of testdata as the RFCs publish them, to check the
// hand-written rules of the package against the text itself: strings it
// derives from a rule must be accepted, and strings it is given must be
// judged the way it judges them.

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

type abnfKind int

const (
	abnfAlt abnfKind = iota
	abnfCat
	abnfRep
	abnfRef
	abnfLit
	abnfRange
	abnfProse
)

type abnfNode struct {
	kind      abnfKind
	kids      []*abnfNode
	min, max  int // abnfRep; max < 0 is unbounded
	name      string
	lit       string // abnfLit
	sensitive bool   // abnfLit: %s
	lo, hi    byte   // abnfRange
}

type abnfGrammar map[string]*abnfNode

// loadABNF reads the rules of the given files of testdata into one grammar.
func loadABNF(t testing.TB, files ...string) abnfGrammar {
	t.Helper()
	g := abnfGrammar{}
	for _, file := range files {
		data, err := os.ReadFile("testdata/" + file)
		if err != nil {
			t.Fatal(err)
		}
		for _, rule := range abnfRules(string(data)) {
			name, defined, elements := splitABNFRule(rule)
			p := &abnfParser{s: elements}
			node := p.alternation()
			if p.ws(); p.i != len(p.s) {
				t.Fatalf("%s: cannot read %s at %q", file, name, p.s[p.i:])
			}
			key := strings.ToLower(name)
			if defined == "=/" && g[key] != nil {
				node = &abnfNode{kind: abnfAlt, kids: []*abnfNode{g[key], node}}
			}
			g[key] = node
		}
	}
	return g
}

// abnfRules joins each rule with its continuation lines, comments dropped.
func abnfRules(text string) []string {
	var rules []string
	for _, line := range strings.Split(text, "\n") {
		line = stripABNFComment(line)
		if strings.TrimSpace(line) == "" {
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			rules[len(rules)-1] += " " + line
		} else {
			rules = append(rules, line)
		}
	}
	return rules
}

func stripABNFComment(line string) string {
	quoted := false
	for i := 0; i < len(line); i++ {
		switch {
		case line[i] == '"':
			quoted = !quoted
		case line[i] == ';' && !quoted:
			return strings.TrimRight(line[:i], " \t")
		}
	}
	return strings.TrimRight(line, " \t")
}

func splitABNFRule(rule string) (name, defined, elements string) {
	i := strings.IndexByte(rule, '=')
	name, defined, elements = strings.TrimSpace(rule[:i]), "=", rule[i+1:]
	if strings.HasPrefix(elements, "/") {
		defined, elements = "=/", elements[1:]
	}
	return
}

type abnfParser struct {
	s string
	i int
}

func (p *abnfParser) ws() {
	for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}

func (p *abnfParser) peek() byte {
	if p.i < len(p.s) {
		return p.s[p.i]
	}
	return 0
}

// alternation = concatenation *(*c-wsp "/" *c-wsp concatenation)
func (p *abnfParser) alternation() *abnfNode {
	n := &abnfNode{kind: abnfAlt, kids: []*abnfNode{p.concatenation()}}
	for {
		save := p.i
		p.ws()
		if p.peek() != '/' {
			p.i = save
			return n
		}
		p.i++
		n.kids = append(n.kids, p.concatenation())
	}
}

// concatenation = repetition *(1*c-wsp repetition)
func (p *abnfParser) concatenation() *abnfNode {
	p.ws()
	n := &abnfNode{kind: abnfCat, kids: []*abnfNode{p.repetition()}}
	for {
		save := p.i
		p.ws()
		if c := p.peek(); c == 0 || c == '/' || c == ')' || c == ']' || p.i == save {
			p.i = save
			return n
		}
		n.kids = append(n.kids, p.repetition())
	}
}

// repetition = [repeat] element; repeat = 1*DIGIT / (*DIGIT "*" *DIGIT)
func (p *abnfParser) repetition() *abnfNode {
	digits := func() (int, bool) {
		start := p.i
		for p.i < len(p.s) && p.s[p.i] >= '0' && p.s[p.i] <= '9' {
			p.i++
		}
		n, err := strconv.Atoi(p.s[start:p.i])
		return n, err == nil
	}
	min, hasMin := digits()
	if p.peek() == '*' {
		p.i++
		max, hasMax := digits()
		if !hasMin {
			min = 0
		}
		if !hasMax {
			max = -1
		}
		return &abnfNode{kind: abnfRep, min: min, max: max, kids: []*abnfNode{p.element()}}
	}
	if hasMin {
		return &abnfNode{kind: abnfRep, min: min, max: min, kids: []*abnfNode{p.element()}}
	}
	return p.element()
}

// element = rulename / group / option / char-val / num-val / prose-val
func (p *abnfParser) element() *abnfNode {
	switch c := p.peek(); {
	case c == '(' || c == '[':
		p.i++
		n := p.alternation()
		p.ws()
		closing := map[byte]byte{'(': ')', '[': ']'}[c]
		if p.peek() != closing {
			panic(fmt.Sprintf("unclosed %c at %q", c, p.s[p.i:]))
		}
		p.i++
		if c == '[' {
			return &abnfNode{kind: abnfRep, min: 0, max: 1, kids: []*abnfNode{n}}
		}
		return n
	case c == '"':
		return p.charVal(false)
	case c == '%' && p.i+1 < len(p.s) && (p.s[p.i+1] == 's' || p.s[p.i+1] == 'i'):
		sensitive := p.s[p.i+1] == 's'
		p.i += 2
		return p.charVal(sensitive)
	case c == '%':
		return p.numVal()
	case c == '<':
		end := strings.IndexByte(p.s[p.i:], '>')
		p.i += end + 1
		return &abnfNode{kind: abnfProse}
	default:
		start := p.i
		for p.i < len(p.s) && (isALPHA(p.s[p.i]) || isDIGIT(p.s[p.i]) || p.s[p.i] == '-') {
			p.i++
		}
		if p.i == start {
			panic(fmt.Sprintf("no element at %q", p.s[p.i:]))
		}
		return &abnfNode{kind: abnfRef, name: strings.ToLower(p.s[start:p.i])}
	}
}

func (p *abnfParser) charVal(sensitive bool) *abnfNode {
	p.i++ // the opening quote
	end := strings.IndexByte(p.s[p.i:], '"')
	n := &abnfNode{kind: abnfLit, lit: p.s[p.i : p.i+end], sensitive: sensitive}
	p.i += end + 1
	return n
}

// num-val = "%" (bin-val / dec-val / hex-val), as a value, a range or a
// concatenation of values.
func (p *abnfParser) numVal() *abnfNode {
	p.i++ // %
	base := map[byte]int{'b': 2, 'd': 10, 'x': 16}[p.s[p.i]|0x20]
	p.i++
	number := func() byte {
		start := p.i
		for p.i < len(p.s) && strings.IndexByte("0123456789abcdefABCDEF", p.s[p.i]) >= 0 {
			p.i++
		}
		v, err := strconv.ParseUint(p.s[start:p.i], base, 8)
		if err != nil {
			panic(err)
		}
		return byte(v)
	}
	first := number()
	switch p.peek() {
	case '-':
		p.i++
		return &abnfNode{kind: abnfRange, lo: first, hi: number()}
	case '.':
		lit := []byte{first}
		for p.peek() == '.' {
			p.i++
			lit = append(lit, number())
		}
		return &abnfNode{kind: abnfLit, lit: string(lit), sensitive: true}
	}
	return &abnfNode{kind: abnfRange, lo: first, hi: first}
}

// abnfMatcher tells the positions a node can end at, from a position of s.
type abnfMatcher struct {
	g    abnfGrammar
	s    string
	memo map[abnfKey][]int
}

type abnfKey struct {
	n   *abnfNode
	pos int
}

// match reports whether the whole of s is a rule.
func (g abnfGrammar) match(rule, s string) bool {
	m := &abnfMatcher{g: g, s: s, memo: map[abnfKey][]int{}}
	return slices.Contains(m.ends(g[rule], 0), len(s))
}

func (m *abnfMatcher) ends(n *abnfNode, pos int) []int {
	key := abnfKey{n, pos}
	if ends, found := m.memo[key]; found {
		return ends
	}
	m.memo[key] = nil // no rule of these grammars recurses on itself

	var ends []int
	switch n.kind {
	case abnfAlt:
		for _, kid := range n.kids {
			ends = append(ends, m.ends(kid, pos)...)
		}
	case abnfCat:
		ends = []int{pos}
		for _, kid := range n.kids {
			ends = m.step(kid, ends)
		}
	case abnfRep:
		current := []int{pos}
		for k := 0; k < n.min; k++ {
			current = m.step(n.kids[0], current)
		}
		ends = slices.Clone(current)
		for k := n.min; (n.max < 0 || k < n.max) && len(current) > 0; k++ {
			next := m.step(n.kids[0], current)
			current = nil
			for _, e := range next {
				if !slices.Contains(ends, e) {
					ends = append(ends, e)
					current = append(current, e)
				}
			}
		}
	case abnfRef:
		ends = m.ends(m.g[n.name], pos)
	case abnfLit:
		if end := pos + len(n.lit); end <= len(m.s) &&
			(m.s[pos:end] == n.lit || !n.sensitive && strings.EqualFold(m.s[pos:end], n.lit)) {
			ends = []int{end}
		}
	case abnfRange:
		if pos < len(m.s) && m.s[pos] >= n.lo && m.s[pos] <= n.hi {
			ends = []int{pos + 1}
		}
	}

	slices.Sort(ends)
	ends = slices.Compact(ends)
	m.memo[key] = ends
	return ends
}

func (m *abnfMatcher) step(n *abnfNode, from []int) []int {
	var ends []int
	for _, pos := range from {
		ends = append(ends, m.ends(n, pos)...)
	}
	slices.Sort(ends)
	return slices.Compact(ends)
}

// generate derives a random string from a rule, going for the shortest
// alternatives past a depth.
func (g abnfGrammar) generate(r *rand.Rand, rule string) string {
	var b strings.Builder
	g.derive(r, &b, g[rule], 0)
	return b.String()
}

func (g abnfGrammar) derive(r *rand.Rand, b *strings.Builder, n *abnfNode, depth int) {
	deep := depth > 24
	switch n.kind {
	case abnfAlt:
		kids := n.kids
		if deep {
			kids = []*abnfNode{slices.MinFunc(kids, func(a, c *abnfNode) int { return g.cost(a) - g.cost(c) })}
		} else {
			kids = slices.DeleteFunc(slices.Clone(kids), func(k *abnfNode) bool { return g.cost(k) >= 1<<20 })
		}
		g.derive(r, b, kids[r.IntN(len(kids))], depth+1)
	case abnfCat:
		for _, kid := range n.kids {
			g.derive(r, b, kid, depth+1)
		}
	case abnfRep:
		count := n.min
		if !deep {
			extra := 3
			if n.max >= 0 && n.max-n.min < extra {
				extra = n.max - n.min
			}
			count += r.IntN(extra + 1)
		}
		for k := 0; k < count; k++ {
			g.derive(r, b, n.kids[0], depth+1)
		}
	case abnfRef:
		g.derive(r, b, g[n.name], depth+1)
	case abnfLit:
		for i := 0; i < len(n.lit); i++ {
			c := n.lit[i]
			if !n.sensitive && isALPHA(c) && r.IntN(2) == 0 {
				c ^= 0x20
			}
			b.WriteByte(c)
		}
	case abnfRange:
		b.WriteByte(n.lo + byte(r.IntN(int(n.hi-n.lo)+1)))
	case abnfProse:
		panic("prose-val cannot be derived")
	}
}

// cost is how deep a node must at least go to end: 1<<20 for one that cannot.
func (g abnfGrammar) cost(n *abnfNode) int {
	switch n.kind {
	case abnfAlt:
		best := 1 << 20
		for _, kid := range n.kids {
			best = min(best, g.cost(kid))
		}
		return best
	case abnfCat:
		worst := 0
		for _, kid := range n.kids {
			worst = max(worst, g.cost(kid))
		}
		return worst
	case abnfRep:
		if n.min == 0 {
			return 0
		}
		return g.cost(n.kids[0])
	case abnfRef:
		return min(g.cost(g[n.name])+1, 1<<20)
	case abnfProse:
		return 1 << 20
	}
	return 0
}

// mutate applies a few random edits to s, with the characters that matter to
// these grammars.
func mutate(r *rand.Rand, s string) string {
	const alphabet = " \t;=:,!@/?#[]%.-_~+*'()$&\"<>^`{}|\\aAzZ09fFvVdDsSyYnNrRuU\x7f\x80"
	b := []byte(s)
	for edits := 1 + r.IntN(3); edits > 0; edits-- {
		c := alphabet[r.IntN(len(alphabet))]
		switch i := r.IntN(len(b) + 1); r.IntN(3) {
		case 0:
			b = slices.Insert(b, i, c)
		case 1:
			if i < len(b) {
				b = slices.Delete(b, i, i+1)
			}
		default:
			if i < len(b) {
				b[i] = c
			}
		}
	}
	return string(b)
}

func dmarcGrammar(t testing.TB) abnfGrammar {
	return loadABNF(t, "rfc5234-core.abnf", "rfc3986-uri.abnf", "rfc9989-dmarc.abnf")
}

func TestABNFGrammarsAreComplete(t *testing.T) {
	g := dmarcGrammar(t)
	var check func(n *abnfNode)
	check = func(n *abnfNode) {
		if n.kind == abnfRef && g[n.name] == nil {
			t.Errorf("rule %s is used but not defined", n.name)
		}
		for _, kid := range n.kids {
			check(kid)
		}
	}
	for name, n := range g {
		_ = name
		check(n)
	}
	for _, rule := range []string{"uri", "dmarc-record", "dmarc-urilist", "dmarc-fo", "dmarc-version"} {
		if g[rule] == nil {
			t.Errorf("rule %s is missing", rule)
		}
	}
}

// oracleRuns is how many strings each comparison tries.
const oracleRuns = 3000

// compareWithGrammar checks a hand-written rule against the grammar on strings
// derived from the rule, and on mutations of them. skip leaves out the strings
// on which the package reads the text differently on purpose, which the
// caller names.
func compareWithGrammar(t *testing.T, g abnfGrammar, rule string, ours func(string) bool, skip func(string) bool) {
	t.Helper()
	r := rand.New(rand.NewPCG(9989, 3986))
	mismatches, accepted, refused := 0, 0, 0
	for run := 0; run < oracleRuns && mismatches < 10; run++ {
		derived := g.generate(r, rule)
		if !g.match(rule, derived) {
			t.Fatalf("the generator derived %q, which %s does not match", derived, rule)
		}
		for _, s := range []string{derived, mutate(r, derived)} {
			if skip != nil && skip(s) {
				continue
			}
			want := g.match(rule, s)
			if want {
				accepted++
			} else {
				refused++
			}
			if got := ours(s); got != want {
				t.Errorf("%s: %q: the package says %v, the grammar %v", rule, s, got, want)
				mismatches++
			}
		}
	}

	// A comparison only proves something on both kinds of strings
	if total := accepted + refused; accepted < total/20 || refused < total/20 {
		t.Errorf("%s: %d strings accepted and %d refused, too few of one kind to compare", rule, accepted, refused)
	}
}

func TestABNFOracle_URI(t *testing.T) {
	compareWithGrammar(t, dmarcGrammar(t), "uri", matchURI, nil)
}

func TestABNFOracle_Keywords(t *testing.T) {
	g := dmarcGrammar(t)
	for rule, match := range map[string]func(string) (string, bool){
		"dmarc-request": matchDMARCRequest,
		"dmarc-yorn":    matchDMARCYorn,
		"dmarc-psd":     matchDMARCPSD,
		"dmarc-rors":    matchDMARCRors,
	} {
		compareWithGrammar(t, g, rule, func(s string) bool { _, ok := match(s); return ok }, nil)
	}
}

// TestABNFOracle_Fo leaves out the lists repeating d or s, which the grammar
// only forbids in a comment.
func TestABNFOracle_Fo(t *testing.T) {
	compareWithGrammar(t, dmarcGrammar(t), "dmarc-fo",
		func(s string) bool { _, ok := matchDMARCFo(s); return ok },
		func(s string) bool {
			lower := strings.ToLower(s)
			return strings.Count(lower, "d") > 1 || strings.Count(lower, "s") > 1
		})
}

// endsInWSP and wspOnlyValue are where the package reads the record its own
// way (see the package documentation): the WSP after a value belongs to the
// separator, so a value of WSP alone is none, and the record may end with
// WSP, which the grammar leaves to no rule.
func endsInWSP(s string) bool {
	return s != "" && isWSP(s[len(s)-1])
}

func wspOnlyValue(s string) bool {
	for _, part := range splitDMARCRecord(s) {
		if _, value, found := strings.Cut(part, "="); found && value != "" && trimWSP(value) == "" {
			return true
		}
	}
	return false
}

func TestABNFOracle_Tag(t *testing.T) {
	compareWithGrammar(t, dmarcGrammar(t), "dmarc-tag",
		func(s string) bool { _, _, ok := matchDMARCTag(s); return ok },
		func(s string) bool { return endsInWSP(s) || (s != "" && isWSP(s[0])) || wspOnlyValue(s) })
}

func TestABNFOracle_Version(t *testing.T) {
	compareWithGrammar(t, dmarcGrammar(t), "dmarc-version", matchDMARCVersion, endsInWSP)
}

// TestABNFOracle_Record compares Parse with the whole dmarc-record rule: a
// record the grammar accepts parses with no part that is no tag, whatever its
// values, and one it refuses does not. A repeated tag is a matter of tag-list
// validity, not of the grammar, and Parse stops on it: the parts of such a
// record are then judged one by one, as Parse would have.
func TestABNFOracle_Record(t *testing.T) {
	compareWithGrammar(t, dmarcGrammar(t), "dmarc-record", func(s string) bool {
		r, err := Parse(s)
		var duplicate *DuplicateTagError
		if errors.As(err, &duplicate) {
			parts := splitDMARCRecord(s)
			if n := len(parts); n > 1 && trimWSP(parts[n-1]) == "" {
				parts = parts[:n-1]
			}
			for _, part := range parts[1:] {
				if _, _, ok := matchDMARCTag(part); !ok {
					return false
				}
			}
			return true
		}
		if err != nil {
			return false
		}
		for _, d := range r.Diagnostics {
			if d.Tag == "" {
				return false
			}
		}
		return true
	}, func(s string) bool { return endsInWSP(s) || wspOnlyValue(s) })
}

// TestABNFOracle_URIList derives lists from the grammar, keeping those whose
// URIs hold no comma nor exclamation point, which the grammar only forbids in
// a comment: every entry of them is valid.
func TestABNFOracle_URIList(t *testing.T) {
	g := dmarcGrammar(t)
	r := rand.New(rand.NewPCG(9989, 6068))
	tried := 0
	for run := 0; run < oracleRuns; run++ {
		list := g.generate(r, "dmarc-urilist")
		var entries []string
		for _, entry := range strings.Split(list, ",") {
			entries = append(entries, trimWSP(entry))
		}
		// An entry is a URI without "!", the size limit aside: a comma
		// of the URI itself splits it, an exclamation point in it makes
		// it no dmarc-uri, and either is left out
		clean := true
		for _, entry := range entries {
			uri := entry
			if i := strings.LastIndexByte(entry, '!'); i >= 0 && g.match("obs-dmarc-report-size", entry[i:]) {
				uri = entry[:i]
			}
			if strings.ContainsRune(uri, '!') || !g.match("uri", uri) {
				clean = false
			}
		}
		if !clean {
			continue
		}
		tried++
		for _, uri := range parseDMARCURIList(list) {
			if !uri.Valid {
				t.Errorf("%q: entry %q is not valid", list, uri.Raw)
			}
		}
	}
	if tried < oracleRuns/10 {
		t.Errorf("only %d lists tried", tried)
	}
}
