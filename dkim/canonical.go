package dkim

import (
	"bufio"
	"io"
	"strings"
)

// Canonicalization is a canonicalization algorithm.
type Canonicalization string

const (
	CanonicalizationSimple  Canonicalization = "simple"
	CanonicalizationRelaxed                  = "relaxed"
)

type canonicalizer interface {
	CanonicalizeHeader(s string) string
	CanonicalizeBody(w io.Writer) io.WriteCloser
}

var canonicalizers = map[Canonicalization]canonicalizer{
	CanonicalizationSimple:  new(simpleCanonicalizer),
	CanonicalizationRelaxed: new(relaxedCanonicalizer),
}

type simpleCanonicalizer struct{}

func (c *simpleCanonicalizer) CanonicalizeHeader(s string) string {
	return s
}

func (c *simpleCanonicalizer) CanonicalizeBody(w io.Writer) io.WriteCloser {
	return &bodyCanonicalizer{w: bufio.NewWriter(w)}
}

type relaxedCanonicalizer struct{}

func (c *relaxedCanonicalizer) CanonicalizeHeader(s string) string {
	k, v, ok := strings.Cut(s, ":")
	if !ok {
		return strings.TrimSpace(strings.ToLower(s)) + ":" + crlf
	}

	k = strings.TrimRight(lowerFieldName(k), wsp)
	// Only a CRLF is part of the folding. A lone CR isn't whitespace: treating
	// it as such would allow to replace a signed space with a CR, which some
	// software takes for a line break.
	v = strings.ReplaceAll(v, crlf, "")
	v = strings.Join(strings.FieldsFunc(v, func(r rune) bool {
		return r == ' ' || r == '\t'
	}), " ")
	return k + ":" + v + crlf
}

func (c *relaxedCanonicalizer) CanonicalizeBody(w io.Writer) io.WriteCloser {
	return &bodyCanonicalizer{w: bufio.NewWriter(w), relaxed: true}
}

// bodyCanonicalizer implements both body canonicalization algorithms. A lone LF
// is handled like a CRLF.
//
// Empty lines at the end of the body are ignored, so line terminators are held
// back until something follows them. They are counted rather than buffered: a
// body can consist of nothing else.
type bodyCanonicalizer struct {
	w       *bufio.Writer
	relaxed bool

	crlfs    int  // number of line terminators held back
	cr       bool // a CR is held back, it may be the start of a CRLF
	wsp      bool // whitespace is held back (relaxed only)
	nonEmpty bool
}

// Write implements io.Writer. Errors from the underlying writer are returned by
// Close.
func (c *bodyCanonicalizer) Write(b []byte) (int, error) {
	start := 0 // of the text which hasn't been written yet
	for i, ch := range b {
		isWSP := c.relaxed && (ch == ' ' || ch == '\t')
		if ch != '\r' && ch != '\n' && !isWSP {
			continue
		}

		c.writeText(b[start:i])
		start = i + 1

		if ch == '\n' {
			c.crlfs++
			c.cr = false
			c.wsp = false
			continue
		}
		c.writeHeldCR()
		c.cr = ch == '\r'
		c.wsp = c.wsp || isWSP
	}
	c.writeText(b[start:])
	return len(b), nil
}

// writeText writes a part of a line, and what was held back before it.
func (c *bodyCanonicalizer) writeText(b []byte) {
	if len(b) == 0 {
		return
	}
	c.writeHeldCR()
	for ; c.crlfs > 0; c.crlfs-- {
		c.w.WriteString(crlf)
	}
	if c.wsp {
		c.wsp = false
		c.w.WriteByte(' ')
	}
	c.w.Write(b)
	c.nonEmpty = true
}

// writeHeldCR writes the CR which is held back, if any. It must be called when
// the CR turns out not to be followed by an LF: it's a part of the line then.
func (c *bodyCanonicalizer) writeHeldCR() {
	if c.cr {
		c.cr = false
		c.writeText([]byte{'\r'})
	}
}

func (c *bodyCanonicalizer) Close() error {
	c.writeHeldCR()
	// An empty body is canonicalized to a CRLF by the simple algorithm, and to
	// nothing by the relaxed algorithm
	if c.nonEmpty || !c.relaxed {
		c.w.WriteString(crlf)
	}
	return c.w.Flush()
}
