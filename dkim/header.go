package dkim

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/textproto"
	"sort"
	"strings"
)

const (
	crlf = "\r\n"
	wsp  = " \t"
)

// maxLineLen is the maximum length of a line, excluding the CRLF, as defined in
// RFC 5322 section 2.1.1.
const maxLineLen = 998

type header []string

func readHeader(r *bufio.Reader) (h header, err error) {
	tr := textproto.NewReader(r)

	var field strings.Builder
	flush := func() {
		if field.Len() > 0 {
			h = append(h, field.String())
			field.Reset()
		}
	}
	defer flush()
	for {
		l, err := tr.ReadLine()
		if err != nil {
			return h, fmt.Errorf("failed to read header: %v", err)
		}

		if len(l) == 0 {
			break
		}
		if l[0] != ' ' && l[0] != '\t' {
			// Not a continuation line: start a new field
			flush()
		}
		field.WriteString(l)
		field.WriteString(crlf)
	}

	return h, nil
}

func writeHeader(w io.Writer, h header) error {
	for _, kv := range h {
		if _, err := w.Write([]byte(kv)); err != nil {
			return err
		}
	}
	_, err := w.Write([]byte(crlf))
	return err
}

func foldHeaderField(kv string) string {
	buf := bytes.NewBufferString(kv)

	line := make([]byte, 75) // 78 - len("\r\n\s")
	first := true
	var fold strings.Builder
	for len, err := buf.Read(line); err != io.EOF; len, err = buf.Read(line) {
		if first {
			first = false
		} else {
			fold.WriteString("\r\n ")
		}
		fold.Write(line[:len])
	}

	return fold.String() + crlf
}

// parseHeaderField splits a header field into its name and value.
//
// Only spaces and tabs are allowed between the name and the colon. Anything
// else is kept as part of the name: other parsers wouldn't recognize e.g.
// "From\u00a0:" as a From field, so it must not count as the signed one here.
func parseHeaderField(s string) (string, string) {
	key, value, _ := strings.Cut(s, ":")
	return strings.TrimRight(key, wsp), strings.TrimSpace(value)
}

// lowerFieldName converts the ASCII letters of a header field name to
// lowercase. strings.ToLower isn't suitable because it converts other
// characters to ASCII letters, e.g. U+212A (KELVIN SIGN) to "k".
func lowerFieldName(name string) string {
	b := []byte(name)
	for i, ch := range b {
		if 'A' <= ch && ch <= 'Z' {
			b[i] = ch + 'a' - 'A'
		}
	}
	return string(b)
}

// isFieldName checks whether s is a valid header field name which can be listed
// in the h= tag. RFC 5322 allows semicolons, but they would end the tag.
func isFieldName(s string) bool {
	for i := 0; i < len(s); i++ {
		if ch := s[i]; ch <= ' ' || ch > '~' || ch == ':' || ch == ';' {
			return false
		}
	}
	return s != ""
}

func parseHeaderParams(s string) (map[string]string, error) {
	pairs := strings.Split(s, ";")
	params := make(map[string]string)
	for _, s := range pairs {
		key, value, ok := strings.Cut(s, "=")
		if !ok {
			if strings.TrimSpace(s) == "" {
				continue
			}
			return params, errors.New("dkim: malformed header params")
		}

		trimmedKey := strings.TrimSpace(key)
		_, present := params[trimmedKey]
		if present {
			return params, errors.New("dkim: duplicate tag name")
		}
		params[trimmedKey] = strings.TrimSpace(value)
	}
	return params, nil
}

func formatHeaderParams(headerFieldName string, params map[string]string) string {
	keys, bvalue, bfound := sortParams(params)

	s := headerFieldName + ":"
	var line string

	for _, k := range keys {
		v := params[k]
		if k == "h" && len(" h=;")+len(v) > maxLineLen {
			v = foldTagList(v)
		}
		nextLength := 3 + len(line) + len(v) + len(k)
		if nextLength > 75 {
			s += line + crlf
			line = ""
		}
		line = fmt.Sprintf("%v %v=%v;", line, k, v)
	}

	if line != "" {
		s += line
	}

	if bfound {
		bfiled := foldHeaderField(" b=" + bvalue)
		s += crlf + bfiled
	}

	return s
}

// foldTagList folds a colon-separated list. Lines are broken after a colon, so
// that the items are left intact.
func foldTagList(s string) string {
	var fold strings.Builder
	lineLen := len(" h=")
	for item := range strings.SplitAfterSeq(s, ":") {
		if lineLen+len(item) > 75 {
			fold.WriteString("\r\n ")
			lineLen = len(" ")
		}
		fold.WriteString(item)
		lineLen += len(item)
	}
	return fold.String()
}

func sortParams(params map[string]string) ([]string, string, bool) {
	keys := make([]string, 0, len(params))
	bfound := false
	var bvalue string
	for k := range params {
		if k == "b" {
			bvalue = params["b"]
			bfound = true
		} else {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys, bvalue, bfound
}

// headerIndex contains the positions of the fields of a header, by lowercase
// name.
type headerIndex map[string][]int

func newHeaderIndex(h header) headerIndex {
	index := make(headerIndex)
	for i, kv := range h {
		k, _ := parseHeaderField(kv)
		k = lowerFieldName(k)
		index[k] = append(index[k], i)
	}
	return index
}

// headerPicker selects the header fields listed in the h= tag.
type headerPicker struct {
	h        header
	index    headerIndex    // can be shared between pickers
	excluded int            // position of a field which can't be picked, or -1
	picked   map[string]int // number of fields visited, by lowercase name
}

func newHeaderPicker(h header) *headerPicker {
	return &headerPicker{
		h:        h,
		index:    newHeaderIndex(h),
		excluded: -1,
		picked:   make(map[string]int),
	}
}

// Pick returns the last header field with this name which hasn't been picked
// yet, or an empty string if there is none left.
func (p *headerPicker) Pick(key string) string {
	key = lowerFieldName(key)

	fields := p.index[key]
	for p.picked[key] < len(fields) {
		p.picked[key]++
		i := fields[len(fields)-p.picked[key]]
		if i != p.excluded {
			return p.h[i]
		}
	}
	return ""
}
