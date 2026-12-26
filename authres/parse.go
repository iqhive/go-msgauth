package authres

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// ResultValue is an authentication result value, as defined in RFC 5451 section
// 6.3.
type ResultValue string

const (
	ResultNone      ResultValue = "none"
	ResultPass                  = "pass"
	ResultFail                  = "fail"
	ResultPolicy                = "policy"
	ResultNeutral               = "neutral"
	ResultTempError             = "temperror"
	ResultPermError             = "permerror"
	ResultHardFail              = "hardfail"
	ResultSoftFail              = "softfail"
)

// Result is an authentication result.
type Result interface {
	parse(value ResultValue, params map[string]string) error
	format() (value ResultValue, params map[string]string)
}

type AuthResult struct {
	Value  ResultValue
	Reason string
	Auth   string
}

func (r *AuthResult) parse(value ResultValue, params map[string]string) error {
	r.Value = value
	r.Reason = params["reason"]
	r.Auth = params["smtp.auth"]
	return nil
}

func (r *AuthResult) format() (ResultValue, map[string]string) {
	return r.Value, map[string]string{
		"reason":    r.Reason,
		"smtp.auth": r.Auth,
	}
}

type DKIMResult struct {
	Value      ResultValue
	Reason     string
	Domain     string
	Identifier string
}

func (r *DKIMResult) parse(value ResultValue, params map[string]string) error {
	r.Value = value
	r.Reason = params["reason"]
	r.Domain = params["header.d"]
	r.Identifier = params["header.i"]
	return nil
}

func (r *DKIMResult) format() (ResultValue, map[string]string) {
	return r.Value, map[string]string{
		"reason":   r.Reason,
		"header.d": r.Domain,
		"header.i": r.Identifier,
	}
}

type DomainKeysResult struct {
	Value  ResultValue
	Reason string
	Domain string
	From   string
	Sender string
}

func (r *DomainKeysResult) parse(value ResultValue, params map[string]string) error {
	r.Value = value
	r.Reason = params["reason"]
	r.Domain = params["header.d"]
	r.From = params["header.from"]
	r.Sender = params["header.sender"]
	return nil
}

func (r *DomainKeysResult) format() (ResultValue, map[string]string) {
	return r.Value, map[string]string{
		"reason":        r.Reason,
		"header.d":      r.Domain,
		"header.from":   r.From,
		"header.sender": r.Sender,
	}
}

type IPRevResult struct {
	Value  ResultValue
	Reason string
	IP     string
}

func (r *IPRevResult) parse(value ResultValue, params map[string]string) error {
	r.Value = value
	r.Reason = params["reason"]
	r.IP = params["policy.iprev"]
	return nil
}

func (r *IPRevResult) format() (ResultValue, map[string]string) {
	return r.Value, map[string]string{
		"reason":       r.Reason,
		"policy.iprev": r.IP,
	}
}

type SenderIDResult struct {
	Value       ResultValue
	Reason      string
	HeaderKey   string
	HeaderValue string
}

func (r *SenderIDResult) parse(value ResultValue, params map[string]string) error {
	r.Value = value
	r.Reason = params["reason"]

	// There should be a single header field, make sure that the choice doesn't
	// depend on the map iteration order otherwise
	var keys []string
	for k := range params {
		if strings.HasPrefix(k, "header.") {
			keys = append(keys, k)
		}
	}
	if len(keys) > 0 {
		k := slices.Min(keys)
		r.HeaderKey = strings.TrimPrefix(k, "header.")
		r.HeaderValue = params[k]
	}

	return nil
}

func (r *SenderIDResult) format() (value ResultValue, params map[string]string) {
	return r.Value, map[string]string{
		"reason":                                 r.Reason,
		"header." + strings.ToLower(r.HeaderKey): r.HeaderValue,
	}
}

type SPFResult struct {
	Value  ResultValue
	Reason string
	From   string
	Helo   string
}

func (r *SPFResult) parse(value ResultValue, params map[string]string) error {
	r.Value = value
	r.Reason = params["reason"]
	r.From = params["smtp.mailfrom"]
	r.Helo = params["smtp.helo"]
	return nil
}

func (r *SPFResult) format() (ResultValue, map[string]string) {
	return r.Value, map[string]string{
		"reason":        r.Reason,
		"smtp.mailfrom": r.From,
		"smtp.helo":     r.Helo,
	}
}

type DMARCResult struct {
	Value  ResultValue
	Reason string
	From   string
}

func (r *DMARCResult) parse(value ResultValue, params map[string]string) error {
	r.Value = value
	r.Reason = params["reason"]
	r.From = params["header.from"]
	return nil
}

func (r *DMARCResult) format() (ResultValue, map[string]string) {
	return r.Value, map[string]string{
		"reason":      r.Reason,
		"header.from": r.From,
	}
}

type ARCResult struct {
	Value      ResultValue
	RemoteIP   string
	OldestPass int
}

func (r *ARCResult) parse(value ResultValue, params map[string]string) error {
	var oldestPass int
	if s, ok := params["header.oldest-pass"]; ok {
		var err error
		oldestPass, err = strconv.Atoi(s)
		if err != nil {
			return fmt.Errorf("invalid header.oldest-pass param: %v", err)
		} else if oldestPass <= 0 {
			return fmt.Errorf("invalid header.oldest-pass param: must be >= 1")
		}
	}

	r.Value = value
	r.RemoteIP = params["smtp.remote-ip"]
	r.OldestPass = oldestPass
	return nil
}

func (r *ARCResult) format() (ResultValue, map[string]string) {
	var oldestPass string
	if r.OldestPass > 0 {
		oldestPass = strconv.Itoa(r.OldestPass)
	}

	return r.Value, map[string]string{
		"smtp.remote-ip":     r.RemoteIP,
		"header.oldest-pass": oldestPass,
	}
}

type GenericResult struct {
	Method string
	Value  ResultValue
	Params map[string]string
}

func (r *GenericResult) parse(value ResultValue, params map[string]string) error {
	r.Value = value
	r.Params = params
	return nil
}

func (r *GenericResult) format() (ResultValue, map[string]string) {
	return r.Value, r.Params
}

type newResultFunc func() Result

var results = map[string]newResultFunc{
	"arc": func() Result {
		return new(ARCResult)
	},
	"auth": func() Result {
		return new(AuthResult)
	},
	"dkim": func() Result {
		return new(DKIMResult)
	},
	"domainkeys": func() Result {
		return new(DomainKeysResult)
	},
	"iprev": func() Result {
		return new(IPRevResult)
	},
	"sender-id": func() Result {
		return new(SenderIDResult)
	},
	"spf": func() Result {
		return new(SPFResult)
	},
	"dmarc": func() Result {
		return new(DMARCResult)
	},
}

// Parse parses the provided Authentication-Results header field. It returns the
// authentication service identifier and authentication results.
func Parse(v string) (identifier string, results []Result, err error) {
	p := parser{v}

	identifier, err = p.readIdentifier()
	if err != nil {
		return "", nil, err
	}

	for p.s != "" {
		p.s = strings.TrimPrefix(p.s, ";")
		result, err := p.readResult()
		if err != nil {
			return identifier, results, err
		}
		if result != nil {
			results = append(results, result)
		}
	}
	return identifier, results, nil
}

func newResult(method string, value ResultValue, params map[string]string) (Result, error) {
	newResult, ok := results[method]

	var r Result
	if ok {
		r = newResult()
	} else {
		r = &GenericResult{
			Method: method,
			Value:  value,
			Params: params,
		}
	}

	err := r.parse(value, params)
	return r, err
}

// Words end with whitespace, a comment or a semicolon. Keys also end with an
// equals sign, but values may contain some (e.g. header.b).
const (
	whitespace  = " \t\r\n"
	valueDelims = whitespace + "(;"
	keyDelims   = valueDelims + "="
)

// parser reads the syntax defined in RFC 8601 section 2.2. It's lenient with
// regard to the characters allowed in keys and values. Quoted strings and
// comments often contain text chosen by the sender of the message, so they must
// never be mistaken for anything else.
//
// All methods skip the whitespace and comments which follow what they read.
type parser struct {
	s string // remaining input
}

// atResultEnd returns true if there's nothing left to read for the current
// result.
func (p *parser) atResultEnd() bool {
	return p.s == "" || p.s[0] == ';'
}

func (p *parser) skipSpace() error {
	for {
		p.s = strings.TrimLeft(p.s, whitespace)
		if !strings.HasPrefix(p.s, "(") {
			return nil
		}

		n := commentLen(p.s)
		if n == 0 {
			return errors.New("msgauth: unterminated comment")
		}
		p.s = p.s[n:]
	}
}

func (p *parser) readWord(delims string) (string, error) {
	i := 0
	for i < len(p.s) && strings.IndexByte(delims, p.s[i]) < 0 {
		if p.s[i] != '"' {
			i++
			continue
		}

		n := quotedStringLen(p.s[i:])
		if n == 0 {
			return "", errors.New("msgauth: unterminated quoted string")
		}
		i += n
	}

	word := p.s[:i]
	p.s = p.s[i:]
	return word, p.skipSpace()
}

func (p *parser) readIdentifier() (string, error) {
	if err := p.skipSpace(); err != nil {
		return "", err
	}
	identifier, err := p.readWord(valueDelims)
	if err != nil {
		return "", err
	}
	version, err := p.readWord(valueDelims)
	if err != nil {
		return "", err
	}
	if !p.atResultEnd() || (version != "" && version != "1") {
		return "", errors.New("msgauth: unsupported version")
	}
	return unquote(identifier), nil
}

// readResult returns nil if there is no result.
func (p *parser) readResult() (Result, error) {
	if err := p.skipSpace(); err != nil {
		return nil, err
	}
	method, value, hasValue, err := p.readParam()
	if err != nil {
		return nil, err
	}

	params := make(map[string]string)
	for !p.atResultEnd() {
		k, v, ok, err := p.readParam()
		if err != nil {
			return nil, err
		}
		if ok {
			params[k] = unquote(v)
		}
	}

	if !hasValue && (method == "" || method == "none") {
		return nil, nil
	}
	name, version, _ := strings.Cut(method, "/")
	if !hasValue || name == "" {
		return nil, errors.New("msgauth: malformed authentication method and value")
	}
	// Version 1 is the default. Results of other versions may have a different
	// meaning, so the version is kept in the method.
	if version == "1" {
		method = name
	}
	return newResult(method, ResultValue(strings.ToLower(value)), params)
}

// readParam reads a key and its value. If the key isn't followed by an equals
// sign, ok is false.
func (p *parser) readParam() (k, v string, ok bool, err error) {
	k, err = p.readWord(keyDelims)
	if err != nil {
		return "", "", false, err
	}
	k = strings.ToLower(k)

	p.s, ok = strings.CutPrefix(p.s, "=")
	if !ok {
		return k, "", false, nil
	}
	v, err = p.readValue()
	return k, v, true, err
}

func (p *parser) readValue() (string, error) {
	n := len(p.s)
	if err := p.skipSpace(); err != nil {
		return "", err
	}

	if len(p.s) < n {
		// Whitespace is allowed before the value, but the value may also be
		// missing: "a= b=c"
		next := *p
		if _, err := next.readWord(keyDelims); err != nil {
			return "", err
		}
		if strings.HasPrefix(next.s, "=") {
			return "", nil
		}
	}

	return p.readWord(valueDelims)
}

// commentLen returns the length of the comment at the beginning of s, or zero if
// it's unterminated. Comments can be nested.
func commentLen(s string) int {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '(':
			depth++
		case ')':
			depth--
		}
		if depth == 0 {
			return i + 1
		}
	}
	return 0
}

// quotedStringLen returns the length of the quoted string at the beginning of s,
// or zero if there is none or if it's unterminated.
func quotedStringLen(s string) int {
	if !strings.HasPrefix(s, `"`) {
		return 0
	}
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return i + 1
		}
	}
	return 0
}

var unfolder = strings.NewReplacer("\r", "", "\n", "")

// unquote returns the contents of a quoted string. Other words are left as is,
// including email addresses with a quoted local part.
func unquote(s string) string {
	if s != "" && quotedStringLen(s) == len(s) {
		var b strings.Builder
		for i := 1; i < len(s)-1; i++ {
			if s[i] == '\\' {
				i++
			}
			b.WriteByte(s[i])
		}
		s = b.String()
	}
	return unfolder.Replace(s)
}
