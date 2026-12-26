package dmarc

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

type tempFailError string

func (err tempFailError) Error() string {
	return "dmarc: " + string(err)
}

// IsTempFail returns true if the error returned by Lookup is a temporary
// failure.
func IsTempFail(err error) bool {
	_, ok := err.(tempFailError)
	return ok
}

var ErrNoPolicy = errors.New("dmarc: no policy found for domain")

var errUnsupportedVersion = errors.New("dmarc: unsupported DMARC version")

// LookupOptions allows to customize the default signature verification behavior
// LookupTXT returns the DNS TXT records for the given domain name. If nil, net.LookupTXT is used
type LookupOptions struct {
	LookupTXT func(domain string) ([]string, error)
}

// Lookup queries a DMARC record for a specified domain.
func Lookup(domain string) (*Record, error) {
	return LookupWithOptions(domain, nil)
}

func LookupWithOptions(domain string, options *LookupOptions) (*Record, error) {
	var txts []string
	var err error
	if options != nil && options.LookupTXT != nil {
		txts, err = options.LookupTXT("_dmarc." + domain)
	} else {
		txts, err = lookupTXT("_dmarc." + domain)
	}
	if err != nil {
		if isTempLookupError(err) {
			return nil, tempFailError("TXT record unavailable: " + err.Error())
		}
		if dnsErr, ok := errors.AsType[*net.DNSError](err); ok && dnsErr.IsNotFound {
			return nil, ErrNoPolicy
		}
		return nil, errors.New("dmarc: failed to lookup TXT record: " + err.Error())
	}

	var records []string
	for _, txt := range txts {
		if hasSupportedVersion(txt) {
			records = append(records, txt)
		}
	}
	// RFC 7489 section 6.6.3: DMARC isn't applied if there are multiple records.
	// Picking one would make the policy depend on the order of DNS answers.
	if len(records) != 1 {
		return nil, ErrNoPolicy
	}
	return Parse(records[0])
}

// lookupTXT looks up the TXT records of a fully-qualified domain name.
//
// The trailing dot prevents the resolver from also trying the name with the
// suffixes of its search list. After a temporary failure for the name itself,
// it would report the outcome for the last suffix, usually "not found".
func lookupTXT(name string) ([]string, error) {
	return net.LookupTXT(strings.TrimSuffix(name, ".") + ".")
}

// isTempLookupError returns true if a DNS lookup failed for another reason than
// a missing record.
func isTempLookupError(err error) bool {
	if dnsErr, ok := errors.AsType[*net.DNSError](err); ok {
		return !dnsErr.IsNotFound
	}
	netErr, ok := errors.AsType[net.Error](err)
	return ok && netErr.Temporary()
}

// Parse parses a DMARC record.
//
// As recommended by RFC 7489 section 6.3, syntax errors are ignored, except in
// the version and in the policies: a mistake in e.g. the reporting options must
// not disable the policy.
func Parse(txt string) (*Record, error) {
	if !hasSupportedVersion(txt) {
		return nil, errUnsupportedVersion
	}

	params := parseParams(txt)
	rec := new(Record)

	p, ok := params["p"]
	if !ok {
		return nil, errors.New("dmarc: record is missing a 'p' parameter")
	}
	var err error
	rec.Policy, err = parsePolicy(p, "p")
	if err != nil {
		return nil, err
	}

	rec.DKIMAlignment = parseAlignmentMode(params["adkim"])
	rec.SPFAlignment = parseAlignmentMode(params["aspf"])
	rec.FailureOptions = parseFailureOptions(params["fo"])

	if pct, err := strconv.Atoi(params["pct"]); err == nil && pct >= 0 && pct <= 100 {
		rec.Percent = &pct
	}

	for f := range strings.SplitSeq(params["rf"], ":") {
		if strings.EqualFold(strings.TrimSpace(f), string(ReportFormatAFRF)) {
			rec.ReportFormat = append(rec.ReportFormat, ReportFormatAFRF)
		}
	}

	// The interval is a 32-bit integer
	if ri, err := strconv.ParseUint(params["ri"], 10, 32); err == nil {
		rec.ReportInterval = time.Duration(ri) * time.Second
	}

	rec.ReportURIAggregate = parseURIList(params["rua"])
	rec.ReportURIFailure = parseURIList(params["ruf"])

	if sp, ok := params["sp"]; ok {
		rec.SubdomainPolicy, err = parsePolicy(sp, "sp")
		if err != nil {
			return nil, err
		}
	}

	return rec, nil
}

// hasSupportedVersion checks whether a TXT record is a DMARC record. The version
// must be the first tag, and it's the only case-sensitive one.
func hasSupportedVersion(txt string) bool {
	tag, _, _ := strings.Cut(txt, ";")
	k, v, _ := strings.Cut(tag, "=")
	return strings.EqualFold(strings.TrimRight(k, " \t"), "v") && strings.TrimSpace(v) == "DMARC1"
}

func parseParams(s string) map[string]string {
	params := make(map[string]string)
	for pair := range strings.SplitSeq(s, ";") {
		k, v, ok := strings.Cut(pair, "=")
		if ok {
			params[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	return params
}

func parsePolicy(s, param string) (Policy, error) {
	switch p := Policy(strings.ToLower(s)); p {
	case PolicyNone, PolicyQuarantine, PolicyReject:
		return p, nil
	default:
		return "", fmt.Errorf("dmarc: invalid policy for parameter '%v'", param)
	}
}

func parseAlignmentMode(s string) AlignmentMode {
	if strings.EqualFold(s, string(AlignmentStrict)) {
		return AlignmentStrict
	}
	return AlignmentRelaxed
}

func parseFailureOptions(s string) FailureOptions {
	var opts FailureOptions
	for o := range strings.SplitSeq(s, ":") {
		switch strings.ToLower(strings.TrimSpace(o)) {
		case "0":
			opts |= FailureAll
		case "1":
			opts |= FailureAny
		case "d":
			opts |= FailureDKIM
		case "s":
			opts |= FailureSPF
		}
	}
	return opts
}

func parseURIList(s string) []string {
	var l []string
	for u := range strings.SplitSeq(s, ",") {
		if u = strings.TrimSpace(u); u != "" {
			l = append(l, u)
		}
	}
	return l
}
