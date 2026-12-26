package dmarc

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

type tempFailError string

func (err tempFailError) Error() string {
	return "dmarc: " + string(err)
}

// IsTempFail returns true if the error returned by Lookup, Discover or
// OrganizationalDomain is a temporary failure.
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

	// DomainExists is used by Discover for the "np" tag. It returns false if the
	// DNS answers that a domain doesn't exist (NXDOMAIN). A domain without any
	// records can still exist. If nil, the default resolver of the net package
	// is used.
	DomainExists func(domain string) (bool, error)
}

// Lookup queries a DMARC record for a specified domain. It doesn't look at other
// domains, use Discover to find the policy which applies to a message.
func Lookup(domain string) (*Record, error) {
	return LookupWithOptions(domain, nil)
}

func LookupWithOptions(domain string, options *LookupOptions) (*Record, error) {
	found, err := lookupRecord(domain, options)
	if err != nil {
		return nil, err
	}
	return Parse(found.txt)
}

// lookupRecord returns the only DMARC record of a domain. ErrNoPolicy is
// returned if there's none, or more than one.
func lookupRecord(domain string, options *LookupOptions) (publishedRecord, error) {
	var txts []string
	var err error
	if options != nil && options.LookupTXT != nil {
		txts, err = options.LookupTXT("_dmarc." + domain)
	} else {
		txts, err = lookupTXT("_dmarc." + domain)
	}
	if dnsErr, ok := errors.AsType[*net.DNSError](err); ok && dnsErr.IsNotFound {
		return publishedRecord{}, ErrNoPolicy
	}
	if err != nil {
		return publishedRecord{}, lookupError("TXT record", err)
	}

	var records []string
	for _, txt := range txts {
		if hasSupportedVersion(txt) {
			records = append(records, txt)
		}
	}
	// RFC 9989 section 4.10: multiple records are all discarded. Picking one would
	// make the policy depend on the order of DNS answers.
	if len(records) != 1 {
		return publishedRecord{}, ErrNoPolicy
	}
	return publishedRecord{
		domain:       domain,
		txt:          records[0],
		publicSuffix: parsePublicSuffix(parseParams(records[0])["psd"]),
	}, nil
}

// lookupError returns the error for a failed DNS lookup of something.
func lookupError(what string, err error) error {
	if isTempLookupError(err) {
		return tempFailError(what + " unavailable: " + err.Error())
	}
	return errors.New("dmarc: failed to lookup " + what + ": " + err.Error())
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
// As required by RFC 9989 section 4.8, syntax errors are ignored, except in the
// version and in the policies: a mistake in e.g. the reporting options must not
// disable the policy. If a policy is invalid, or if the "p" tag is missing, the
// domain owner still gets reports: a record with an address for them is treated
// like one with "p=none", and any other one is an error (section 4.10.1).
func Parse(txt string) (*Record, error) {
	if !hasSupportedVersion(txt) {
		return nil, errUnsupportedVersion
	}

	params := parseParams(txt)
	rec := new(Record)

	rec.DKIMAlignment = parseAlignmentMode(params["adkim"])
	rec.SPFAlignment = parseAlignmentMode(params["aspf"])
	rec.FailureOptions = parseFailureOptions(params["fo"])
	rec.PublicSuffix = parsePublicSuffix(params["psd"])
	rec.Testing = strings.EqualFold(params["t"], "y")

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

	if err := parsePolicies(rec, params); err != nil {
		if !slices.ContainsFunc(rec.ReportURIAggregate, isValidURI) {
			return nil, err
		}
		rec.Policy, rec.SubdomainPolicy, rec.NonexistentSubdomainPolicy = PolicyNone, "", ""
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

func parsePolicies(rec *Record, params map[string]string) error {
	p, ok := params["p"]
	if !ok {
		return errors.New("dmarc: record is missing a 'p' parameter")
	}
	var err error
	rec.Policy, err = parsePolicy(p, "p")
	if err != nil {
		return err
	}
	if sp, ok := params["sp"]; ok {
		rec.SubdomainPolicy, err = parsePolicy(sp, "sp")
		if err != nil {
			return err
		}
	}
	if np, ok := params["np"]; ok {
		rec.NonexistentSubdomainPolicy, err = parsePolicy(np, "np")
		if err != nil {
			return err
		}
	}
	return nil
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

func parsePublicSuffix(s string) PublicSuffix {
	switch p := PublicSuffix(strings.ToLower(s)); p {
	case PublicSuffixYes, PublicSuffixNo:
		return p
	default:
		return PublicSuffixUnknown
	}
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

// maxReportSize is the obsolete part of a reporting URI which limits the size of
// reports. It's not part of the address, and ignored (RFC 9989 section 4.8).
var maxReportSize = regexp.MustCompile(`![0-9]+[kKmMgGtT]?$`)

func parseURIList(s string) []string {
	var l []string
	for u := range strings.SplitSeq(s, ",") {
		u = maxReportSize.ReplaceAllString(strings.TrimSpace(u), "")
		if u != "" {
			l = append(l, u)
		}
	}
	return l
}

func isValidURI(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme != "" && (u.Opaque != "" || u.Host != "")
}
