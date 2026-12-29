package dmarc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"
)

func intPtr(i int) *int {
	return &i
}

func TestParse(t *testing.T) {
	for _, test := range []struct {
		txt string
		rec Record
	}{
		{
			"v=DMARC1; p=none",
			Record{Policy: PolicyNone},
		},
		{
			"v=DMARC1;p=quarantine;sp=reject;adkim=s;aspf=s;fo=1:d:s;pct=42;rf=afrf;ri=3600;" +
				"rua=mailto:a@example.org,mailto:b@example.org!10m;ruf=mailto:c@example.org;",
			Record{
				DKIMAlignment:      AlignmentStrict,
				SPFAlignment:       AlignmentStrict,
				FailureOptions:     FailureAny | FailureDKIM | FailureSPF,
				Policy:             PolicyQuarantine,
				Percent:            intPtr(42),
				ReportFormat:       []ReportFormat{ReportFormatAFRF},
				ReportInterval:     time.Hour,
				ReportURIAggregate: []string{"mailto:a@example.org", "mailto:b@example.org"},
				ReportURIFailure:   []string{"mailto:c@example.org"},
				SubdomainPolicy:    PolicyReject,
			},
		},
		{
			"v=DMARC1; p=none; sp=quarantine; np=reject; psd=n; t=y",
			Record{
				NonexistentSubdomainPolicy: PolicyReject,
				Policy:                     PolicyNone,
				PublicSuffix:               PublicSuffixNo,
				SubdomainPolicy:            PolicyQuarantine,
				Testing:                    true,
			},
		},
		{
			"v=DMARC1; p=reject; np=none; psd=y; t=n",
			Record{
				NonexistentSubdomainPolicy: PolicyNone,
				Policy:                     PolicyReject,
				PublicSuffix:               PublicSuffixYes,
			},
		},
		{
			"v=DMARC1; p=reject; np=quarantine; psd=u",
			Record{
				NonexistentSubdomainPolicy: PolicyQuarantine,
				Policy:                     PolicyReject,
				PublicSuffix:               PublicSuffixUnknown,
			},
		},
		{
			"v=DMARC1; p=reject; adkim=r; aspf=r; fo=0; pct=0; x=unknown; rua=mailto:a@example.org , mailto:b@example.org",
			Record{
				FailureOptions:     FailureAll,
				Policy:             PolicyReject,
				Percent:            intPtr(0),
				ReportURIAggregate: []string{"mailto:a@example.org", "mailto:b@example.org"},
			},
		},
	} {
		expectRecord(t, test.txt, test.rec)
	}
}

func expectRecord(t *testing.T, txt string, want Record) {
	t.Helper()

	if want.DKIMAlignment == "" {
		want.DKIMAlignment = AlignmentRelaxed
	}
	if want.SPFAlignment == "" {
		want.SPFAlignment = AlignmentRelaxed
	}
	if want.PublicSuffix == "" {
		want.PublicSuffix = PublicSuffixUnknown
	}

	rec, err := Parse(txt)
	if err != nil {
		t.Errorf("Expected no error when parsing %q, got: %v", txt, err)
	} else if !reflect.DeepEqual(rec, &want) {
		t.Errorf("Expected record %q to be\n%+v\n but got\n%+v", txt, &want, rec)
	}
}

// The records of RFC 9989 appendix B.2.
func TestParse_examples(t *testing.T) {
	const (
		feedback   = "mailto:dmarc-feedback@example.com"
		failures   = "mailto:auth-reports@example.com"
		thirdParty = "mailto:auth-reports@thirdparty.example.net"
		tldTest    = "mailto:tld-test@thirdparty.example.net"
	)

	expectRecord(t, "v=DMARC1; p=none; rua=mailto:dmarc-feedback@example.com", Record{
		Policy:             PolicyNone,
		ReportURIAggregate: []string{feedback},
	})
	expectRecord(t, "v=DMARC1; p=none; rua=mailto:dmarc-feedback@example.com; "+
		"ruf=mailto:auth-reports@example.com", Record{
		Policy:             PolicyNone,
		ReportURIAggregate: []string{feedback},
		ReportURIFailure:   []string{failures},
	})
	expectRecord(t, "v=DMARC1; p=none; rua=mailto:dmarc-feedback@example.com; "+
		"ruf=mailto:auth-reports@thirdparty.example.net", Record{
		Policy:             PolicyNone,
		ReportURIAggregate: []string{feedback},
		ReportURIFailure:   []string{thirdParty},
	})
	expectRecord(t, "v=DMARC1; p=quarantine; rua=mailto:dmarc-feedback@example.com,"+
		"mailto:tld-test@thirdparty.example.net; t=y", Record{
		Policy:             PolicyQuarantine,
		ReportURIAggregate: []string{feedback, tldTest},
		Testing:            true,
	})
	expectRecord(t, "v=DMARC1; p=reject; rua=mailto:dmarc-feedback@example.com,"+
		"mailto:tld-test@thirdparty.example.net", Record{
		Policy:             PolicyReject,
		ReportURIAggregate: []string{feedback, tldTest},
	})
}

func TestParse_caseInsensitive(t *testing.T) {
	expectRecord(t, "v=DMARC1; p=Reject", Record{Policy: PolicyReject})
	expectRecord(t, "v=DMARC1; P=reject", Record{Policy: PolicyReject})
	expectRecord(t, "V=DMARC1; P=Reject; SP=NONE; adkim=S; aspf=S; fo=D:S; rf=AFRF", Record{
		DKIMAlignment:   AlignmentStrict,
		SPFAlignment:    AlignmentStrict,
		FailureOptions:  FailureDKIM | FailureSPF,
		Policy:          PolicyReject,
		ReportFormat:    []ReportFormat{ReportFormatAFRF},
		SubdomainPolicy: PolicyNone,
	})
	expectRecord(t, "v=DMARC1; p=none; NP=REJECT; PSD=Y; T=Y", Record{
		NonexistentSubdomainPolicy: PolicyReject,
		Policy:                     PolicyNone,
		PublicSuffix:               PublicSuffixYes,
		Testing:                    true,
	})
	expectRecord(t, "v=DMARC1; p=none; psd=N", Record{Policy: PolicyNone, PublicSuffix: PublicSuffixNo})
}

func TestParse_whitespace(t *testing.T) {
	expectRecord(t, "v = DMARC1 ; p = reject ; fo = 1 : d ; rf = afrf : x", Record{
		FailureOptions: FailureAny | FailureDKIM,
		Policy:         PolicyReject,
		ReportFormat:   []ReportFormat{ReportFormatAFRF},
	})
}

// A mistake in an optional tag must not disable the policy.
func TestParse_syntaxErrors(t *testing.T) {
	for _, tag := range []string{
		"adkim=x", "adkim=", "aspf=strict", "fo=x", "fo=",
		"pct=101", "pct=-1", "pct=50%", "pct=", "rf=iodef", "rf=",
		"ri=0", "ri=-1", "ri=1d", "ri=", "ri=4294967296", "ri=99999999999",
		"rua=", "ruf=,", "garbage", "=garbage", " ",
		"psd=x", "psd=yes", "psd=", "t=x", "t=yes", "t=",
	} {
		expectRecord(t, "v=DMARC1; p=reject; "+tag, Record{Policy: PolicyReject})
	}

	expectRecord(t, "v=DMARC1; p=reject; fo=1:x:d; rf=iodef:afrf; ri=4294967295; rua=,mailto:a@example.org,,", Record{
		FailureOptions:     FailureAny | FailureDKIM,
		Policy:             PolicyReject,
		ReportFormat:       []ReportFormat{ReportFormatAFRF},
		ReportInterval:     4294967295 * time.Second,
		ReportURIAggregate: []string{"mailto:a@example.org"},
	})
}

// A size limit isn't part of the address, and obsolete (RFC 9989 section 4.8).
func TestParse_reportSize(t *testing.T) {
	expectRecord(t, "v=DMARC1; p=none; rua=mailto:a@example.org!10, mailto:b@example.org!2K ,mailto:c@example.org!3m,"+
		"mailto:d@example.org!4g; ruf=mailto:e@example.org!50t", Record{
		Policy: PolicyNone,
		ReportURIAggregate: []string{
			"mailto:a@example.org", "mailto:b@example.org", "mailto:c@example.org", "mailto:d@example.org",
		},
		ReportURIFailure: []string{"mailto:e@example.org"},
	})

	others := []string{"mailto:a!1@example.org", "mailto:b@example.org!", "mailto:c@example.org!m", "mailto:d@example.org!1x"}
	expectRecord(t, "v=DMARC1; p=none; rua="+strings.Join(others, ","), Record{
		Policy:             PolicyNone,
		ReportURIAggregate: others,
	})
}

// If a policy is invalid, the domain owner still gets reports, as if the record
// had only "p=none" (RFC 9989 section 4.10.1).
func TestParse_reportsOnly(t *testing.T) {
	for _, tags := range []string{
		"",
		"sp=reject; np=reject;",
		"p=;",
		"p=foo;",
		"p=foo; sp=reject; np=reject;",
		"p=reject; sp=foo;",
		"p=reject; sp=; np=reject;",
		"p=reject; np=foo;",
		"p=reject; sp=quarantine; np=;",
	} {
		expectRecord(t, "v=DMARC1; "+tags+" rua=mailto:a@example.org", Record{
			Policy:             PolicyNone,
			ReportURIAggregate: []string{"mailto:a@example.org"},
		})
	}

	expectRecord(t, "v=DMARC1; adkim=s; aspf=s; fo=1; psd=y; t=y; rua=foo,https://example.org/dmarc!1m; ruf=mailto:a@example.org",
		Record{
			DKIMAlignment:      AlignmentStrict,
			SPFAlignment:       AlignmentStrict,
			FailureOptions:     FailureAny,
			Policy:             PolicyNone,
			PublicSuffix:       PublicSuffixYes,
			ReportURIAggregate: []string{"foo", "https://example.org/dmarc"},
			ReportURIFailure:   []string{"mailto:a@example.org"},
			Testing:            true,
		})

	for _, tags := range []string{
		"rua=", "rua=a@example.org", "rua=mailto:", "rua=:a@example.org", "rua=mailto:!10m", "rua=https://",
		"rua=%", "rua=//example.org", "ruf=mailto:a@example.org",
	} {
		for _, policies := range []string{"", "p=foo; ", "p=reject; sp=foo; ", "p=reject; np=foo; "} {
			txt := "v=DMARC1; " + policies + tags
			if rec, err := Parse(txt); err == nil {
				t.Errorf("Expected an error when parsing %q, got: %+v", txt, rec)
			}
		}
	}
}

func TestParse_invalid(t *testing.T) {
	for _, txt := range []string{
		"",
		"v=DMARC1",
		"v=DMARC1; p=",
		"v=DMARC1; p=foo",
		"v=DMARC1; p=reject; sp=foo",
		"v=DMARC1; p=reject; sp=",
		"v=DMARC1; p=reject; np=foo",
		"v=DMARC1; p=reject; np=",
		"v=DMARC1; sp=reject; np=reject",
		"v=DMARC2; p=reject",
		"v=dmarc1; p=reject",
		"p=reject",
		"p=reject; v=DMARC1",
		"v=DMARC2; p=reject; rua=mailto:a@example.org",
		"p=reject; v=DMARC1; rua=mailto:a@example.org",
	} {
		if rec, err := Parse(txt); err == nil {
			t.Errorf("Expected an error when parsing %q, got: %+v", txt, rec)
		}
	}
}

func lookupRecords(txts ...string) *LookupOptions {
	return &LookupOptions{
		LookupTXT: func(domain string) ([]string, error) {
			if domain != "_dmarc.example.org" {
				return nil, fmt.Errorf("unexpected domain %q", domain)
			}
			return txts, nil
		},
	}
}

func TestLookup(t *testing.T) {
	const reject = "v=DMARC1; p=reject"

	for _, txts := range [][]string{
		{reject},
		{"v=spf1 -all", "garbage", "v=DMARC2; p=none", "v=DMARC10; p=none", reject},
		{"v = DMARC1; p=reject"},
	} {
		rec, err := LookupWithOptions("example.org", lookupRecords(txts...))
		if err != nil {
			t.Errorf("Expected no error for records %q, got: %v", txts, err)
		} else if rec.Policy != PolicyReject {
			t.Errorf("Expected policy for records %q to be %q, but got %q", txts, PolicyReject, rec.Policy)
		}
	}

	for _, txts := range [][]string{
		{},
		{"v=spf1 -all"},
		{reject, "v=DMARC1; p=none"},
		{"v=DMARC1; p=none", reject},
		{reject, "v=DMARC1; p=foo"},
	} {
		rec, err := LookupWithOptions("example.org", lookupRecords(txts...))
		if err != ErrNoPolicy {
			t.Errorf("Expected no policy for records %q, got: %+v, %v", txts, rec, err)
		}
	}
}

func TestLookup_error(t *testing.T) {
	timeout := &net.DNSError{Err: "i/o timeout", Name: "example.org", IsTimeout: true}
	refused := &net.DNSError{Err: "server misbehaving", Name: "example.org"}
	notFound := &net.DNSError{Err: "no such host", Name: "example.org", IsNotFound: true}

	for _, test := range []struct {
		err            error
		temp, noPolicy bool
	}{
		{timeout, true, false},
		{fmt.Errorf("lookup failed: %w", timeout), true, false},
		{refused, true, false},
		{notFound, false, true},
		{fmt.Errorf("lookup failed: %w", notFound), false, true},
		{errors.New("some other error"), false, false},
	} {
		_, err := LookupWithOptions("example.org", &LookupOptions{
			LookupTXT: func(string) ([]string, error) { return nil, test.err },
		})
		if err == nil || IsTempFail(err) != test.temp || (err == ErrNoPolicy) != test.noPolicy {
			t.Errorf("Expected tempfail = %v and no policy = %v for %#v, got: %v", test.temp, test.noPolicy, test.err, err)
		}
	}
}

// Without a trailing dot, the resolver also tries the suffixes of its search
// list, and reports the outcome of the last one.
func TestLookup_fullyQualified(t *testing.T) {
	defaultResolver := net.DefaultResolver
	defer func() { net.DefaultResolver = defaultResolver }()
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return nil, errors.New("no network in tests")
		},
	}

	for _, domain := range []string{"example.org", "example.org."} {
		_, err := Lookup(domain)
		if err == nil || !strings.Contains(err.Error(), "lookup _dmarc.example.org. ") {
			t.Errorf("Expected a lookup with a fully-qualified domain name, got: %v", err)
		}
	}
}
