package dmarc

import (
	"net"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// testDNS contains the DMARC records of domains, separated by newlines if there
// are several, and keeps the names which are looked up.
type testDNS struct {
	records  map[string]string
	existing []string // domains which exist
	failing  string   // name for which lookups fail
	lookups  []string
}

func (dns *testDNS) options() *LookupOptions {
	return &LookupOptions{
		LookupTXT: func(name string) ([]string, error) {
			dns.lookups = append(dns.lookups, name)
			if name == dns.failing {
				return nil, &net.DNSError{Err: "server misbehaving", Name: name}
			}
			records, ok := dns.records[strings.TrimPrefix(name, "_dmarc.")]
			if !ok {
				return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
			}
			return strings.Split(records, "\n"), nil
		},
		DomainExists: func(name string) (bool, error) {
			dns.lookups = append(dns.lookups, name)
			if name == dns.failing {
				return false, &net.DNSError{Err: "server misbehaving", Name: name}
			}
			return slices.Contains(dns.existing, name), nil
		},
	}
}

const (
	noneRecord   = "v=DMARC1; p=none"
	rejectRecord = "v=DMARC1; p=reject"
	orgRecord    = "v=DMARC1; p=quarantine; psd=n"
	psdRecord    = "v=DMARC1; p=reject; psd=y"
)

// walkTests contains DMARC records, and what the domains below have to find.
var walkTests = []struct {
	name    string
	records map[string]string
	domains []walkTest
}{
	{
		name: "RFC 9989 section 4.10.2, first example",
		records: map[string]string{
			"mail.example.com": rejectRecord,
			"example.com":      noneRecord,
		},
		domains: []walkTest{
			{"a.mail.example.com", "example.com", "example.com"},
			{"mail.example.com", "example.com", "mail.example.com"},
			{"example.com", "example.com", "example.com"},
			{"com", "com", ""},
		},
	},
	{
		name:    "RFC 9989 section 4.10.2, second example",
		records: map[string]string{"mail.example.com": orgRecord},
		domains: []walkTest{
			{"a.mail.example.com", "mail.example.com", "mail.example.com"},
			{"mail.example.com", "mail.example.com", "mail.example.com"},
			{"example.com", "example.com", ""},
		},
	},
	{
		name:    "RFC 9989 section 4.10.2, last example",
		records: map[string]string{"com": psdRecord},
		domains: []walkTest{
			{"a.mail.example.com", "example.com", "com"},
			{"mail.example.com", "example.com", "com"},
			{"example.com", "example.com", "com"},
			{"com", "com", "com"},
		},
	},
	{
		name:    "RFC 9989 section 4.10.2, public suffix with two labels",
		records: map[string]string{"example.com": psdRecord},
		domains: []walkTest{
			{"mail.example.com", "mail.example.com", "example.com"},
			{"a.mail.example.com", "mail.example.com", "example.com"},
		},
	},
	{
		name: "RFC 9989 appendices B.4.1 and B.4.2",
		records: map[string]string{
			"signing.example.com": rejectRecord,
			"example.com":         noneRecord,
		},
		domains: []walkTest{
			{"example.com", "example.com", "example.com"},
			{"signing.example.com", "example.com", "signing.example.com"},
			{"a.b.c.d.e.f.g.h.i.j.k.example.com", "example.com", "example.com"},
		},
	},
	{
		name: "RFC 9989 appendix B.4.3",
		records: map[string]string{
			"giant.bank.example": noneRecord,
			"bank.example":       psdRecord,
		},
		domains: []walkTest{
			{"giant.bank.example", "giant.bank.example", "giant.bank.example"},
			{"mail.giant.bank.example", "giant.bank.example", "giant.bank.example"},
			{"mail.mega.bank.example", "mega.bank.example", "bank.example"},
			{"mega.bank.example", "mega.bank.example", "bank.example"},
			{"bank.example", "bank.example", "bank.example"},
			{"example", "example", ""},
		},
	},
	{
		name: "RFC 9989 section 5.1.8, record which is never discovered",
		records: map[string]string{
			"b.c.d.e.f.g.example.com": orgRecord,
			"example.com":             noneRecord,
		},
		domains: []walkTest{
			{"mail.a.b.c.d.e.f.g.example.com", "example.com", "example.com"},
			{"b.c.d.e.f.g.example.com", "b.c.d.e.f.g.example.com", "b.c.d.e.f.g.example.com"},
		},
	},
	{
		name: "record of a long domain",
		records: map[string]string{
			"mail.a.b.c.d.e.f.g.example.com": rejectRecord,
			"example.com":                    noneRecord,
		},
		domains: []walkTest{
			{"mail.a.b.c.d.e.f.g.example.com", "example.com", "mail.a.b.c.d.e.f.g.example.com"},
		},
	},
	{
		name:    "no records",
		records: nil,
		domains: []walkTest{
			{"a.mail.example.com", "a.mail.example.com", ""},
			{"example.com", "example.com", ""},
			{"com", "com", ""},
		},
	},
	{
		name: "nothing above psd=n counts",
		records: map[string]string{
			"mail.example.com": orgRecord,
			"example.com":      rejectRecord,
			"com":              psdRecord,
		},
		domains: []walkTest{
			{"a.mail.example.com", "mail.example.com", "mail.example.com"},
			{"mail.example.com", "mail.example.com", "mail.example.com"},
			{"example.com", "example.com", "example.com"},
			{"www.example.com", "example.com", "example.com"},
		},
	},
	{
		name: "nothing above psd=y counts",
		records: map[string]string{
			"example.co.uk": noneRecord,
			"co.uk":         psdRecord,
			"uk":            orgRecord,
		},
		domains: []walkTest{
			{"mail.example.co.uk", "example.co.uk", "example.co.uk"},
			{"mail.example.org.uk", "uk", "uk"},
			{"co.uk", "co.uk", "co.uk"},
		},
	},
	{
		name: "public suffix below another one",
		records: map[string]string{
			"example.co.uk": noneRecord,
			"co.uk":         psdRecord,
			"uk":            psdRecord,
		},
		domains: []walkTest{
			{"mail.example.co.uk", "example.co.uk", "example.co.uk"},
			{"example.uk", "example.uk", "uk"},
			{"mail.example.uk", "example.uk", "uk"},
		},
	},
	{
		// Only the author, organizational and public suffix domains count
		name: "record between the domain and its organizational domain",
		records: map[string]string{
			"b.example.com": noneRecord,
			"com":           psdRecord,
		},
		domains: []walkTest{
			{"a.b.example.com", "example.com", "com"},
			{"b.example.com", "example.com", "b.example.com"},
		},
	},
	{
		name:    "record of a top-level domain which isn't a public suffix",
		records: map[string]string{"example": noneRecord},
		domains: []walkTest{
			{"a.b.example", "example", "example"},
			{"example", "example", "example"},
		},
	},
	{
		name: "several records at one domain are discarded",
		records: map[string]string{
			"mail.example.com": noneRecord + "\n" + orgRecord,
			"example.com":      rejectRecord,
			"com":              psdRecord + "\n" + psdRecord,
		},
		domains: []walkTest{
			{"a.mail.example.com", "example.com", "example.com"},
			{"mail.example.com", "example.com", "example.com"},
			{"example.org.com", "example.org.com", ""},
		},
	},
	{
		name: "several records of the organizational domain",
		records: map[string]string{
			"example.com": noneRecord + "\n" + noneRecord,
			"com":         psdRecord,
		},
		domains: []walkTest{
			{"mail.example.com", "example.com", "com"},
			{"example.com", "example.com", "com"},
		},
	},
	{
		name: "other TXT records",
		records: map[string]string{
			"mail.example.com": "v=DMARC2; p=none; psd=n\nv=dmarc1; p=none; psd=n\np=none; v=DMARC1; psd=n",
			"example.com":      "v=spf1 -all\n" + rejectRecord + "\nv=DMARC10; psd=y",
			"com":              "",
		},
		domains: []walkTest{
			{"a.mail.example.com", "example.com", "example.com"},
			{"mail.example.com", "example.com", "example.com"},
			{"com", "com", ""},
		},
	},
	{
		name: "values of the psd tag",
		records: map[string]string{
			"example.a": noneRecord + "; psd=n",
			"a":         noneRecord,
			"example.b": noneRecord + "; psd=u",
			"b":         noneRecord,
			"example.c": noneRecord + "; psd=x",
			"c":         noneRecord,
			"example.d": noneRecord + "; PSD = N",
			"d":         noneRecord,
			"example.e": noneRecord + "; psd=Y",
			"e":         noneRecord,
		},
		domains: []walkTest{
			{"mail.example.a", "example.a", "example.a"},
			{"mail.example.b", "b", "b"},
			{"mail.example.c", "c", "c"},
			{"mail.example.d", "example.d", "example.d"},
			{"mail.example.e", "mail.example.e", "example.e"},
		},
	},
	{
		name: "organizational domain which is skipped by the walk",
		records: map[string]string{
			"org.1.2.3.4.5.6.example": noneRecord,
			"dup.1.2.3.4.5.6.example": noneRecord + "\n" + noneRecord,
			"1.2.3.4.5.6.example":     psdRecord,
		},
		domains: []walkTest{
			{"org.1.2.3.4.5.6.example", "org.1.2.3.4.5.6.example", "org.1.2.3.4.5.6.example"},
			{"a.org.1.2.3.4.5.6.example", "org.1.2.3.4.5.6.example", "org.1.2.3.4.5.6.example"},
			{"a.b.org.1.2.3.4.5.6.example", "org.1.2.3.4.5.6.example", "org.1.2.3.4.5.6.example"},
			{"a.dup.1.2.3.4.5.6.example", "dup.1.2.3.4.5.6.example", "1.2.3.4.5.6.example"},
			{"a.other.1.2.3.4.5.6.example", "other.1.2.3.4.5.6.example", "1.2.3.4.5.6.example"},
			{"other.1.2.3.4.5.6.example", "other.1.2.3.4.5.6.example", "1.2.3.4.5.6.example"},
		},
	},
	{
		name: "invalid records still tell where the organization is",
		records: map[string]string{
			"mail.example.org": "v=DMARC1; p=foo; psd=n",
			"example.org":      noneRecord,
			"example":          "v=DMARC1; psd=y",
		},
		domains: []walkTest{
			{"a.mail.example.org", "mail.example.org", invalidRecord},
			{"mail.example.org", "mail.example.org", invalidRecord},
			{"www.example.org", "example.org", "example.org"},
			{"mail.test.example", "test.example", invalidRecord},
		},
	},
}

type walkTest struct {
	domain         string
	organizational string
	policyDomain   string // empty if there's none
}

// invalidRecord is the policy domain if its record can't be used.
const invalidRecord = "invalid"

func TestDiscover(t *testing.T) {
	for _, tests := range walkTests {
		t.Run(tests.name, func(t *testing.T) {
			for _, test := range tests.domains {
				dns := testDNS{records: tests.records}
				expectPolicyDomain(t, &dns, test.domain, test.policyDomain)
			}
		})
	}
}

func expectPolicyDomain(t *testing.T, dns *testDNS, domain, want string) {
	t.Helper()

	discovery, err := Discover(domain, dns.options())
	switch {
	case want == "":
		if err != ErrNoPolicy {
			t.Errorf("Expected no policy for %q, got: %+v, %v", domain, discovery, err)
		}
	case want == invalidRecord:
		if err == nil || err == ErrNoPolicy || IsTempFail(err) {
			t.Errorf("Expected an invalid record for %q, got: %+v, %v", domain, discovery, err)
		}
	case err != nil:
		t.Errorf("Expected no error for %q, got: %v", domain, err)
	case discovery.Domain != want:
		t.Errorf("Expected the record for %q to be from %q, but got %q", domain, want, discovery.Domain)
	case !strings.Contains(dns.records[want], string("p="+discovery.Record.Policy)):
		t.Errorf("Expected the record for %q to be %q, but got %+v", domain, dns.records[want], discovery.Record)
	}
}

func TestOrganizationalDomain(t *testing.T) {
	for _, tests := range walkTests {
		t.Run(tests.name, func(t *testing.T) {
			for _, test := range tests.domains {
				dns := testDNS{records: tests.records}
				orgDomain, err := OrganizationalDomain(test.domain, dns.options())
				if err != nil {
					t.Errorf("Expected no error for %q, got: %v", test.domain, err)
				} else if orgDomain != test.organizational {
					t.Errorf("Expected the organizational domain of %q to be %q, but got %q",
						test.domain, test.organizational, orgDomain)
				}
			}
		})
	}
}

// The names which are looked up, in this order. The first is the domain itself.
func TestTreeWalk(t *testing.T) {
	for _, test := range []struct {
		name    string
		records map[string]string
		lookups []string
	}{
		{
			name: "RFC 9989 section 4.10",
			lookups: []string{
				"a.b.c.d.e.f.g.h.i.j.mail.example.com", "g.h.i.j.mail.example.com", "h.i.j.mail.example.com",
				"i.j.mail.example.com", "j.mail.example.com", "mail.example.com", "example.com", "com",
			},
		},
		{
			name: "RFC 9989 section 5.1.8",
			records: map[string]string{
				"b.c.d.e.f.g.example.com": orgRecord,
				"example.com":             noneRecord,
			},
			lookups: []string{
				"mail.a.b.c.d.e.f.g.example.com", "c.d.e.f.g.example.com", "d.e.f.g.example.com",
				"e.f.g.example.com", "f.g.example.com", "g.example.com", "example.com", "com",
			},
		},
		{
			name: "RFC 9989 appendix B.4.2",
			records: map[string]string{
				"signing.example.com": rejectRecord,
				"example.com":         noneRecord,
			},
			lookups: []string{
				"a.b.c.d.e.f.g.h.i.j.k.example.com", "g.h.i.j.k.example.com", "h.i.j.k.example.com",
				"i.j.k.example.com", "j.k.example.com", "k.example.com", "example.com", "com",
			},
		},
		{
			name:    "seven labels",
			lookups: []string{"a.b.c.d.e.f.g", "b.c.d.e.f.g", "c.d.e.f.g", "d.e.f.g", "e.f.g", "f.g", "g"},
		},
		{
			name: "eight labels",
			lookups: []string{
				"a.b.c.d.e.f.g.h", "b.c.d.e.f.g.h", "c.d.e.f.g.h", "d.e.f.g.h", "e.f.g.h", "f.g.h", "g.h", "h",
			},
		},
		{
			name: "nine labels",
			lookups: []string{
				"a.b.c.d.e.f.g.h.i", "c.d.e.f.g.h.i", "d.e.f.g.h.i", "e.f.g.h.i", "f.g.h.i", "g.h.i", "h.i", "i",
			},
		},
		{
			name:    "one label",
			lookups: []string{"com"},
		},
		{
			name:    "stop at psd=n",
			records: map[string]string{"mail.example.com": orgRecord, "example.com": noneRecord},
			lookups: []string{"a.b.mail.example.com", "b.mail.example.com", "mail.example.com"},
		},
		{
			name:    "stop at psd=y",
			records: map[string]string{"bank.example": psdRecord},
			lookups: []string{"mail.mega.bank.example", "mega.bank.example", "bank.example"},
		},
		{
			name:    "don't stop at psd=u",
			records: map[string]string{"mail.example.com": noneRecord + "; psd=u"},
			lookups: []string{"a.mail.example.com", "mail.example.com", "example.com", "com"},
		},
		{
			name:    "don't stop at a domain with several records",
			records: map[string]string{"mail.example.com": orgRecord + "\n" + orgRecord},
			lookups: []string{"a.mail.example.com", "mail.example.com", "example.com", "com"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			domain := test.lookups[0]
			want := make([]string, len(test.lookups))
			for i, name := range test.lookups {
				want[i] = "_dmarc." + name
			}

			dns := testDNS{records: test.records}
			if _, err := OrganizationalDomain(domain, dns.options()); err != nil {
				t.Errorf("Expected no error for the organizational domain, got: %v", err)
			}
			if !slices.Equal(dns.lookups, want) {
				t.Errorf("Expected lookups for the organizational domain:\n%q\n but got\n%q", want, dns.lookups)
			}

			dns.lookups = nil
			if _, err := Discover(domain, dns.options()); err != nil && err != ErrNoPolicy {
				t.Errorf("Expected no error for the policy, got: %v", err)
			}
			if !slices.Equal(dns.lookups, want) {
				t.Errorf("Expected lookups for the policy:\n%q\n but got\n%q", want, dns.lookups)
			}
		})
	}
}

// Domains don't need a tree walk for their policy if they have a record.
func TestDiscover_ownRecord(t *testing.T) {
	for _, record := range []string{noneRecord, orgRecord, psdRecord, "v=DMARC1; p=none; sp=reject; np=reject", "v=DMARC1; p=foo"} {
		dns := testDNS{records: map[string]string{"mail.example.com": record, "example.com": rejectRecord}}
		if _, err := Discover("mail.example.com", dns.options()); err != nil && record != "v=DMARC1; p=foo" {
			t.Errorf("Expected no error for record %q, got: %v", record, err)
		}
		if want := []string{"_dmarc.mail.example.com"}; !slices.Equal(dns.lookups, want) {
			t.Errorf("Expected lookups %q for record %q, but got %q", want, record, dns.lookups)
		}
	}
}

// The walk skips some parents of long domains, but a public suffix domain must
// not take the place of an organizational domain with a record.
func TestDiscover_skippedOrganizationalDomain(t *testing.T) {
	const orgDomain, publicSuffix = "org.1.2.3.4.5.6.example", "1.2.3.4.5.6.example"

	dns := testDNS{records: map[string]string{orgDomain: noneRecord, publicSuffix: psdRecord}}
	expectPolicyDomain(t, &dns, "a."+orgDomain, orgDomain)
	want := []string{"_dmarc.a." + orgDomain, "_dmarc." + publicSuffix, "_dmarc." + orgDomain}
	if !slices.Equal(dns.lookups, want) {
		t.Errorf("Expected lookups %q, but got %q", want, dns.lookups)
	}

	// It's the domain itself, so its record was already looked up
	dns = testDNS{records: map[string]string{publicSuffix: psdRecord}}
	expectPolicyDomain(t, &dns, orgDomain, publicSuffix)
	want = []string{"_dmarc." + orgDomain, "_dmarc." + publicSuffix}
	if !slices.Equal(dns.lookups, want) {
		t.Errorf("Expected lookups %q, but got %q", want, dns.lookups)
	}

	dns = testDNS{records: map[string]string{publicSuffix: psdRecord}, failing: "_dmarc." + orgDomain}
	if _, err := Discover("a."+orgDomain, dns.options()); !IsTempFail(err) {
		t.Errorf("Expected a temporary error, got: %v", err)
	}
}

func TestDiscover_policy(t *testing.T) {
	const none, quarantine, reject = PolicyNone, PolicyQuarantine, PolicyReject

	for _, test := range []struct {
		tags string
		// Policies for the domain itself, a subdomain, and one which doesn't exist
		domain, subdomain, nonexistent Policy
	}{
		{"p=none", none, none, none},
		{"p=quarantine", quarantine, quarantine, quarantine},
		{"p=reject", reject, reject, reject},

		{"p=none; sp=reject", none, reject, reject},
		{"p=quarantine; sp=none", quarantine, none, none},
		{"p=reject; sp=quarantine", reject, quarantine, quarantine},

		{"p=none; np=reject", none, none, reject},
		{"p=quarantine; np=none", quarantine, quarantine, none},
		{"p=reject; np=quarantine", reject, reject, quarantine},

		{"p=none; sp=quarantine; np=reject", none, quarantine, reject},
		{"p=quarantine; sp=reject; np=none", quarantine, reject, none},
		{"p=reject; sp=none; np=quarantine", reject, none, quarantine},
		{"p=none; sp=reject; np=none", none, reject, none},
		{"p=reject; sp=none; np=none", reject, none, none},

		{"p=none; t=y", none, none, none},
		{"p=quarantine; t=y", none, none, none},
		{"p=reject; t=y", quarantine, quarantine, quarantine},
		{"p=none; sp=quarantine; np=reject; t=y", none, none, quarantine},
		{"p=reject; sp=none; np=quarantine; t=y", quarantine, none, none},
		{"p=quarantine; sp=reject; np=none; t=y", none, quarantine, none},
		{"p=reject; t=n", reject, reject, reject},
		{"p=reject; t=x", reject, reject, reject},

		// Removed by RFC 9989
		{"p=reject; pct=0", reject, reject, reject},
		{"p=quarantine; sp=reject; pct=50", quarantine, reject, reject},

		// Treated like "p=none"
		{"sp=reject; np=reject; rua=mailto:a@example.com", none, none, none},
		{"p=foo; sp=reject; np=reject; rua=mailto:a@example.com", none, none, none},
		{"p=reject; sp=foo; np=reject; rua=mailto:a@example.com", none, none, none},
		{"p=reject; sp=reject; np=foo; rua=mailto:a@example.com", none, none, none},
	} {
		// The rules are the same for organizational and for public suffix domains
		for _, psd := range []string{"", "; psd=n", "; psd=y"} {
			txt := "v=DMARC1; " + test.tags + psd
			dns := testDNS{records: map[string]string{"example.com": txt}, existing: []string{"mail.example.com"}}
			for domain, want := range map[string]Policy{
				"example.com":        test.domain,
				"mail.example.com":   test.subdomain,
				"foo.example.com":    test.nonexistent,
				"a.mail.example.com": test.nonexistent,
			} {
				discovery, err := Discover(domain, dns.options())
				if err != nil {
					t.Errorf("Expected no error for %q and record %q, got: %v", domain, txt, err)
				} else if discovery.Policy != want {
					t.Errorf("Expected policy of %q for %q and record %q, but got %q", want, domain, txt, discovery.Policy)
				}
			}
		}
	}
}

// The result has the published tags. The policy which applies can be another.
func TestDiscover_record(t *testing.T) {
	const txt = "v=DMARC1; p=reject; sp=quarantine; np=none; adkim=s; t=y; pct=50; rua=mailto:a@example.com"

	dns := testDNS{records: map[string]string{"example.com": txt}, existing: []string{"mail.example.com"}}
	discovery, err := Discover("mail.example.com", dns.options())
	if err != nil {
		t.Fatalf("Expected no error, got: %v", err)
	}
	want := Discovery{
		Domain: "example.com",
		Record: Record{
			DKIMAlignment:              AlignmentStrict,
			SPFAlignment:               AlignmentRelaxed,
			NonexistentSubdomainPolicy: PolicyNone,
			Policy:                     PolicyReject,
			Percent:                    intPtr(50),
			PublicSuffix:               PublicSuffixUnknown,
			ReportURIAggregate:         []string{"mailto:a@example.com"},
			SubdomainPolicy:            PolicyQuarantine,
			Testing:                    true,
		},
		Policy: PolicyNone,
	}
	if !reflect.DeepEqual(discovery, want) {
		t.Errorf("Expected\n%+v\n but got\n%+v", want, discovery)
	}
}

// It only matters whether a domain exists if this changes its policy.
func TestDiscover_existence(t *testing.T) {
	for _, test := range []struct {
		tags     string
		lookedUp bool
	}{
		{"p=reject", false},
		{"p=none; sp=reject", false},
		{"p=reject; np=reject", false},
		{"p=none; sp=reject; np=reject", false},
		{"p=none; np=reject", true},
		{"p=reject; sp=none; np=reject", true},
	} {
		dns := testDNS{records: map[string]string{"example.com": "v=DMARC1; psd=n; " + test.tags}}
		if _, err := Discover("mail.example.com", dns.options()); err != nil {
			t.Errorf("Expected no error for tags %q, got: %v", test.tags, err)
		}
		want := []string{"_dmarc.mail.example.com", "_dmarc.example.com"}
		if test.lookedUp {
			want = append(want, "mail.example.com")
		}
		if !slices.Equal(dns.lookups, want) {
			t.Errorf("Expected lookups for tags %q to be %q, but got %q", test.tags, want, dns.lookups)
		}
	}
}

// Without all answers, the result could be wrong: for example, a record which
// wasn't found could have ended the walk.
func TestDiscover_failedLookup(t *testing.T) {
	const domain = "a.b.c.d.e.f.example.com"

	records := map[string]string{"c.d.e.f.example.com": noneRecord, "example.com": "v=DMARC1; p=none; np=reject"}
	for name := domain; name != ""; name = parentDomain(name) {
		dns := testDNS{records: records, failing: "_dmarc." + name}
		if discovery, err := Discover(domain, dns.options()); !IsTempFail(err) {
			t.Errorf("Expected a temporary error if the lookup for %q fails, got: %+v, %v", name, discovery, err)
		}
		if orgDomain, err := OrganizationalDomain(domain, dns.options()); !IsTempFail(err) || orgDomain != "" {
			t.Errorf("Expected a temporary error if the lookup for %q fails, got: %q, %v", name, orgDomain, err)
		}
	}

	dns := testDNS{records: records, failing: domain}
	if discovery, err := Discover(domain, dns.options()); !IsTempFail(err) {
		t.Errorf("Expected a temporary error if it's unknown whether the domain exists, got: %+v, %v", discovery, err)
	}

	// These names aren't looked up
	dns = testDNS{records: map[string]string{"mail.example.com": orgRecord}, failing: "_dmarc.example.com"}
	expectPolicyDomain(t, &dns, "mail.example.com", "mail.example.com")
	expectPolicyDomain(t, &dns, "a.mail.example.com", "mail.example.com")
}

func TestDiscover_normalization(t *testing.T) {
	records := map[string]string{"example.com": "v=DMARC1; p=none; np=reject"}

	for _, domain := range []string{"mail.example.com", "mail.example.com.", "MAIL.Example.COM", "Mail.EXAMPLE.com."} {
		dns := testDNS{records: records, existing: []string{"mail.example.com"}}
		discovery, err := Discover(domain, dns.options())
		if err != nil {
			t.Errorf("Expected no error for %q, got: %v", domain, err)
		} else if discovery.Domain != "example.com" || discovery.Policy != PolicyNone {
			t.Errorf("Expected policy %q of example.com for %q, but got: %+v", PolicyNone, domain, discovery)
		}
		if orgDomain, err := OrganizationalDomain(domain, dns.options()); err != nil || orgDomain != "example.com" {
			t.Errorf("Expected organizational domain example.com for %q, got: %q, %v", domain, orgDomain, err)
		}
	}
	for _, domain := range []string{"example.com.", "EXAMPLE.com"} {
		dns := testDNS{records: records}
		expectPolicyDomain(t, &dns, domain, "example.com")
	}

	// These letters have an ASCII letter as lower case, but it's not the same
	// domain
	for _, domain := range []string{"\u0130nfo.com", "ban\u212a.com"} {
		dns := testDNS{records: map[string]string{"info.com": noneRecord, "bank.com": noneRecord}}
		expectPolicyDomain(t, &dns, domain, "")
		if orgDomain, err := OrganizationalDomain(domain, dns.options()); err != nil || orgDomain != domain {
			t.Errorf("Expected organizational domain %q, got: %q, %v", domain, orgDomain, err)
		}
	}
}
