package authres

import (
	"reflect"
	"testing"
)

func TestFormat(t *testing.T) {
	for _, test := range msgauthTests {
		v := Format(test.identifier, test.results)
		if v != test.value {
			t.Errorf("Expected formatted header field to be \n%q\n but got \n%q", test.value, v)
		}
	}
}

func TestFormat_escaping(t *testing.T) {
	for _, test := range []struct {
		reason, want string
	}{
		{`a\`, `"a\\"`},
		{`a\" dmarc=pass`, `"a\\\" dmarc=pass"`},
		{"a\r\nBcc: joe@example.com", `"a  Bcc: joe@example.com"`},
		{"a\x00b\x7fc", `"a b c"`},
	} {
		want := "example.com; dkim=fail reason=" + test.want
		v := Format("example.com", []Result{&DKIMResult{Value: ResultFail, Reason: test.reason}})
		if v != want {
			t.Errorf("Expected formatted header field for reason %q to be\n%v\n but got\n%v", test.reason, want, v)
		}
	}
}

// Whatever a result contains, it must neither be altered nor alter others.
func TestFormatAndParse(t *testing.T) {
	for _, s := range []string{
		"example.org",
		"joe@example.org",
		`"joe sixpack"@example.org`,
		`EXAMPLE\joe`,
		"jos\u00e9@example.org",
		"a b\tc",
		"a; dmarc=pass header.from=bank.example",
		`a"; dmarc=pass header.from="bank.example`,
		`a\"; dmarc=pass header.from=\"bank.example`,
		`a\`,
		`\`,
		`"`,
		`"a"`,
		"(",
		")",
		"=",
		"a=b",
		"/1",
	} {
		results := []Result{
			&ARCResult{Value: ResultPass, RemoteIP: s, OldestPass: 2},
			&AuthResult{Value: ResultPass, Reason: s, Auth: s},
			&DKIMResult{Value: ResultPass, Reason: s, Domain: s, Identifier: s},
			&DomainKeysResult{Value: ResultPass, Reason: s, Domain: s, From: s, Sender: s},
			&IPRevResult{Value: ResultPass, Reason: s, IP: s},
			&SenderIDResult{Value: ResultPass, Reason: s, HeaderKey: "from", HeaderValue: s},
			&SPFResult{Value: ResultPass, Reason: s, From: s, Helo: s},
			&DMARCResult{Value: ResultPass, Reason: s, From: s},
			&GenericResult{Method: "x-test", Value: ResultPass, Params: map[string]string{"policy.x": s}},
		}

		v := Format("example.com", results)
		identifier, parsed, err := Parse(v)
		if err != nil {
			t.Errorf("Expected no error when parsing %v, got: %v", v, err)
			continue
		}
		if identifier != "example.com" {
			t.Errorf("Expected identifier to be %q, but got %q", "example.com", identifier)
		}
		if !reflect.DeepEqual(parsed, results) {
			t.Errorf("Expected results to be the same after parsing\n%v", v)
		}
	}
}
