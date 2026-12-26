package authres

import (
	"reflect"
	"testing"
)

var parseTests = []msgauthTest{
	{
		value:      "",
		identifier: "",
		results:    nil,
	},
	{
		value:      "example.com 1; none",
		identifier: "example.com",
		results:    nil,
	},
	{
		value: "example.com; \r\n" +
			" \t spf=pass smtp.mailfrom=example.net",
		identifier: "example.com",
		results: []Result{
			&SPFResult{Value: ResultPass, From: "example.net"},
		},
	},
	{
		value: "example.com;" +
			" auth=pass (cram-md5) smtp.auth=sender@example.com;",
		identifier: "example.com",
		results: []Result{
			&AuthResult{Value: ResultPass, Auth: "sender@example.com"},
		},
	},
	// Text in quoted strings and comments isn't a result
	{
		value: "example.com;" +
			` dkim=fail reason="bad; dkim=pass header.d=bank.example" header.d=evil.example`,
		identifier: "example.com",
		results: []Result{
			&DKIMResult{Value: ResultFail, Reason: "bad; dkim=pass header.d=bank.example", Domain: "evil.example"},
		},
	},
	{
		value: "example.com;" +
			` spf=fail (domain of "a; dkim=pass header.d=bank.example (nested \) ; spf=pass) x) smtp.mailfrom=evil.example`,
		identifier: "example.com",
		results: []Result{
			&SPFResult{Value: ResultFail, From: "evil.example"},
		},
	},
	{
		value: "example.com;" +
			` auth=fail smtp.auth="a; auth=pass smtp.auth=joe"@example.com`,
		identifier: "example.com",
		results: []Result{
			&AuthResult{Value: ResultFail, Auth: `"a; auth=pass smtp.auth=joe"@example.com`},
		},
	},
	{
		value: "example.com;" +
			` dkim=fail reason="a \"quoted\" \\ and` + "\r\n\t" + `folded reason" header.d="example.org"`,
		identifier: "example.com",
		results: []Result{
			&DKIMResult{Value: ResultFail, Reason: "a \"quoted\" \\ and\tfolded reason", Domain: "example.org"},
		},
	},
	// Whitespace and comments are allowed almost everywhere
	{
		value:      `(a) "example.com" (b) 1 (c); None (d)`,
		identifier: "example.com",
		results:    nil,
	},
	{
		value: "example.com;dkim = (a) pass(b)header.d = example.org(c);" +
			"dmarc=pass(p=REJECT) header.from=example.org",
		identifier: "example.com",
		results: []Result{
			&DKIMResult{Value: ResultPass, Domain: "example.org"},
			&DMARCResult{Value: ResultPass, From: "example.org"},
		},
	},
	{
		value: "example.com;" +
			" spf=none smtp.mailfrom= smtp.helo=example.org;" +
			" dkim=pass garbage header.b=Ab/Cd+== header.i=@example.org",
		identifier: "example.com",
		results: []Result{
			&SPFResult{Value: ResultNone, Helo: "example.org"},
			&DKIMResult{Value: ResultPass, Identifier: "@example.org"},
		},
	},
	// Only version 1 of methods is known
	{
		value: "example.com;" +
			" dkim/1=pass header.d=example.org;" +
			" dkim/2=pass header.d=example.org",
		identifier: "example.com",
		results: []Result{
			&DKIMResult{Value: ResultPass, Domain: "example.org"},
			&GenericResult{Method: "dkim/2", Value: ResultPass, Params: map[string]string{"header.d": "example.org"}},
		},
	},
}

func TestParse(t *testing.T) {
	for _, test := range append(msgauthTests, parseTests...) {
		identifier, results, err := Parse(test.value)
		if err != nil {
			t.Errorf("Expected no error when parsing header, got: %v", err)
		} else if test.identifier != identifier {
			t.Errorf("Expected identifier to be %q, but got %q", test.identifier, identifier)
		} else if len(test.results) != len(results) {
			t.Errorf("Expected number of results to be %v, but got %v", len(test.results), len(results))
		} else {
			for i := 0; i < len(results); i++ {
				if !reflect.DeepEqual(test.results[i], results[i]) {
					t.Errorf("Expected result to be \n%v\n but got \n%v", test.results[i], results[i])
				}
			}
		}
	}
}

func TestParseAndFormat_authReason(t *testing.T) {
	r := &AuthResult{
		Value:  ResultPass,
		Reason: "user verified",
		Auth:   "joe",
	}
	_, params := r.format()
	if params["reason"] != r.Reason {
		t.Errorf("Expected formatted params to contain reason %q, got: %v", r.Reason, params)
	}
}

func TestParse_invalid(t *testing.T) {
	for _, v := range []string{
		"example.com 2; none",
		"example.com 1 2; none",
		"example.com; dkim",
		"example.com; =pass",
		"example.com; /1=pass",
		"example.com; /1/1=pass",
		`"example.com; dkim=pass`,
		"example.com (a; dkim=pass",
		`example.com; dkim=pass reason="a; spf=pass`,
		`example.com; dkim=pass reason="a\"`,
		"example.com; dkim=pass (a; spf=pass",
		"example.com; dkim=pass (a (b); spf=pass",
		`example.com; dkim=pass (a\)`,
		"example.com; dkim= (a",
	} {
		if identifier, results, err := Parse(v); err == nil {
			t.Errorf("Expected an error when parsing %q, got: %q %v", v, identifier, results)
		}
	}
}

func TestParse_senderIDSeveralHeaders(t *testing.T) {
	want := &SenderIDResult{Value: ResultPass, HeaderKey: "from", HeaderValue: "example.org"}
	for range 100 {
		_, results, err := Parse("example.com; sender-id=pass header.sender=example.net header.from=example.org")
		if err != nil {
			t.Fatalf("Expected no error when parsing header, got: %v", err)
		}
		if !reflect.DeepEqual(results, []Result{want}) {
			t.Fatalf("Expected result to always be %v, but got %v", want, results[0])
		}
	}
}
