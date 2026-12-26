package dkim

import (
	"bytes"
	"crypto"
	cryptorand "crypto/rand"
	"crypto/rsa"
	"fmt"
	"io"
	"math/rand"
	"strings"
	"testing"
)

const mailHeaderString = "From: Joe SixPack <joe@football.example.com>\r\n" +
	"To: Suzie Q <suzie@shopping.example.net>\r\n" +
	"Subject: Is dinner ready?\r\n" +
	"Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)\r\n" +
	"Message-ID: <20030712040037.46341.5F8J@football.example.com>\r\n"

const mailBodyString = "Hi.\r\n" +
	"\r\n" +
	"We lost the game. Are you hungry yet?\r\n" +
	"\r\n" +
	"Joe."

const mailString = mailHeaderString + "\r\n" + mailBodyString

const signedMailString = "DKIM-Signature: a=rsa-sha256; bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;" + "\r\n" +
	" " + "c=simple/simple; d=example.org; h=From:To:Subject:Date:Message-ID;" + "\r\n" +
	" " + "s=brisbane; t=424242; v=1;" + "\r\n" +
	" " + "b=MobyyDTeHhMhNJCEI6ATNK63ZQ7deSXK9umyzAvYwFqE6oGGvlQBQwqr1aC11hWpktjMLP1/" + "\r\n" +
	" " + "m0PBi9v7cRLKMXXBIv2O0B1mIWdZPqd9jveRJqKzCb7SpqH2u5kK6i2vZI639ENTQzRQdxSAGXc" + "\r\n" +
	" " + "PcPYjrgkqj7xklnrNBs0aIUA=" + "\r\n" +
	mailHeaderString +
	"\r\n" +
	mailBodyString

func init() {
	randReader = rand.New(rand.NewSource(42))
}

func TestSign(t *testing.T) {
	r := strings.NewReader(mailString)
	options := &SignOptions{
		Domain:   "example.org",
		Selector: "brisbane",
		Signer:   testPrivateKey,
	}

	var b bytes.Buffer
	if err := Sign(&b, r, options); err != nil {
		t.Fatal("Expected no error while signing mail, got:", err)
	}

	if s := b.String(); s != signedMailString {
		t.Errorf("Expected signed message to be \n%v\n but got \n%v", signedMailString, s)
	}
}

func TestSignAndVerify(t *testing.T) {
	r := strings.NewReader(mailString)
	options := &SignOptions{
		Domain:   "example.org",
		Selector: "brisbane",
		Signer:   testPrivateKey,
	}

	var b bytes.Buffer
	if err := Sign(&b, r, options); err != nil {
		t.Fatal("Expected no error while signing mail, got:", err)
	}

	verifications, err := Verify(&b)
	if err != nil {
		t.Fatalf("Expected no error while verifying signature, got: %v", err)
	}
	if len(verifications) != 1 {
		t.Error("Expected exactly one verification")
	} else {
		v := verifications[0]
		if err := v.Err; err != nil {
			t.Errorf("Expected no error when verifying signature, got: %v", err)
		}
		if v.Domain != options.Domain {
			t.Errorf("Expected domain to be %q but got %q", options.Domain, v.Domain)
		}
	}
}

func TestSignAndVerify_relaxed(t *testing.T) {
	r := strings.NewReader(mailString)
	options := &SignOptions{
		Domain:                 "example.org",
		Selector:               "brisbane",
		Signer:                 testPrivateKey,
		HeaderCanonicalization: "relaxed",
		BodyCanonicalization:   "relaxed",
	}

	var b bytes.Buffer
	if err := Sign(&b, r, options); err != nil {
		t.Fatal("Expected no error while signing mail, got:", err)
	}

	verifications, err := Verify(&b)
	if err != nil {
		t.Fatalf("Expected no error while verifying signature, got: %v", err)
	}
	if len(verifications) != 1 {
		t.Error("Expected exactly one verification")
	}
}

func TestSign_invalidOptions(t *testing.T) {
	r := strings.NewReader(mailString)
	var b bytes.Buffer

	if err := Sign(&b, r, nil); err == nil {
		t.Error("Expected an error when signing a message without options")
	}

	options := &SignOptions{}
	if err := Sign(&b, r, options); err == nil {
		t.Error("Expected an error when signing a message without domain")
	}
	options.Domain = "example.org"

	if err := Sign(&b, r, options); err == nil {
		t.Error("Expected an error when signing a message without selector")
	}
	options.Selector = "brisbane"

	if err := Sign(&b, r, options); err == nil {
		t.Error("Expected an error when signing a message without signer")
	}
	options.Signer = testPrivateKey

	options.HeaderCanonicalization = "pasta"
	if err := Sign(&b, r, options); err == nil {
		t.Error("Expected an error when signing a message with an invalid header canonicalization")
	}
	options.HeaderCanonicalization = ""

	options.BodyCanonicalization = "potatoe"
	if err := Sign(&b, r, options); err == nil {
		t.Error("Expected an error when signing a message with an invalid body canonicalization")
	}
	options.BodyCanonicalization = ""

	options.BodyCanonicalization = "potatoe"
	if err := Sign(&b, r, options); err == nil {
		t.Error("Expected an error when signing a message with an invalid body canonicalization")
	}
	options.BodyCanonicalization = ""

	options.Hash = ^crypto.Hash(0)
	if err := Sign(&b, r, options); err == nil {
		t.Error("Expected an error when signing a message with an invalid hash algorithm")
	}
	options.Hash = 0

	options.HeaderKeys = []string{"To"}
	if err := Sign(&b, r, options); err == nil {
		t.Error("Expected an error when signing a message without the From header")
	}
	options.HeaderKeys = nil
}

func TestSign_invalidTagValues(t *testing.T) {
	for _, test := range []struct {
		name  string
		alter func(options *SignOptions)
	}{
		{"line break in domain", func(o *SignOptions) { o.Domain = "example.org\r\nBcc: joe@example.com" }},
		{"semicolon in domain", func(o *SignOptions) { o.Domain = "example.org; x=1" }},
		{"line break in selector", func(o *SignOptions) { o.Selector = "brisbane;\r\nBcc: joe@example.com" }},
		{"lone line feed in selector", func(o *SignOptions) { o.Selector = "brisbane\n" }},
		{"semicolon in selector", func(o *SignOptions) { o.Selector = "brisbane; x=1" }},
		{"line break in identifier", func(o *SignOptions) { o.Identifier = "a\r\nBcc: joe@example.org" }},
		{"semicolon in identifier", func(o *SignOptions) { o.Identifier = "a;x=1@example.org" }},
		{"identifier without domain", func(o *SignOptions) { o.Identifier = "example.org" }},
		{"identifier of another domain", func(o *SignOptions) { o.Identifier = "joe@example.com" }},
		{"identifier of a similar domain", func(o *SignOptions) { o.Identifier = "joe@badexample.org" }},
		{"line break in header key", func(o *SignOptions) { o.HeaderKeys = []string{"From", "To\r\nBcc: joe@example.com"} }},
		{"semicolon in header key", func(o *SignOptions) { o.HeaderKeys = []string{"From", "To;"} }},
		{"space in header key", func(o *SignOptions) { o.HeaderKeys = []string{"From", " To"} }},
		{"colon in header key", func(o *SignOptions) { o.HeaderKeys = []string{"From", "To:"} }},
		{"empty header key", func(o *SignOptions) { o.HeaderKeys = []string{"From", ""} }},
		{"line break in query method", func(o *SignOptions) { o.QueryMethods = []QueryMethod{"dns/txt\r\nBcc: joe@example.com"} }},
	} {
		options := &SignOptions{Domain: "example.org", Selector: "brisbane", Signer: testPrivateKey}
		test.alter(options)

		var b bytes.Buffer
		if err := Sign(&b, strings.NewReader(mailString), options); err == nil {
			t.Errorf("%v: expected an error, got message:\n%v", test.name, b.String())
		}
	}
}

func TestSign_validTagValues(t *testing.T) {
	for _, test := range []struct {
		name  string
		alter func(options *SignOptions)
	}{
		{"identifier", func(o *SignOptions) { o.Identifier = "joe@example.org" }},
		{"identifier without local part", func(o *SignOptions) { o.Identifier = "@Example.org" }},
		{"identifier in subdomain", func(o *SignOptions) { o.Identifier = "joe@football.example.org" }},
		{"internationalized identifier", func(o *SignOptions) { o.Identifier = "jos\u00e9@example.org" }},
		{"internationalized domain", func(o *SignOptions) { o.Domain = "b\u00fccher.example"; o.Selector = "\u00e9t\u00e9" }},
		{"no query methods", func(o *SignOptions) { o.QueryMethods = []QueryMethod{} }},
		{"query method", func(o *SignOptions) { o.QueryMethods = []QueryMethod{QueryMethodDNSTXT} }},
		{"missing header field", func(o *SignOptions) { o.HeaderKeys = []string{"From", "from", "X-Missing"} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			options := &SignOptions{Domain: "example.org", Selector: "brisbane", Signer: testPrivateKey}
			test.alter(options)

			var b bytes.Buffer
			if err := Sign(&b, strings.NewReader(mailString), options); err != nil {
				t.Fatalf("Expected no error while signing mail, got: %v", err)
			}
			expectVerified(t, b.String(), 1)
		})
	}
}

// By default all header fields are signed, including fields which can't be
// listed in the signature.
func TestSignAndVerify_unusualHeader(t *testing.T) {
	for _, header := range []string{
		"From joe@example.org Fri Jul 11 21:00:37 2003\r\n" + mailHeaderString,
		"X-A;B: c\r\n" + mailHeaderString,
		mailHeaderString + "garbage\r\n",
		mailHeaderString + "X-Folded\r\n : c\r\n",
		mailHeaderString + "Two Words: c\r\n",
		mailHeaderString + "Subject\u00a0: c\r\n",
		mailHeaderString + ": c\r\n",
		"Subject: no From field\r\n",
		signRaw(t, "d=example.com; h=From", fromField) + mailHeaderString,
	} {
		for _, can := range []Canonicalization{CanonicalizationSimple, CanonicalizationRelaxed} {
			var b bytes.Buffer
			err := Sign(&b, strings.NewReader(header+"\r\n"+mailBodyString), &SignOptions{
				Domain:                 "example.org",
				Selector:               "brisbane",
				Signer:                 testPrivateKey,
				HeaderCanonicalization: can,
			})
			if err != nil {
				t.Errorf("Expected no error while signing header %q, got: %v", header, err)
				continue
			}
			if err := verifyWithRecord(t, b.String(), dnsPublicKey)[0].Err; err != nil {
				t.Errorf("Expected a valid %v signature for header %q, got: %v", can, header, err)
			}
		}
	}
}

func TestSignAndVerify_longHeaderKeyList(t *testing.T) {
	var header strings.Builder
	for i := range 200 {
		fmt.Fprintf(&header, "X-Header-%v: value\r\n", i)
	}

	for _, can := range []Canonicalization{CanonicalizationSimple, CanonicalizationRelaxed} {
		var b bytes.Buffer
		err := Sign(&b, strings.NewReader(header.String()+mailString), &SignOptions{
			Domain:                 "example.org",
			Selector:               "brisbane",
			Signer:                 testPrivateKey,
			HeaderCanonicalization: can,
		})
		if err != nil {
			t.Fatalf("Expected no error while signing mail, got: %v", err)
		}
		for line := range strings.SplitSeq(b.String(), "\r\n") {
			if len(line) > 998 {
				t.Errorf("Expected lines of at most 998 octets, got %v: %.60q...", len(line), line)
			}
		}
		expectVerified(t, b.String(), 1)
	}
}

// expectOptionsCopied changes the options before the message is written.
func expectOptionsCopied(t *testing.T, change func(options *SignOptions)) {
	t.Helper()

	options := &SignOptions{
		Domain:       "example.org",
		Selector:     "brisbane",
		Identifier:   "@example.org",
		Signer:       testPrivateKey,
		HeaderKeys:   []string{"From", "To"},
		QueryMethods: []QueryMethod{QueryMethodDNSTXT},
	}
	s, err := NewSigner(options)
	if err != nil {
		t.Fatalf("Expected no error while creating signer, got: %v", err)
	}

	change(options)

	if _, err := io.WriteString(s, mailString); err != nil {
		t.Fatalf("Expected no error while writing mail, got: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Expected no error while closing signer, got: %v", err)
	}

	sig := s.Signature()
	for _, tag := range []string{" d=example.org;", " h=From:To;", " i=@example.org;", " q=dns/txt;", " s=brisbane;"} {
		if !strings.Contains(sig, tag) {
			t.Errorf("Expected signature to contain %q, got:\n%v", tag, sig)
		}
	}
}

func TestNewSigner_optionsChanged(t *testing.T) {
	expectOptionsCopied(t, func(options *SignOptions) {
		options.Domain = "example.com"
		options.Selector = "sydney"
		options.Identifier = "@example.com"
		options.HeaderKeys[1] = "Bcc"
		options.QueryMethods[0] = "carrier/pigeon"
	})
}

func TestNewSigner_optionsCleared(t *testing.T) {
	expectOptionsCopied(t, func(options *SignOptions) {
		*options = SignOptions{}
	})
}

func TestNewSigner_shortRSAKey(t *testing.T) {
	// See https://pkg.go.dev/crypto/rsa#hdr-Minimum_key_size
	t.Setenv("GODEBUG", "rsa1024min=0")

	key, err := rsa.GenerateKey(cryptorand.Reader, 1020)
	if err != nil {
		t.Fatalf("Expected no error while generating RSA key, got: %v", err)
	}
	s, err := NewSigner(&SignOptions{Domain: "example.org", Selector: "brisbane", Signer: key})
	if err == nil {
		s.Close()
		t.Errorf("Expected an error for a %v-bit RSA key", key.N.BitLen())
	}
}
