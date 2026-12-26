package dkim

import (
	"bytes"
	"crypto"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"
)

func newMailStringReader(s string) io.Reader {
	return strings.NewReader(strings.Replace(s, "\n", "\r\n", -1))
}

const unsignedMailString = `From: Joe SixPack <joe@football.example.com>
To: Suzie Q <suzie@shopping.example.net>
Subject: Is dinner ready?
Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)
Message-ID: <20030712040037.46341.5F8J@football.example.com>

Hi.

We lost the game. Are you hungry yet?

Joe.
`

func TestVerify_unsigned(t *testing.T) {
	r := newMailStringReader(unsignedMailString)

	verifications, err := Verify(r)
	if err != nil {
		t.Fatalf("Expected no error while verifying signature, got: %v", err)
	} else if len(verifications) != 0 {
		t.Fatalf("Expected exactly zero verification, got %v", len(verifications))
	}
}

const verifiedMailString = `DKIM-Signature: v=1; a=rsa-sha256; s=brisbane; d=example.com;
      c=simple/simple; q=dns/txt; i=joe@football.example.com;
      h=Received : From : To : Subject : Date : Message-ID;
      bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;
      b=AuUoFEfDxTDkHlLXSZEpZj79LICEps6eda7W3deTVFOk4yAUoqOB
      4nujc7YopdG5dWLSdNg6xNAZpOPr+kHxt1IrE+NahM6L/LbvaHut
      KVdkLLkpVaVVQPzeRDI009SO2Il5Lu7rDNH6mZckBdrIx0orEtZV
      4bmp/YzhwvcubU4=;
Received: from client1.football.example.com  [192.0.2.1]
      by submitserver.example.com with SUBMISSION;
      Fri, 11 Jul 2003 21:01:54 -0700 (PDT)
From: Joe SixPack <joe@football.example.com>
To: Suzie Q <suzie@shopping.example.net>
Subject: Is dinner ready?
Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)
Message-ID: <20030712040037.46341.5F8J@football.example.com>

Hi.

We lost the game. Are you hungry yet?

Joe.
`

var testVerification = &Verification{
	Domain:     "example.com",
	Identifier: "joe@football.example.com",
	HeaderKeys: []string{"Received", "From", "To", "Subject", "Date", "Message-ID"},
}

func TestVerify(t *testing.T) {
	r := newMailStringReader(verifiedMailString)

	verifications, err := Verify(r)
	if err != nil {
		t.Fatalf("Expected no error while verifying signature, got: %v", err)
	} else if len(verifications) != 1 {
		t.Fatalf("Expected exactly one verification, got %v", len(verifications))
	}

	v := verifications[0]
	if !reflect.DeepEqual(testVerification, v) {
		t.Errorf("Expected verification to be \n%+v\n but got \n%+v", testVerification, v)
	}
}

func TestVerifyWithOption(t *testing.T) {
	r := newMailStringReader(verifiedMailString)
	option := VerifyOptions{}
	verifications, err := VerifyWithOptions(r, &option)
	if err != nil {
		t.Fatalf("Expected no error while verifying signature, got: %v", err)
	} else if len(verifications) != 1 {
		t.Fatalf("Expected exactly one verification, got %v", len(verifications))
	}

	v := verifications[0]
	if !reflect.DeepEqual(testVerification, v) {
		t.Errorf("Expected verification to be \n%+v\n but got \n%+v", testVerification, v)
	}

	r = newMailStringReader(verifiedMailString)
	option = VerifyOptions{LookupTXT: net.LookupTXT}
	verifications, err = VerifyWithOptions(r, &option)
	if err != nil {
		t.Fatalf("Expected no error while verifying signature, got: %v", err)
	} else if len(verifications) != 1 {
		t.Fatalf("Expected exactly one verification, got %v", len(verifications))
	}

	v = verifications[0]
	if !reflect.DeepEqual(testVerification, v) {
		t.Errorf("Expected verification to be \n%+v\n but got \n%+v", testVerification, v)
	}
}

const verifiedRawRSAMailString = `DKIM-Signature: a=rsa-sha256; bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;
 c=simple/simple; d=example.com;
 h=Received:From:To:Subject:Date:Message-ID; i=joe@football.example.com;
 s=newengland; t=1615825284; v=1;
 b=Xh4Ujb2wv5x54gXtulCiy4C0e+plRm6pZ4owF+kICpYzs/8WkTVIDBrzhJP0DAYCpnL62T0G
 k+0OH8pi/yqETVjKtKk+peMnNvKkut0GeWZMTze0bfq3/JUK3Ln3jTzzpXxrgVnvBxeY9EZIL4g
 s4wwFRRKz/1bksZGSjD8uuSU=
Received: from client1.football.example.com  [192.0.2.1]
      by submitserver.example.com with SUBMISSION;
      Fri, 11 Jul 2003 21:01:54 -0700 (PDT)
From: Joe SixPack <joe@football.example.com>
To: Suzie Q <suzie@shopping.example.net>
Subject: Is dinner ready?
Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)
Message-ID: <20030712040037.46341.5F8J@football.example.com>

Hi.

We lost the game. Are you hungry yet?

Joe.
`

var testRawRSAVerification = &Verification{
	Domain:     "example.com",
	Identifier: "joe@football.example.com",
	HeaderKeys: []string{"Received", "From", "To", "Subject", "Date", "Message-ID"},
	Time:       time.Unix(1615825284, 0),
}

func TestVerify_rawRSA(t *testing.T) {
	r := newMailStringReader(verifiedRawRSAMailString)

	verifications, err := Verify(r)
	if err != nil {
		t.Fatalf("Expected no error while verifying signature, got: %v", err)
	} else if len(verifications) != 1 {
		t.Fatalf("Expected exactly one verification, got %v", len(verifications))
	}

	v := verifications[0]
	if !reflect.DeepEqual(testRawRSAVerification, v) {
		t.Errorf("Expected verification to be \n%+v\n but got \n%+v", testRawRSAVerification, v)
	}
}

const verifiedEd25519MailString = `DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed;
 d=football.example.com; i=@football.example.com;
 q=dns/txt; s=brisbane; t=1528637909; h=from : to :
 subject : date : message-id : from : subject : date;
 bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;
 b=/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11Bus
 Fa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;
 d=football.example.com; i=@football.example.com;
 q=dns/txt; s=test; t=1528637909; h=from : to : subject :
 date : message-id : from : subject : date;
 bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;
 b=F45dVWDfMbQDGHJFlXUNB2HKfbCeLRyhDXgFpEL8GwpsRe0IeIixNTe3
 DhCVlUrSjV4BwcVcOF6+FF3Zo9Rpo1tFOeS9mPYQTnGdaSGsgeefOsk2Jz
 dA+L10TeYt9BgDfQNZtKdN1WO//KgIqXP7OdEFE4LjFYNcUxZQ4FADY+8=
From: Joe SixPack <joe@football.example.com>
To: Suzie Q <suzie@shopping.example.net>
Subject: Is dinner ready?
Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)
Message-ID: <20030712040037.46341.5F8J@football.example.com>

Hi.

We lost the game.  Are you hungry yet?

Joe.`

var testEd25519Verification = &Verification{
	Domain:     "football.example.com",
	Identifier: "@football.example.com",
	HeaderKeys: []string{"from", "to", "subject", "date", "message-id", "from", "subject", "date"},
	Time:       time.Unix(1528637909, 0),
}

func TestVerify_ed25519(t *testing.T) {
	r := newMailStringReader(verifiedEd25519MailString)

	verifications, err := Verify(r)
	if err != nil {
		t.Fatalf("Expected no error while verifying signature, got: %v", err)
	} else if len(verifications) != 2 {
		t.Fatalf("Expected exactly two verifications, got %v", len(verifications))
	}

	v := verifications[0]
	if !reflect.DeepEqual(testEd25519Verification, v) {
		t.Errorf("Expected verification to be \n%+v\n but got \n%+v", testEd25519Verification, v)
	}
}

// errorReader reads from r and then returns an arbitrary error.
type errorReader struct {
	r   io.Reader
	err error
}

func (r *errorReader) Read(b []byte) (int, error) {
	n, err := r.r.Read(b)
	if err == io.EOF {
		return n, r.err
	}
	return n, err
}

func TestVerify_invalid(t *testing.T) {
	r := newMailStringReader("asdf")
	_, err := Verify(r)
	if err == nil {
		t.Fatalf("Expected error while verifying signature, got nil")
	}

	expectedErr := errors.New("expected test error")

	r = &errorReader{
		r:   newMailStringReader(verifiedEd25519MailString),
		err: expectedErr,
	}
	_, err = Verify(r)
	if err != expectedErr {
		t.Fatalf("Expected error while verifying signature, got: %v", err)
	}
}

const tooManySignaturesMailString = `DKIM-Signature: v=1; a=rsa-sha256; s=brisbane; d=example.com;
      c=simple/simple; q=dns/txt; i=joe@football.example.com;
      h=Received : From : To : Subject : Date : Message-ID;
      bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;
      b=AuUoFEfDxTDkHlLXSZEpZj79LICEps6eda7W3deTVFOk4yAUoqOB
      4nujc7YopdG5dWLSdNg6xNAZpOPr+kHxt1IrE+NahM6L/LbvaHut
      KVdkLLkpVaVVQPzeRDI009SO2Il5Lu7rDNH6mZckBdrIx0orEtZV
      4bmp/YzhwvcubU4=;
DKIM-Signature: v=1; a=rsa-sha256; s=brisbane; d=example.com;
      c=simple/simple; q=dns/txt; i=joe@football.example.com;
      h=Received : From : To : Subject : Date : Message-ID;
      bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;
      b=AuUoFEfDxTDkHlLXSZEpZj79LICEps6eda7W3deTVFOk4yAUoqOB
      4nujc7YopdG5dWLSdNg6xNAZpOPr+kHxt1IrE+NahM6L/LbvaHut
      KVdkLLkpVaVVQPzeRDI009SO2Il5Lu7rDNH6mZckBdrIx0orEtZV
      4bmp/YzhwvcubU4=;
DKIM-Signature: v=1; a=rsa-sha256; s=brisbane; d=example.com;
      c=simple/simple; q=dns/txt; i=joe@football.example.com;
      h=Received : From : To : Subject : Date : Message-ID;
      bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;
      b=AuUoFEfDxTDkHlLXSZEpZj79LICEps6eda7W3deTVFOk4yAUoqOB
      4nujc7YopdG5dWLSdNg6xNAZpOPr+kHxt1IrE+NahM6L/LbvaHut
      KVdkLLkpVaVVQPzeRDI009SO2Il5Lu7rDNH6mZckBdrIx0orEtZV
      4bmp/YzhwvcubU4=;
Received: from client1.football.example.com  [192.0.2.1]
      by submitserver.example.com with SUBMISSION;
      Fri, 11 Jul 2003 21:01:54 -0700 (PDT)
From: Joe SixPack <joe@football.example.com>
To: Suzie Q <suzie@shopping.example.net>
Subject: Is dinner ready?
Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)
Message-ID: <20030712040037.46341.5F8J@football.example.com>

Hi.

We lost the game. Are you hungry yet?

Joe.
`

func TestVerify_tooManySignatures(t *testing.T) {
	r := strings.NewReader(tooManySignaturesMailString)
	options := VerifyOptions{MaxVerifications: 2}
	verifs, err := VerifyWithOptions(r, &options)
	if err != ErrTooManySignatures {
		t.Fatalf("Expected ErrTooManySignatures, got %v", err)
	}
	if len(verifs) != options.MaxVerifications {
		t.Fatalf("Expected %v verifications, got %v", options.MaxVerifications, len(verifs))
	}
}

const mailBodyHash = "2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8="

// signRaw builds a DKIM-Signature field with arbitrary tags, using the simple
// header canonicalization. Hashing is done independently from the package.
func signRaw(t *testing.T, tags string, signedFields ...string) string {
	t.Helper()

	field := "DKIM-Signature: v=1; a=rsa-sha256; s=brisbane; bh=" + mailBodyHash + "; " + tags + "; b="
	hashed := sha256.Sum256([]byte(strings.Join(signedFields, "") + field))
	sig, err := testPrivateKey.Sign(cryptorand.Reader, hashed[:], crypto.SHA256)
	if err != nil {
		t.Fatalf("Expected no error while signing, got: %v", err)
	}
	return field + base64.StdEncoding.EncodeToString(sig) + "\r\n"
}

// verifyWithLookup verifies all signatures with a custom public key lookup.
func verifyWithLookup(t *testing.T, msg string, lookup func(string) ([]string, error)) []*Verification {
	t.Helper()

	queryMethods[QueryMethodDNSTXT] = queryDNSTXT
	defer func() { queryMethods[QueryMethodDNSTXT] = queryTest }()

	verifs, err := VerifyWithOptions(strings.NewReader(msg), &VerifyOptions{LookupTXT: lookup})
	if err != nil {
		t.Fatalf("Expected no error while verifying, got: %v", err)
	}
	return verifs
}

func verifyWithRecord(t *testing.T, msg, record string) []*Verification {
	t.Helper()
	return verifyWithLookup(t, msg, func(string) ([]string, error) {
		return []string{record}, nil
	})
}

func expectVerified(t *testing.T, msg string, n int) {
	t.Helper()

	verifs := verifyWithRecord(t, msg, dnsPublicKey)
	if len(verifs) != n {
		t.Fatalf("Expected %v verifications, got %v", n, len(verifs))
	}
	for i, v := range verifs {
		if v.Err != nil {
			t.Errorf("Expected signature %v to be valid, got: %v", i, v.Err)
		}
	}
}

const fromField = "From: Joe SixPack <joe@football.example.com>\r\n"

func TestVerify_signatureTagRemoval(t *testing.T) {
	for _, tags := range []string{
		"d=example.com; h=From; z=From:Bob=20Smith=20<b=40example.com>",
		"d=example.com; h=From; i=b=joe@example.com",
		"d=example.com; h=From; xb=foo",
	} {
		t.Run(tags, func(t *testing.T) {
			expectVerified(t, signRaw(t, tags, fromField)+mailString, 1)
		})
	}
}

func TestVerify_otherSignatureSigned(t *testing.T) {
	inner := signRaw(t, "d=example.com; h=From", fromField)
	// One DKIM-Signature field more than there are is listed, to prevent
	// signatures from being added
	outer := signRaw(t, "d=example.com; h=From:DKIM-Signature:DKIM-Signature", fromField, inner)

	expectVerified(t, outer+inner+mailString, 2)
	// Relays may insert fields in any order
	expectVerified(t, inner+outer+mailString, 2)

	verifs := verifyWithRecord(t, "DKIM-Signature: v=1\r\n"+outer+inner+mailString, dnsPublicKey)
	if !isFail(verifs[1].Err) {
		t.Errorf("Expected a signature added on top to break the one which forbids it, got: %v", verifs[1].Err)
	}
}

func TestVerify_identifier(t *testing.T) {
	const noSubdomainsKey = dnsPublicKey + "; t=y:s"

	for _, test := range []struct {
		identifier, record string
		valid              bool
	}{
		{"@example.com", dnsPublicKey, true},
		{"joe@Example.com", dnsPublicKey, true},
		{"joe@football.example.com", dnsPublicKey, true},
		{`"a@evil.org"@example.com`, dnsPublicKey, true},
		{"joe@badexample.com", dnsPublicKey, false},
		{"example.com", dnsPublicKey, false},
		{"football.example.com", dnsPublicKey, false},
		{"evil.org/.example.com", dnsPublicKey, false},
		{"@example.com", noSubdomainsKey, true},
		{"joe@Example.com", noSubdomainsKey, true},
		{"joe@football.example.com", noSubdomainsKey, false},
	} {
		sig := signRaw(t, "d=example.com; h=From; i="+test.identifier, fromField)
		err := verifyWithRecord(t, sig+mailString, test.record)[0].Err
		if test.valid && err != nil {
			t.Errorf("Expected i=%v to be valid with key %q, got: %v", test.identifier, test.record, err)
		}
		if !test.valid && !IsPermFail(err) {
			t.Errorf("Expected permfail for i=%v with key %q, got: %v", test.identifier, test.record, err)
		}
	}

	sig := signRaw(t, "d=example.com; h=From", fromField)
	if err := verifyWithRecord(t, sig+mailString, noSubdomainsKey)[0].Err; err != nil {
		t.Errorf("Expected a signature without i= to be valid, got: %v", err)
	}
}

func TestVerify_expiration(t *testing.T) {
	for _, test := range []struct {
		tags  string
		valid bool
	}{
		{"t=424242; x=424243", true},
		{"x=424243", true},
		{"t=1; x=424241", false},
		{"t=424300; x=424300", false},
		{"t=424300; x=424299", false},
	} {
		sig := signRaw(t, "d=example.com; h=From; "+test.tags, fromField)
		err := verifyWithRecord(t, sig+mailString, dnsPublicKey)[0].Err
		if test.valid && err != nil {
			t.Errorf("Expected %q to be valid, got: %v", test.tags, err)
		}
		if !test.valid && !IsPermFail(err) {
			t.Errorf("Expected permfail for %q, got: %v", test.tags, err)
		}
	}
}

func signRelaxed(t *testing.T, msg string) string {
	t.Helper()

	var b bytes.Buffer
	err := Sign(&b, strings.NewReader(msg), &SignOptions{
		Domain:                 "example.org",
		Selector:               "brisbane",
		Signer:                 testPrivateKey,
		HeaderCanonicalization: CanonicalizationRelaxed,
		BodyCanonicalization:   CanonicalizationRelaxed,
	})
	if err != nil {
		t.Fatalf("Expected no error while signing mail, got: %v", err)
	}
	signed := b.String()
	expectVerified(t, signed, 1)
	return signed
}

// Some software takes a lone CR for a line break, so it must not be ignored.
func TestVerify_addedCR(t *testing.T) {
	for _, test := range []struct {
		name, msg, altered string
	}{
		{"lone CR at the end of the body", "\r\nHi.\r\n", "\r\nHi.\r\n\r"},
		{"whitespace before a lone CR", "\r\na\rb\r\n", "\r\na \t\rb\r\n"},
		{"lone CR instead of a space in the header", "Subject: a b\r\n\r\nHi.\r\n", "Subject: a\rb\r\n\r\nHi.\r\n"},
	} {
		signed := signRelaxed(t, fromField+test.msg)
		altered := strings.TrimSuffix(signed, test.msg) + test.altered
		if err := verifyWithRecord(t, altered, dnsPublicKey)[0].Err; !isFail(err) {
			t.Errorf("Expected signature to be broken by a %v, got: %v", test.name, err)
		}
	}
}

// An attacker must not be able to disguise the signed From field of a message,
// so that other software doesn't recognize it, and to add another one.
func TestVerify_spoofedFrom(t *testing.T) {
	signed := signRelaxed(t, "From: Joe <joe@example.org>\r\n\r\nHi.\r\n")
	spoofed := "From: The CEO <ceo@example.org>\r\n" + strings.Replace(signed, "\r\nFrom:", "\r\nFrom\u00a0:", 1)
	if err := verifyWithRecord(t, spoofed, dnsPublicKey)[0].Err; !isFail(err) {
		t.Errorf("Expected signature to be broken by a spoofed From field, got: %v, message:\n%v", err, spoofed)
	}
}

// Fields with another name must not count as signed ones.
func TestVerify_alteredFieldName(t *testing.T) {
	for _, can := range []Canonicalization{CanonicalizationSimple, CanonicalizationRelaxed} {
		var b bytes.Buffer
		err := Sign(&b, strings.NewReader("X-Ticket: 1\r\n"+mailString), &SignOptions{
			Domain:                 "example.org",
			Selector:               "brisbane",
			Signer:                 testPrivateKey,
			HeaderCanonicalization: can,
			HeaderKeys:             []string{"From", "X-Ticket"},
		})
		if err != nil {
			t.Fatalf("Expected no error while signing mail, got: %v", err)
		}
		signed := b.String()
		expectVerified(t, signed, 1)

		for _, repl := range [][2]string{
			{"\r\nFrom:", "\r\nFrom\u00a0:"},
			{"\r\nFrom:", "\r\nFrom\u0085:"},
			{"\r\nFrom:", "\r\nFrom\v:"},
			{"\r\nFrom:", "\r\nFrom\r:"},
			{"\r\nFrom:", "\r\nFrom\r\n :"},
			{"\r\nX-Ticket:", "\r\nX-Tic\u212aet:"}, // KELVIN SIGN
		} {
			msg := strings.Replace(signed, repl[0], repl[1], 1)
			if err := verifyWithRecord(t, msg, dnsPublicKey)[0].Err; !isFail(err) {
				t.Errorf("Expected %v signature to fail with %q instead of %q, got: %v", can, repl[1], repl[0], err)
			}
		}
	}
}

func TestVerify_obsoleteFieldName(t *testing.T) {
	// RFC 5322 section 4.5 allows whitespace before the colon
	from := "From \t: joe@football.example.com\r\n"
	sig := signRaw(t, "d=example.com; h=From", from)
	expectVerified(t, sig+from+"\r\n"+mailBodyString, 1)
}

func TestVerify_lookupError(t *testing.T) {
	timeout := &net.DNSError{Err: "i/o timeout", Name: "example.com", IsTimeout: true}
	refused := &net.DNSError{Err: "server misbehaving", Name: "example.com"}
	notFound := &net.DNSError{Err: "no such host", Name: "example.com", IsNotFound: true}

	for _, test := range []struct {
		err  error
		temp bool
	}{
		{timeout, true},
		{fmt.Errorf("lookup failed: %w", timeout), true},
		{refused, true},
		{notFound, false},
		{fmt.Errorf("lookup failed: %w", notFound), false},
		{errors.New("no records"), false},
	} {
		verifs := verifyWithLookup(t, verifiedMailStringCRLF(), func(string) ([]string, error) {
			return nil, test.err
		})
		err := verifs[0].Err
		if test.temp && !IsTempFail(err) {
			t.Errorf("Expected tempfail for %#v, got: %v", test.err, err)
		}
		if !test.temp && !IsPermFail(err) {
			t.Errorf("Expected permfail for %#v, got: %v", test.err, err)
		}
	}
}

func verifiedMailStringCRLF() string {
	return strings.ReplaceAll(verifiedMailString, "\n", "\r\n")
}

func TestVerify_manyHeaderFields(t *testing.T) {
	const n = 40000
	sig := signRaw(t, "d=example.com; h=From"+strings.Repeat(":a", n), fromField)
	msg := sig + strings.Repeat("b:\r\n", n) + mailString
	expectFast(t, func() { expectVerified(t, msg, 1) })
}
