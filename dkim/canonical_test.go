package dkim

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

var simpleCanonicalizerBodyTests = []struct {
	original  []string
	canonical string
}{
	{
		[]string{""},
		"\r\n",
	},
	{
		[]string{"\r\n"},
		"\r\n",
	},
	{
		[]string{"\r\n\r\n\r\n"},
		"\r\n",
	},
	{
		[]string{"Hey\r\n\r\n"},
		"Hey\r\n",
	},
	{
		[]string{"Hey\r\nHow r u?\r\n\r\n\r\n"},
		"Hey\r\nHow r u?\r\n",
	},
	{
		[]string{"Hey\r\n\r\nHow r u?"},
		"Hey\r\n\r\nHow r u?\r\n",
	},
	{
		[]string{"What about\nLF endings?\n\n"},
		"What about\r\nLF endings?\r\n",
	},
	{
		[]string{"\r\n", "\r", "\n"},
		"\r\n",
	},
	{
		[]string{"\r\n", "\r"},
		"\r\n\r\r\n",
	},
	{
		[]string{"\r\n", "\r", "\n", "hey\n", "\n"},
		"\r\n\r\nhey\r\n",
	},
	{
		[]string{"Hey \ryou \r\r\n\r"},
		"Hey \ryou \r\r\n\r\r\n",
	},
}

func TestSimpleCanonicalizer_CanonicalBody(t *testing.T) {
	c := new(simpleCanonicalizer)

	var b bytes.Buffer
	for _, test := range simpleCanonicalizerBodyTests {
		b.Reset()

		wc := c.CanonicalizeBody(&b)
		for _, chunk := range test.original {
			if _, err := wc.Write([]byte(chunk)); err != nil {
				t.Fatalf("Expected no error while writing to simple body canonicalizer, got: %v", err)
			}
		}

		if err := wc.Close(); err != nil {
			t.Errorf("Expected no error while closing simple body canonicalizer, got: %v", err)
		} else if s := b.String(); s != test.canonical {
			t.Errorf("Expected canonical body for %q to be %q, but got %q", test.original, test.canonical, s)
		}
	}
}

var relaxedCanonicalizerHeaderTests = []struct {
	original  string
	canonical string
}{
	{
		"SubjeCT: Your Name\r\n",
		"subject:Your Name\r\n",
	},
	{
		"Subject \t:\t Your Name\t \r\n",
		"subject:Your Name\r\n",
	},
	{
		"Subject \t:\t Kimi \t \r\n No \t\r\n Na Wa\r\n",
		"subject:Kimi No Na Wa\r\n",
	},
	{
		"Subject \t:\t Ki \tmi \t \r\n No \t\r\n Na Wa\r\n",
		"subject:Ki mi No Na Wa\r\n",
	},
	// Unicode character "kelvin sign" has an ASCII "k" lower-case conversion
	{
		"D\u212AIM-Signature: foo\r\n",
		"d\u212Aim-signature:foo\r\n",
	},
	// Unicode character "no-break space" must not be trimmed
	{
		"Subject\u00a0: foo\r\n",
		"subject\u00a0:foo\r\n",
	},
	{
		"Subject: Your\rName \r \r\n",
		"subject:Your\rName \r\r\n",
	},
}

func TestRelaxedCanonicalizer_CanonicalizeHeader(t *testing.T) {
	c := new(relaxedCanonicalizer)

	for _, test := range relaxedCanonicalizerHeaderTests {
		if s := c.CanonicalizeHeader(test.original); s != test.canonical {
			t.Errorf("Expected relaxed canonical header to be %q but got %q", test.canonical, s)
		}
	}
}

var relaxedCanonicalizerBodyTests = []struct {
	original  string
	canonical string
}{
	{
		"",
		"",
	},
	{
		"\r\n",
		"",
	},
	{
		"\r\n\r\n\r\n",
		"",
	},
	{
		"Hey\r\n\r\n",
		"Hey\r\n",
	},
	{
		"Hey\r\nHow r u?\r\n\r\n\r\n",
		"Hey\r\nHow r u?\r\n",
	},
	{
		"Hey\r\n\r\nHow r u?",
		"Hey\r\n\r\nHow r u?\r\n",
	},
	{
		"Hey \t you!",
		"Hey you!\r\n",
	},
	{
		"Hey \t \r\nyou!",
		"Hey\r\nyou!\r\n",
	},
	{
		"Hey\r\n \t you!\r\n",
		"Hey\r\n you!\r\n",
	},
	{
		"Hey\r\n \t \r\n \r\n",
		"Hey\r\n",
	},
	{
		"Hey \t\ryou\r \t\r\n",
		"Hey \ryou\r\r\n",
	},
	{
		"Hey\r\r\n\r\n \r",
		"Hey\r\r\n\r\n \r\r\n",
	},
	{
		"Hey \t \nyou!\n \n",
		"Hey\r\nyou!\r\n",
	},
}

func TestRelaxedCanonicalizer_CanonicalBody(t *testing.T) {
	c := new(relaxedCanonicalizer)

	var b bytes.Buffer
	for _, test := range relaxedCanonicalizerBodyTests {
		b.Reset()

		wc := c.CanonicalizeBody(&b)
		if _, err := wc.Write([]byte(test.original)); err != nil {
			t.Errorf("Expected no error while writing to relaxed body canonicalizer, got: %v", err)
		} else if err := wc.Close(); err != nil {
			t.Errorf("Expected no error while closing relaxed body canonicalizer, got: %v", err)
		} else if s := b.String(); s != test.canonical {
			t.Errorf("Expected canonical body for %q to be %q, but got %q", test.original, test.canonical, s)
		}
	}
}

func TestRelaxedCanonicalizer_CanonicalBody_splitCRLF(t *testing.T) {
	want := "line 1\r\nline 2\r\n"
	writes := [][]byte{
		[]byte("line 1\r"),
		[]byte("\nline 2"),
	}

	var b bytes.Buffer
	wc := new(relaxedCanonicalizer).CanonicalizeBody(&b)
	for _, b := range writes {
		if _, err := wc.Write(b); err != nil {
			t.Errorf("Expected no error while writing to relaxed body canonicalizer, got: %v", err)
		}
	}
	if err := wc.Close(); err != nil {
		t.Errorf("Expected no error while closing relaxed body canonicalizer, got: %v", err)
	} else if s := b.String(); s != want {
		t.Errorf("Expected canonical body to be %q, but got %q", want, s)
	}
}

func TestCanonicalizeBody_byteByByte(t *testing.T) {
	canonicalize := func(can Canonicalization, r io.Reader) string {
		var b bytes.Buffer
		wc := canonicalizers[can].CanonicalizeBody(&b)
		if _, err := io.Copy(struct{ io.Writer }{wc}, r); err != nil {
			t.Fatalf("Expected no error while writing to body canonicalizer, got: %v", err)
		}
		if err := wc.Close(); err != nil {
			t.Fatalf("Expected no error while closing body canonicalizer, got: %v", err)
		}
		return b.String()
	}

	for _, test := range relaxedCanonicalizerBodyTests {
		for can := range canonicalizers {
			want := canonicalize(can, strings.NewReader(test.original))
			got := canonicalize(can, iotest.OneByteReader(strings.NewReader(test.original)))
			if got != want {
				t.Errorf("Expected %v canonical body for %q to be %q when written byte by byte, but got %q", can, test.original, want, got)
			}
		}
	}
}

// expectFast fails if f takes much longer than it does in linear time. These
// inputs take milliseconds in linear time, and more than 10s in quadratic time.
func expectFast(t *testing.T, f func()) {
	t.Helper()

	start := time.Now()
	f()
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("Expected linear time, took %v", d)
	}
}

func TestCanonicalizeBody_manyEmptyLines(t *testing.T) {
	chunk := []byte(strings.Repeat("\r\n", 2048))
	for name, can := range canonicalizers {
		t.Run(string(name), func(t *testing.T) {
			expectFast(t, func() {
				wc := can.CanonicalizeBody(io.Discard)
				for range 2000 {
					wc.Write(chunk)
				}
				wc.Close()
			})
		})
	}
}
