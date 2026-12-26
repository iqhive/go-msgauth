package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"net/textproto"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/emersion/go-milter"
)

const testIdentity = "mx.example.com"

// listener accepts connections which can be lost while the milter writes.
type listener struct {
	net.Listener
	lost atomic.Bool
}

func (l *listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return conn{c, &l.lost}, nil
}

type conn struct {
	net.Conn
	lost *atomic.Bool
}

func (c conn) Write(b []byte) (int, error) {
	if c.lost.Load() {
		return 0, net.ErrClosed
	}
	return c.Conn.Write(b)
}

// mta sends messages to a milter like Postfix does.
type mta struct {
	t    *testing.T
	ln   *listener
	sess *milter.ClientSession
}

func newMTA(t *testing.T) *mta {
	t.Helper()

	identity = testIdentity
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to listen: %v", err)
	}
	ln := &listener{Listener: l}
	s := milter.Server{
		NewMilter: func() milter.Milter { return new(session) },
		Actions:   milter.OptAddHeader | milter.OptChangeHeader,
		Protocol:  milter.OptNoConnect | milter.OptNoHelo | milter.OptNoRcptTo,
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Serve(ln)
	}()
	t.Cleanup(func() {
		ln.Close()
		<-done
	})

	client := milter.NewClientWithOptions("tcp", ln.Addr().String(), milter.ClientOptions{
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		ActionMask:   milter.OptAddHeader | milter.OptChangeHeader,
	})
	sess, err := client.Session()
	if err != nil {
		t.Fatalf("Failed to connect to milter: %v", err)
	}
	t.Cleanup(func() { sess.Close() })
	return &mta{t, ln, sess}
}

// startMessage sends the MAIL FROM command, which every message starts with.
func (m *mta) startMessage() {
	m.t.Helper()

	act, err := m.sess.Mail("joe@example.org", nil)
	if err != nil {
		m.t.Fatalf("Failed to send MAIL FROM: %v", err)
	}
	if act.Code != milter.ActContinue {
		m.t.Fatalf("Expected milter to accept the sender, got: %c", act.Code)
	}
}

// sendHeader sends the start of a message, with the header fields as they are
// in the message.
func (m *mta) sendHeader(fields []string) {
	m.t.Helper()

	m.startMessage()
	for _, field := range fields {
		k, v, _ := strings.Cut(field, ":")
		// One space is stripped, but not a tab, and nothing is sent in its
		// absence
		v = strings.TrimPrefix(v, " ")
		act, err := m.sess.HeaderField(k, strings.ReplaceAll(v, "\r\n", "\n"))
		if err != nil {
			m.t.Fatalf("Failed to send field %q: %v", field, err)
		}
		if act.Code != milter.ActContinue {
			m.t.Fatalf("Expected milter to accept field %q, got: %c", field, act.Code)
		}
	}
	if _, err := m.sess.HeaderEnd(); err != nil {
		m.t.Fatalf("Failed to send end of header: %v", err)
	}
}

// send sends a message, and returns the header with the changes requested by
// the milter.
func (m *mta) send(fields ...string) []string {
	m.t.Helper()

	m.sendHeader(fields)
	if _, err := m.sess.BodyChunk([]byte(testBody)); err != nil {
		m.t.Fatalf("Failed to send body: %v", err)
	}
	mods, act, err := m.sess.End()
	if err != nil {
		m.t.Fatalf("Failed to send end of message: %v", err)
	}
	if act.Code != milter.ActAccept {
		m.t.Fatalf("Expected message to be accepted, got: %c", act.Code)
	}

	fields = slices.Clone(fields)
	for _, mod := range mods {
		switch mod.Code {
		case milter.ActInsertHeader:
			v := strings.ReplaceAll(mod.HeaderValue, "\n", "\r\n")
			fields = slices.Insert(fields, int(mod.HeaderIndex), mod.HeaderName+": "+v)
		case milter.ActChangeHeader:
			fields = m.deleteField(fields, int(mod.HeaderIndex), mod)
		default:
			m.t.Fatalf("Unexpected modification: %c", mod.Code)
		}
	}
	return fields
}

func (m *mta) deleteField(fields []string, index int, mod milter.ModifyAction) []string {
	m.t.Helper()

	if mod.HeaderValue != "" {
		m.t.Fatalf("Expected fields to be deleted only, got value %q", mod.HeaderValue)
	}
	// "Sendmail 8 compatibility" according to Postfix
	index = max(index, 1)
	for i, field := range fields {
		k, _, _ := strings.Cut(field, ":")
		if !strings.EqualFold(k, mod.HeaderName) {
			continue
		}
		index--
		if index == 0 {
			return slices.Delete(fields, i, i+1)
		}
	}
	return fields // nothing to delete
}

const testBody = "Hi.\r\n"

const (
	testFrom   = "From: Joe <joe@example.org>"
	resultNone = "Authentication-Results: mx.example.com; dkim=none "
)

func expectHeader(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("Expected header to be\n%v\n but got\n%v", strings.Join(want, "\n"), strings.Join(got, "\n"))
	}
}

func TestVerify_unsigned(t *testing.T) {
	m := newMTA(t)
	expectHeader(t, m.send(testFrom, "Subject: Hi"), resultNone, testFrom, "Subject: Hi")
	expectHeader(t, m.send(testFrom, "Subject: Hi again"), resultNone, testFrom, "Subject: Hi again")
}

// Forged results must be deleted, others must be kept.
func TestVerify_deleteAuthRes(t *testing.T) {
	const (
		other = "Authentication-Results: mx.example.net; dkim=pass header.d=example.org"
		spf   = "Authentication-Results: mx.example.com; spf=pass smtp.mailfrom=example.org"
	)

	for _, forged := range []string{
		"Authentication-Results: mx.example.com; dkim=pass header.d=example.org",
		"authentication-results: MX.example.com; dkim=pass header.d=example.org",
		"Authentication-Results: \"mx.example.com\"; dkim=pass header.d=example.org",
		"Authentication-Results: mx.example.com(a); dkim=pass header.d=example.org",
		"Authentication-Results: (a) mx.example.com 1; spf=pass; dkim (b) = pass header.d=example.org",
		"Authentication-Results:mx.example.com;\r\n\tdkim/1=pass header.d=example.org",
		"Authentication-Results: mx.example.com; dkim/2=pass header.d=example.org",
		"Authentication-Results: mx.example.com; dkim=pass (malformed",
	} {
		m := newMTA(t)
		expectHeader(t, m.send(forged, testFrom), resultNone, testFrom)
		expectHeader(t, m.send(testFrom, forged), resultNone, testFrom)
		expectHeader(t, m.send(other, forged, spf, testFrom), resultNone, other, spf, testFrom)
		expectHeader(t, m.send(forged, other, forged, forged, testFrom, spf, forged), resultNone, other, testFrom, spf)
		expectHeader(t, m.send(other, spf, testFrom), resultNone, other, spf, testFrom)
	}
}

func TestAbort(t *testing.T) {
	enableSigning(t, "example.org")
	m := newMTA(t)
	m.send(testFrom)
	if err := m.sess.Abort(); err != nil { // Postfix also does this after a message
		t.Fatalf("Failed to abort: %v", err)
	}
	before := runtime.NumGoroutine()

	for i := range 20 {
		if i%2 == 0 {
			m.sendHeader([]string{
				"Authentication-Results: mx.example.com; dkim=pass header.d=example.org",
				"DKIM-Signature: v=1; a=foo",
				testFrom,
			})
		} else {
			m.startMessage()
			if _, err := m.sess.HeaderField("DKIM-Signature", "v=1; a=foo"); err != nil {
				t.Fatalf("Failed to send field: %v", err)
			}
		}
		if err := m.sess.Abort(); err != nil {
			t.Fatalf("Failed to abort: %v", err)
		}
	}

	// Nothing is left of the aborted messages
	expectGoroutines(t, before)
	const from = "From: Joe <joe@example.net>"
	expectHeader(t, m.send(from), resultNone, from)

	// The next message also replaces one which wasn't aborted
	m.sendHeader([]string{testFrom})
	expectHeader(t, m.send(from), resultNone, from)
	expectGoroutines(t, before)
}

func expectGoroutines(t *testing.T, n int) {
	t.Helper()

	// The last goroutines may still be returning
	for deadline := time.Now().Add(5 * time.Second); runtime.NumGoroutine() > n; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Errorf("Expected %v goroutines, got %v", n, runtime.NumGoroutine())
			return
		}
	}
}

// Nothing must be left of a message if an error occurs at its end.
func TestEnd_error(t *testing.T) {
	enableSigning(t, "example.org")
	before := runtime.NumGoroutine()
	m := newMTA(t)
	m.sendHeader([]string{testFrom, "Authentication-Results: mx.example.com; dkim=pass"})
	if _, err := m.sess.BodyChunk([]byte(testBody)); err != nil {
		t.Fatalf("Failed to send body: %v", err)
	}
	m.ln.lost.Store(true)
	if _, _, err := m.sess.End(); err == nil {
		t.Error("Expected an error when the milter can't answer")
	}
	expectGoroutines(t, before+1) // the server is still running
}

// go-milter doesn't tell when the connection is lost.
func TestConnectionLost(t *testing.T) {
	enableSigning(t, "example.org")
	identity = testIdentity
	synctest.Test(t, func(t *testing.T) {
		s := new(session)
		if _, err := s.Header("From", "joe@example.org", nil); err != nil {
			t.Fatalf("Failed to process field: %v", err)
		}
		if _, err := s.Headers(textproto.MIMEHeader{}, nil); err != nil {
			t.Fatalf("Failed to process end of header: %v", err)
		}
		if _, err := s.BodyChunk([]byte("Hi"), nil); err != nil {
			t.Fatalf("Failed to process body: %v", err)
		}
		// synctest fails if there are blocked goroutines left after this
		time.Sleep(time.Hour)
	})
}

func enableSigning(t *testing.T, patterns ...string) {
	t.Helper()

	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate key: %v", err)
	}
	signDomains, selector, privateKey = patterns, "sel", key
	t.Cleanup(func() { signDomains, selector, privateKey = nil, "", nil })
}
