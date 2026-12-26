package dmarc

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
)

const (
	dnsTypeCNAME = 5
	dnsTypeTXT   = 16

	dnsNoError  = 0
	dnsServFail = 2
	dnsNXDomain = 3
)

// dnsAnswer is the response of a DNS server for one name.
type dnsAnswer struct {
	code       byte
	recordType byte   // 0 if there are no records
	data       string // of the record
	truncated  bool   // over UDP
	forged     *dnsAnswer
}

func txtAnswer(txt string) dnsAnswer {
	return dnsAnswer{recordType: dnsTypeTXT, data: string(byte(len(txt))) + txt}
}

// testNames contains domains for which the DNS has different kinds of answers.
// All others don't exist.
var testNames = map[string]dnsAnswer{
	"_dmarc.example.org":     txtAnswer("v=DMARC1; p=none; sp=quarantine; np=reject"),
	"records.example.org":    txtAnswer("v=spf1 -all"),
	"norecords.example.org":  {code: dnsNoError},
	"alias.example.org":      {code: dnsNXDomain, recordType: dnsTypeCNAME, data: "\x07missing\xc0\x12"},
	"truncated.example.org":  {code: dnsNoError, truncated: true},
	"truncated2.example.org": {code: dnsNXDomain, truncated: true},
	"forged.example.org":     {code: dnsNoError, forged: &dnsAnswer{code: dnsNXDomain}},
	"forged2.example.org":    {code: dnsNXDomain, forged: &dnsAnswer{code: dnsNoError}},
	"broken.example.org":     {code: dnsServFail},
}

// respond returns the messages which a server for testNames sends for a query.
func respond(query []byte, udp bool) [][]byte {
	// The question follows the header. It's the name and four more bytes
	const headerSize = 12
	var labels []string
	end := headerSize
	for query[end] != 0 {
		next := end + 1 + int(query[end])
		labels = append(labels, string(query[end+1:next]))
		end = next
	}
	question := query[headerSize : end+5]

	answer, ok := testNames[strings.Join(labels, ".")]
	if !ok {
		answer.code = dnsNXDomain
	}
	message := func(id uint16, answer dnsAnswer) []byte {
		flags := uint16(0x8180) | uint16(answer.code)
		if udp && answer.truncated {
			flags = 0x8380
		}
		var records uint16
		if answer.recordType != 0 {
			records = 1
		}
		msg := binary.BigEndian.AppendUint16(nil, id)
		msg = binary.BigEndian.AppendUint16(msg, flags)
		msg = binary.BigEndian.AppendUint16(msg, 1)
		msg = binary.BigEndian.AppendUint16(msg, records)
		msg = append(append(msg, 0, 0, 0, 0), question...)
		if records > 0 {
			msg = append(msg, 0xc0, headerSize, 0, answer.recordType, 0, 1, 0, 0, 0, 0)
			msg = binary.BigEndian.AppendUint16(msg, uint16(len(answer.data)))
			msg = append(msg, answer.data...)
		}
		return msg
	}

	id := binary.BigEndian.Uint16(query)
	var messages [][]byte
	if udp && answer.forged != nil {
		messages = append(messages, message(id+1, *answer.forged))
	}
	return append(messages, message(id, answer))
}

// serveDNS makes the net package use a DNS server for testNames until the end of
// the test. If network isn't empty, it's used for all queries.
func serveDNS(t *testing.T, network string) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var servers sync.WaitGroup
	servers.Go(func() {
		buf := make([]byte, 512)
		for {
			n, peer, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			for _, msg := range respond(buf[:n], true) {
				pc.WriteTo(msg, peer)
			}
		}
	})
	servers.Go(func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			var length [2]byte
			io.ReadFull(conn, length[:])
			query := make([]byte, binary.BigEndian.Uint16(length[:]))
			io.ReadFull(conn, query)
			for _, msg := range respond(query, false) {
				conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...))
			}
			conn.Close()
		}
	})

	defaultResolver := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, requested, _ string) (net.Conn, error) {
			if network != "" {
				requested = network
			}
			address := pc.LocalAddr().String()
			if requested == "tcp" {
				address = l.Addr().String()
			}
			return new(net.Dialer).DialContext(ctx, requested, address)
		},
	}
	t.Cleanup(func() {
		net.DefaultResolver = defaultResolver
		pc.Close()
		l.Close()
		servers.Wait()
	})
}

func TestExistsInDNS(t *testing.T) {
	for _, network := range []string{"udp", "tcp", ""} {
		t.Run("network="+network, func(t *testing.T) {
			serveDNS(t, network)

			for domain, want := range map[string]bool{
				"missing.example.org":    false,
				"records.example.org":    true,
				"norecords.example.org":  true,
				"alias.example.org":      true,
				"forged.example.org":     true,
				"forged2.example.org":    false,
				"truncated.example.org":  true,
				"truncated2.example.org": false,

				// These aren't looked up
				"a..example.org":                         false,
				"m\u00fcller.example.org":                false,
				strings.Repeat("a", 64) + ".example.org": false,
			} {
				if network == "udp" && strings.HasPrefix(domain, "truncated") {
					continue // needs both
				}
				exists, err := existsInDNS(domain)
				if err != nil {
					t.Errorf("Expected no error for %q, got: %v", domain, err)
				} else if exists != want {
					t.Errorf("Expected existence of %q to be %v, but got %v", domain, want, exists)
				}
			}

			if exists, err := existsInDNS("broken.example.org"); err == nil {
				t.Errorf("Expected an error for a failed lookup, got: %v", exists)
			}
		})
	}
}

// Without a trailing dot, the resolver would also try the suffixes of its search
// list, so that a missing domain could seem to exist.
func TestExistsInDNS_unreachable(t *testing.T) {
	serveDNS(t, "unknown")

	exists, err := existsInDNS("records.example.org")
	if err == nil {
		t.Fatalf("Expected an error without a connection, got: %v", exists)
	}
	if !strings.Contains(err.Error(), "lookup records.example.org. ") {
		t.Errorf("Expected a lookup with a fully-qualified domain name, got: %v", err)
	}
}

// Without options, everything is looked up by the net package.
func TestDiscover_defaultResolver(t *testing.T) {
	serveDNS(t, "")

	noExistence := &LookupOptions{LookupTXT: net.LookupTXT}
	for _, options := range []*LookupOptions{nil, {}, noExistence} {
		for domain, want := range map[string]Policy{
			"example.org":            PolicyNone,
			"records.example.org":    PolicyQuarantine,
			"norecords.example.org":  PolicyQuarantine,
			"alias.example.org":      PolicyQuarantine,
			"missing.example.org":    PolicyReject,
			"a.missing.example.org.": PolicyReject,
		} {
			discovery, err := Discover(domain, options)
			if err != nil {
				t.Errorf("Expected no error for %q, got: %v", domain, err)
			} else if discovery.Domain != "example.org" || discovery.Policy != want {
				t.Errorf("Expected policy %q of example.org for %q, but got: %+v", want, domain, discovery)
			}

			orgDomain, err := OrganizationalDomain(domain, options)
			if err != nil || orgDomain != "example.org" {
				t.Errorf("Expected organizational domain example.org for %q, got: %q, %v", domain, orgDomain, err)
			}
		}

		if discovery, err := Discover("broken.example.org", options); !IsTempFail(err) {
			t.Errorf("Expected a temporary error for a failed lookup, got: %+v, %v", discovery, err)
		}
		if discovery, err := Discover("example.net", options); err != ErrNoPolicy {
			t.Errorf("Expected no policy without a record, got: %+v, %v", discovery, err)
		}
	}
}
