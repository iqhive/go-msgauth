package main

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The test binary behaves like dmarc-lookup when this variable is set. Its value
// is the DMARC record of example.org.
const recordEnv = "DMARC_LOOKUP_TEST_RECORD"

func TestMain(m *testing.M) {
	if record := os.Getenv(recordEnv); record != "" {
		addr := serveDNS(record)
		net.DefaultResolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return net.Dial("udp", addr)
			},
		}
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// serveDNS answers TXT queries with the DMARC record of example.org, which is the
// only name that exists. It returns the address of the server.
func serveDNS(txt string) string {
	const name = "\x06_dmarc\x07example\x03org\x00"

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	go func() {
		buf := make([]byte, 512)
		for {
			n, peer, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			// The question section follows the 12-byte header
			end := 12
			for end < n && buf[end] != 0 {
				end += int(buf[end]) + 1
			}
			if string(buf[12:end+1]) != name {
				nxdomain := []byte{buf[0], buf[1], 0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0}
				pc.WriteTo(append(nxdomain, buf[12:end+5]...), peer)
				continue
			}
			resp := append([]byte{buf[0], buf[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0}, buf[12:end+5]...)
			resp = append(resp, 0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 0)
			resp = binary.BigEndian.AppendUint16(resp, uint16(len(txt)+1))
			resp = append(append(resp, byte(len(txt))), txt...)
			pc.WriteTo(resp, peer)
		}
	}()
	return pc.LocalAddr().String()
}

func dmarcLookup(t *testing.T, domain, record string) string {
	t.Helper()

	cmd := exec.CommandContext(t.Context(), os.Args[0], domain)
	cmd.Env = append(os.Environ(), recordEnv+"="+record)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Failed to look up record: %v\n%s", err, out)
	}
	return string(out)
}

func TestPercent(t *testing.T) {
	out := dmarcLookup(t, "example.org", "v=DMARC1; p=reject; pct=50")
	if !strings.Contains(out, "Percent: 50") {
		t.Errorf("Expected the percentage to be printed, got:\n%s", out)
	}
}

func TestInheritedPolicy(t *testing.T) {
	out := dmarcLookup(t, "missing.mail.example.org", "v=DMARC1; p=none; sp=none; np=reject; t=y")
	for _, line := range []string{
		`NonexistentSubdomainPolicy:"reject"`,
		"Record found at: example.org\n",
		"Policy: quarantine\n",
		"Organizational domain: example.org\n",
	} {
		if !strings.Contains(out, line) {
			t.Errorf("Expected %q to be printed, got:\n%s", line, out)
		}
	}
}
