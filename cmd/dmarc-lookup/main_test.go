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
// is the TXT record returned for every query.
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

// serveDNS answers every TXT query with the same record, and returns the address
// of the server.
func serveDNS(txt string) string {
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
			resp := append([]byte{buf[0], buf[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0}, buf[12:end+5]...)
			resp = append(resp, 0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 0)
			resp = binary.BigEndian.AppendUint16(resp, uint16(len(txt)+1))
			resp = append(append(resp, byte(len(txt))), txt...)
			pc.WriteTo(resp, peer)
		}
	}()
	return pc.LocalAddr().String()
}

func TestPercent(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), os.Args[0], "example.org")
	cmd.Env = append(os.Environ(), recordEnv+"=v=DMARC1; p=reject; pct=50")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Failed to look up record: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "Percent: 50") {
		t.Errorf("Expected the percentage to be printed, got:\n%s", out)
	}
}
