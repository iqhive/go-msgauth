package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The test binary behaves like dkim-verify when this variable is set.
const runMainEnv = "DKIM_VERIFY_TEST_RUN_MAIN"

func TestMain(m *testing.M) {
	if os.Getenv(runMainEnv) != "" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestInvalidSignature(t *testing.T) {
	const body = "From: joe@example.org\r\n\r\nHi.\r\n"

	for _, msg := range []string{
		body,
		// No DNS query is made for these signatures
		"DKIM-Signature: v=1; a=rsa-sha256; d=example.org; s=sel; h=To; bh=; b=\r\n" + body,
		"DKIM-Signature: v=1; a=rsa-sha256; d=\x1b[31mexample.org; s=sel; h=To; bh=; b=\r\n" + body,
	} {
		cmd := exec.CommandContext(t.Context(), os.Args[0])
		cmd.Env = append(os.Environ(), runMainEnv+"=1")
		cmd.Stdin = strings.NewReader(msg)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Errorf("Expected an error for message %q", msg)
		}
		if strings.Contains(string(out), "\x1b") {
			t.Errorf("Expected control characters in message %q to be escaped, got: %q", msg, out)
		}
	}
}
