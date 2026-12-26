package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The test binary behaves like dkim-keygen when this variable is set.
const runMainEnv = "DKIM_KEYGEN_TEST_RUN_MAIN"

func TestMain(m *testing.M) {
	if os.Getenv(runMainEnv) != "" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func keygen(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()

	var outBuf, errBuf strings.Builder
	cmd := exec.CommandContext(t.Context(), os.Args[0], args...)
	cmd.Env = append(os.Environ(), runMainEnv+"=1")
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err = cmd.Run()
	return outBuf.String(), errBuf.String(), err
}

func TestGenerate(t *testing.T) {
	for _, keyType := range []string{"rsa", "ed25519"} {
		filename := filepath.Join(t.TempDir(), "dkim.priv")

		record, stderr, err := keygen(t, "-t", keyType, "-b", "1024", "-f", filename)
		if err != nil {
			t.Fatalf("Failed to generate %v key: %v\n%v", keyType, err, stderr)
		}
		if prefix := "v=DKIM1; k=" + keyType + "; p="; !strings.HasPrefix(record, prefix) {
			t.Errorf("Expected record to start with %q, got: %v", prefix, record)
		}
		if fi, err := os.Stat(filename); err != nil {
			t.Errorf("Failed to stat key file: %v", err)
		} else if fi.Mode().Perm() != 0600 {
			t.Errorf("Expected key file permissions to be 0600, got %v", fi.Mode().Perm())
		}
	}
}

// The key type must not have to be specified again.
func TestRead(t *testing.T) {
	for _, keyType := range []string{"rsa", "ed25519"} {
		filename := filepath.Join(t.TempDir(), "dkim.priv")

		want, stderr, err := keygen(t, "-t", keyType, "-b", "1024", "-f", filename)
		if err != nil {
			t.Fatalf("Failed to generate %v key: %v\n%v", keyType, err, stderr)
		}
		got, stderr, err := keygen(t, "-y", "-f", filename)
		if err != nil {
			t.Errorf("Failed to read %v key: %v\n%v", keyType, err, stderr)
		} else if got != want {
			t.Errorf("Expected record of the key read to be\n%v\n but got\n%v", want, got)
		}
	}
}

func TestGenerate_existingFile(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "dkim.priv")
	if err := os.WriteFile(filename, []byte("precious"), 0644); err != nil {
		t.Fatalf("Failed to write file: %v", err)
	}

	if _, _, err := keygen(t, "-t", "ed25519", "-f", filename); err == nil {
		t.Error("Expected an error when the file already exists")
	}
	if b, err := os.ReadFile(filename); err != nil || string(b) != "precious" {
		t.Errorf("Expected existing file to be left alone, got: %q, %v", b, err)
	}
}
