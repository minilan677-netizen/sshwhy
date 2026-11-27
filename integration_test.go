package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestDiagnoseLiveAcceptedAndRejectedKeys(t *testing.T) {
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh client not installed")
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}

	dir := t.TempDir()
	goodPath := generateKey(t, filepath.Join(dir, "id_good"))
	badPath := generateKey(t, filepath.Join(dir, "id_bad"))
	goodPub := parsePub(t, goodPath+".pub")

	authorized := map[string]bool{string(goodPub.Marshal()): true}
	addr, hostKey, stop := startSSHServer(t, authorized)
	defer stop()

	known := writeKnownHosts(t, dir, addr, hostKey)
	user := "testr"

	t.Run("accepted", func(t *testing.T) {
		cfgPath := writeSSHConfig(t, dir, "accept", addr, user, goodPath, known)
		report, err := Diagnose(Options{
			Destination: "testhost",
			ConfigFile:  cfgPath,
			TimeoutSec:  5,
		})
		if err != nil {
			t.Fatal(err)
		}
		if report.Outcome != "ok" {
			t.Fatalf("outcome=%s summary=%s findings=%+v keys=%+v", report.Outcome, report.Summary, report.Findings, report.Keys)
		}
	})

	t.Run("rejected", func(t *testing.T) {
		cfgPath := writeSSHConfig(t, dir, "reject", addr, user, badPath, known)
		report, err := Diagnose(Options{
			Destination: "testhost",
			ConfigFile:  cfgPath,
			TimeoutSec:  5,
		})
		if err != nil {
			t.Fatal(err)
		}
		if report.Outcome != "failed" {
			t.Fatalf("outcome=%s summary=%s findings=%+v", report.Outcome, report.Summary, report.Findings)
		}
		if !containsID(report, "publickey") {
			t.Fatalf("expected publickey finding: %+v", report.Findings)
		}
		if exitCode(report, nil) != 1 {
			t.Fatalf("exit code %d", exitCode(report, nil))
		}
	})

	t.Run("refused-port", func(t *testing.T) {
		closed := unusedPort(t)
		cfg := fmt.Sprintf("Host testhost\n  HostName 127.0.0.1\n  Port %s\n  User %s\n  IdentityFile %s\n  IdentitiesOnly yes\n  UserKnownHostsFile %s\n  StrictHostKeyChecking no\n  PasswordAuthentication no\n",
			closed, user, goodPath, known)
		cfgPath := filepath.Join(dir, "config-refused")
		if err := os.WriteFile(cfgPath, []byte(cfg), 0600); err != nil {
			t.Fatal(err)
		}
		report, err := Diagnose(Options{
			Destination: "testhost",
			ConfigFile:  cfgPath,
			TimeoutSec:  3,
		})
		if err != nil {
			t.Fatal(err)
		}
		if report.Outcome != "failed" {
			t.Fatalf("outcome=%s summary=%s", report.Outcome, report.Summary)
		}
		if !containsID(report, "tcp") {
			t.Fatalf("expected tcp finding: %+v", report.Findings)
		}
	})
}

func TestDiagnoseLocalOnly(t *testing.T) {
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh client not installed")
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	key := generateKey(t, filepath.Join(sshDir, "id_ed25519"))
	t.Setenv("HOME", home)
	t.Setenv("SSH_AUTH_SOCK", "")

	report, err := Diagnose(Options{
		Destination: "git@github.com",
		Identities:  []string{key},
		LocalOnly:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Outcome != "local-only" {
		t.Fatalf("outcome=%s findings=%+v", report.Outcome, report.Findings)
	}
	if report.hasError() {
		t.Fatalf("local setup should be clean: %+v", report.Findings)
	}
	if exitCode(report, nil) != 0 {
		t.Fatal("expected exit 0")
	}
}

func containsID(r *Report, id string) bool {
	for _, f := range r.Findings {
		if f.ID == id {
			return true
		}
	}
	return false
}

func generateKey(t *testing.T, path string) string {
	t.Helper()
	cmd := exec.Command("ssh-keygen", "-t", "ed25519", "-N", "", "-f", path, "-q")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func parsePub(t *testing.T, path string) ssh.PublicKey {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(b)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func startSSHServer(t *testing.T, authorized map[string]bool) (addr string, hostKey ssh.PublicKey, stop func()) {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if authorized[string(key.Marshal())] {
				return nil, nil
			}
			return nil, fmt.Errorf("unknown key")
		},
	}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleSSH(c, cfg)
		}
	}()
	return ln.Addr().String(), signer.PublicKey(), func() {
		ln.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
}

func handleSSH(c net.Conn, cfg *ssh.ServerConfig) {
	defer c.Close()
	_, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for newCh := range chans {
		newCh.Reject(ssh.Prohibited, "no shell")
	}
}

func writeKnownHosts(t *testing.T, dir, addr string, key ssh.PublicKey) string {
	t.Helper()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	marker := fmt.Sprintf("[%s]:%s", host, port)
	line := marker + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))) + "\n"
	path := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(path, []byte(line), 0644); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeSSHConfig(t *testing.T, dir, name, addr, user, identity, known string) string {
	t.Helper()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`Host testhost
  HostName %s
  Port %s
  User %s
  IdentityFile %s
  IdentitiesOnly yes
  UserKnownHostsFile %s
  GlobalKnownHostsFile /dev/null
  StrictHostKeyChecking yes
  PasswordAuthentication no
  KbdInteractiveAuthentication no
  PreferredAuthentications publickey
  NumberOfPasswordPrompts 0
`, host, port, user, identity, known)
	path := filepath.Join(dir, "config-"+name)
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func unusedPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(l.Addr().String())
	l.Close()
	if err != nil {
		t.Fatal(err)
	}
	return port
}
