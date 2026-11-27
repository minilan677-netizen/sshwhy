package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func testdata(t *testing.T, name string) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	b, err := os.ReadFile(filepath.Join(filepath.Dir(file), "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestParseConfig(t *testing.T) {
	cfg := ParseConfig(testdata(t, "ssh-g-github.txt"))
	if cfg.User != "git" {
		t.Fatalf("user: got %q", cfg.User)
	}
	if cfg.Hostname != "github.com" {
		t.Fatalf("hostname: got %q", cfg.Hostname)
	}
	if cfg.Port != 22 {
		t.Fatalf("port: got %d", cfg.Port)
	}
	if !cfg.IdentitiesOnly {
		t.Fatal("expected IdentitiesOnly")
	}
	if len(cfg.IdentityFiles) != 2 {
		t.Fatalf("identity files: got %v", cfg.IdentityFiles)
	}
	if cfg.IdentityFiles[0] != "~/.ssh/id_ed25519_github" {
		t.Fatalf("first identity: %v", cfg.IdentityFiles)
	}
	if len(cfg.KnownHostsFiles) != 2 {
		t.Fatalf("known hosts: %v", cfg.KnownHostsFiles)
	}
}

func TestParseVerbosePermissionDenied(t *testing.T) {
	log := ParseVerbose(testdata(t, "ssh-v-permission-denied.txt"))
	if log.ConnState != "established" {
		t.Fatalf("conn: %q", log.ConnState)
	}
	if log.Address != "140.82.112.3" || log.Port != 22 {
		t.Fatalf("addr %s port %d", log.Address, log.Port)
	}
	if log.AuthUser != "git" {
		t.Fatalf("user: %q", log.AuthUser)
	}
	if !log.PermissionDen {
		t.Fatal("expected permission denied")
	}
	if len(log.Offers) != 2 {
		t.Fatalf("offers: %+v", log.Offers)
	}
	if log.Offers[0].Path != "/home/sam/.ssh/id_ed25519" || log.Offers[0].Type != "ED25519" {
		t.Fatalf("offer 0: %+v", log.Offers[0])
	}
	if !log.Offers[1].FromAgent {
		t.Fatalf("offer 1 should be from agent: %+v", log.Offers[1])
	}
	if log.Accepted != nil {
		t.Fatalf("no key should be accepted: %+v", log.Accepted)
	}
	if len(log.AuthMethods) != 1 || log.AuthMethods[0] != "publickey" {
		t.Fatalf("methods: %v", log.AuthMethods)
	}
	if log.AuthSucceeded || log.GitForgeOK {
		t.Fatal("should not be success")
	}
}

func TestParseVerboseGitHubOK(t *testing.T) {
	log := ParseVerbose(testdata(t, "ssh-v-github-ok.txt"))
	if !log.AuthSucceeded || !log.GitForgeOK {
		t.Fatalf("expected github success: %+v", log)
	}
	if log.GitForgeUser != "octocat" || log.GitForgeName != "github" {
		t.Fatalf("forge user=%q name=%q", log.GitForgeUser, log.GitForgeName)
	}
	if log.Accepted == nil || log.Accepted.Path != "/home/sam/.ssh/id_ed25519" {
		t.Fatalf("accepted: %+v", log.Accepted)
	}
	// GitHub exits 1 even on success; the parser must not require a 0 exit.
	if log.PermissionDen {
		t.Fatal("github success should not be permission denied")
	}
}

func TestParseVerboseTimeout(t *testing.T) {
	log := ParseVerbose(testdata(t, "ssh-v-timeout.txt"))
	if log.ConnState != "timeout" {
		t.Fatalf("conn: %q", log.ConnState)
	}
}

func TestParseVerboseRefused(t *testing.T) {
	log := ParseVerbose(testdata(t, "ssh-v-refused.txt"))
	if log.ConnState != "refused" {
		t.Fatalf("conn: %q", log.ConnState)
	}
	if log.Address != "127.0.0.1" || log.Port != 9 {
		t.Fatalf("addr %s port %d", log.Address, log.Port)
	}
}

func TestParseVerboseDNS(t *testing.T) {
	log := ParseVerbose(testdata(t, "ssh-v-dns.txt"))
	if log.ConnState != "dns" {
		t.Fatalf("conn: %q detail=%q", log.ConnState, log.ConnDetail)
	}
}

func TestParseVerboseHostKeyChanged(t *testing.T) {
	log := ParseVerbose(testdata(t, "ssh-v-hostkey-changed.txt"))
	if !log.HostKeyChanged || !log.HostKeyFailed {
		t.Fatalf("host key flags: %+v", log)
	}
	if log.ConnState != "established" {
		t.Fatalf("conn: %q", log.ConnState)
	}
}

func TestParseVerboseTooManyKeys(t *testing.T) {
	log := ParseVerbose(testdata(t, "ssh-v-too-many-keys.txt"))
	if !log.TooManyAuth {
		t.Fatal("expected too-many-auth")
	}
	if len(log.Offers) != 6 {
		t.Fatalf("offers: %d %+v", len(log.Offers), log.Offers)
	}
}

func TestParseVerboseUnprotectedKey(t *testing.T) {
	log := ParseVerbose(testdata(t, "ssh-v-unprotected-key.txt"))
	if log.UnprotectedKey != "/home/sam/.ssh/id_rsa" {
		t.Fatalf("unprotected: %q", log.UnprotectedKey)
	}
	if !log.PermissionDen {
		t.Fatal("expected permission denied")
	}
}

func TestParseVerboseAuthOK(t *testing.T) {
	log := ParseVerbose(testdata(t, "ssh-v-auth-ok.txt"))
	if !log.AuthSucceeded || log.AuthMethod != "publickey" {
		t.Fatalf("auth: succeeded=%v method=%q", log.AuthSucceeded, log.AuthMethod)
	}
	if log.Port != 2222 || log.AuthUser != "deploy" {
		t.Fatalf("user=%q port=%d", log.AuthUser, log.Port)
	}
}

func TestParseDeniedMethods(t *testing.T) {
	got := parseDeniedMethods("user@host: Permission denied (publickey,password).")
	if len(got) != 2 || got[0] != "publickey" || got[1] != "password" {
		t.Fatalf("got %v", got)
	}
}

func TestSplitDest(t *testing.T) {
	u, h := splitDest("git@github.com")
	if u != "git" || h != "github.com" {
		t.Fatalf("got %q %q", u, h)
	}
	u, h = splitDest("192.0.2.10")
	if u != "" || h != "192.0.2.10" {
		t.Fatalf("got %q %q", u, h)
	}
}
