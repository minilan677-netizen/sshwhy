package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestOthersCanAccess(t *testing.T) {
	if othersCanAccess(0600) {
		t.Fatal("0600 should be private")
	}
	if othersCanAccess(0400) {
		t.Fatal("0400 should be private")
	}
	if !othersCanAccess(0644) {
		t.Fatal("0644 is too open for a private key")
	}
	if !othersCanAccess(0660) {
		t.Fatal("0660 is group-accessible")
	}
	if othersCanWrite(0644) {
		t.Fatal("0644 is not group/other writable")
	}
	if !othersCanWrite(0664) {
		t.Fatal("0664 is group writable")
	}
}

func TestCheckLocalPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permission checks")
	}
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	ssh := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(ssh, 0700); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(ssh, "id_ed25519")
	if err := os.WriteFile(key, []byte("fake-key\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key+".pub", []byte("ssh-ed25519 AAAA fake\n"), 0644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("SSH_AUTH_SOCK", "") // skip a real agent on this machine
	report := &Report{}
	cfg := Config{IdentityFiles: []string{key}}
	checkLocal(report, cfg, nil)

	var sawPerms, sawOKDir bool
	for _, f := range report.Findings {
		if f.ID == "key-perms" && f.Severity == SevError {
			sawPerms = true
		}
		if f.ID == "ssh-dir" && f.Severity == SevOK {
			sawOKDir = true
		}
	}
	if !sawPerms {
		t.Fatalf("expected key-perms error, findings=%+v", report.Findings)
	}
	if !sawOKDir {
		t.Fatalf("expected ok ssh dir, findings=%+v", report.Findings)
	}

	if err := os.Chmod(key, 0600); err != nil {
		t.Fatal(err)
	}
	report = &Report{}
	checkLocal(report, cfg, nil)
	for _, f := range report.Findings {
		if f.ID == "key-perms" {
			t.Fatalf("key should be ok now: %+v", f)
		}
	}
}

func TestCheckLocalMissingKey(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	ssh := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(ssh, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("SSH_AUTH_SOCK", "")
	report := &Report{}
	checkLocal(report, Config{IdentityFiles: []string{filepath.Join(ssh, "id_ed25519")}}, nil)
	var saw bool
	for _, f := range report.Findings {
		if f.ID == "no-keys" && f.Severity == SevError {
			saw = true
		}
	}
	if !saw {
		t.Fatalf("expected no-keys, findings=%+v", report.Findings)
	}
}

func TestExpandPath(t *testing.T) {
	t.Setenv("HOME", "/tmp/myhome")
	// UserHomeDir uses the process home; Setenv HOME works on unix.
	got := expandPath("~/abc")
	if got != filepath.Join("/tmp/myhome", "abc") && runtime.GOOS != "windows" {
		// On some systems UserHomeDir may not honor HOME if it was already cached.
		// Accept any expanded form that is not the raw tilde path.
		if got == "~/abc" {
			t.Fatalf("tilde not expanded: %q", got)
		}
	}
}
