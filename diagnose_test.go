package main

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestApplyProbePermissionDenied(t *testing.T) {
	log := ParseVerbose(testdata(t, "ssh-v-permission-denied.txt"))
	report := &Report{Destination: "git@github.com", User: "git", Host: "github.com", Hostname: "github.com", Port: 22}
	applyProbe(report, log, Config{Hostname: "github.com", User: "git", Port: 22, IdentitiesOnly: true})
	if report.Outcome != "failed" {
		t.Fatalf("outcome: %s", report.Outcome)
	}
	if !strings.Contains(strings.ToLower(report.Summary), "permission denied") {
		t.Fatalf("summary: %s", report.Summary)
	}
	if !strings.Contains(report.NextStep, "github.com/settings/keys") {
		t.Fatalf("expected GitHub settings link, got: %s", report.NextStep)
	}
	if report.Address != "140.82.112.3" {
		t.Fatalf("address: %s", report.Address)
	}
	if len(report.Keys) != 2 {
		t.Fatalf("keys: %+v", report.Keys)
	}
}

func TestApplyProbeGitHubOKIgnoresShellExit(t *testing.T) {
	log := ParseVerbose(testdata(t, "ssh-v-github-ok.txt"))
	report := &Report{Destination: "git@github.com", User: "git", Host: "github.com", Hostname: "github.com", Port: 22}
	applyProbe(report, log, Config{Hostname: "github.com", User: "git", Port: 22})
	if report.Outcome != "ok" {
		t.Fatalf("outcome=%s summary=%s findings=%+v", report.Outcome, report.Summary, report.Findings)
	}
	if !strings.Contains(report.Summary, "does not give you a shell") {
		t.Fatalf("summary should mention no shell: %s", report.Summary)
	}
}

func TestApplyProbeTimeout(t *testing.T) {
	log := ParseVerbose(testdata(t, "ssh-v-timeout.txt"))
	report := &Report{Destination: "192.0.2.10", Host: "192.0.2.10", Hostname: "192.0.2.10", Port: 22}
	applyProbe(report, log, Config{Hostname: "192.0.2.10", Port: 22})
	if report.Outcome != "failed" {
		t.Fatalf("outcome: %s", report.Outcome)
	}
	if !strings.Contains(strings.ToLower(report.Summary), "tcp") && !strings.Contains(strings.ToLower(report.Summary), "time") {
		t.Fatalf("summary: %s", report.Summary)
	}
}

func TestApplyProbeHostKeyChanged(t *testing.T) {
	log := ParseVerbose(testdata(t, "ssh-v-hostkey-changed.txt"))
	report := &Report{Destination: "example.com", Host: "example.com", Hostname: "example.com", Port: 22}
	applyProbe(report, log, Config{Hostname: "example.com", Port: 22})
	if report.Outcome != "failed" {
		t.Fatalf("outcome: %s", report.Outcome)
	}
	var saw bool
	for _, f := range report.Findings {
		if f.ID == "hostkey-changed" {
			saw = true
			if !strings.Contains(f.Fix, "ssh-keygen -R") {
				t.Fatalf("fix: %s", f.Fix)
			}
		}
	}
	if !saw {
		t.Fatalf("missing hostkey-changed: %+v", report.Findings)
	}
}

func TestApplyProbeTooManyKeys(t *testing.T) {
	log := ParseVerbose(testdata(t, "ssh-v-too-many-keys.txt"))
	report := &Report{Destination: "git@git.example.com", User: "git", Host: "git.example.com", Hostname: "git.example.com", Port: 22}
	applyProbe(report, log, Config{Hostname: "git.example.com", User: "git", Port: 22})
	if report.Outcome != "failed" {
		t.Fatalf("outcome: %s", report.Outcome)
	}
	if !strings.Contains(report.NextStep, "IdentitiesOnly yes") {
		t.Fatalf("expected IdentitiesOnly guidance, got: %s", report.NextStep)
	}
	var saw bool
	for _, f := range report.Findings {
		if f.ID == "too-many-keys" {
			saw = true
		}
	}
	if !saw {
		t.Fatalf("missing too-many-keys: %+v", report.Findings)
	}
}

func TestApplyProbeRefused(t *testing.T) {
	log := ParseVerbose(testdata(t, "ssh-v-refused.txt"))
	report := &Report{Destination: "127.0.0.1", Host: "127.0.0.1", Hostname: "127.0.0.1", Port: 9}
	applyProbe(report, log, Config{Hostname: "127.0.0.1", Port: 9})
	if report.Outcome != "failed" {
		t.Fatalf("outcome: %s", report.Outcome)
	}
	var saw bool
	for _, f := range report.Findings {
		if f.ID == "tcp" && f.Severity == SevError {
			saw = true
		}
	}
	if !saw {
		t.Fatalf("expected tcp error: %+v", report.Findings)
	}
}

func TestApplyProbeAuthOK(t *testing.T) {
	log := ParseVerbose(testdata(t, "ssh-v-auth-ok.txt"))
	report := &Report{Destination: "deploy@bastion", User: "deploy", Host: "bastion", Hostname: "bastion.example.com", Port: 2222}
	applyProbe(report, log, Config{Hostname: "bastion.example.com", User: "deploy", Port: 2222})
	if report.Outcome != "ok" {
		t.Fatalf("outcome=%s summary=%s", report.Outcome, report.Summary)
	}
}

func TestExitCode(t *testing.T) {
	if exitCode(&Report{Outcome: "ok"}, nil) != 0 {
		t.Fatal("ok should be 0")
	}
	if exitCode(&Report{Outcome: "failed"}, nil) != 1 {
		t.Fatal("failed should be 1")
	}
	if exitCode(nil, osErr{}) != 2 {
		t.Fatal("tool error should be 2")
	}
	r := &Report{Outcome: "local-only"}
	if exitCode(r, nil) != 0 {
		t.Fatal("clean local-only should be 0")
	}
	r.add(Finding{Severity: SevError})
	if exitCode(r, nil) != 1 {
		t.Fatal("local-only with errors should be 1")
	}
}

type osErr struct{}

func (osErr) Error() string { return "boom" }

func TestWriteReportJSON(t *testing.T) {
	report := &Report{Destination: "git@github.com", Outcome: "failed", Summary: "no", Port: 22}
	var b strings.Builder
	if err := WriteReport(&b, report, true, false, false, ""); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `"destination": "git@github.com"`) {
		t.Fatalf("json: %s", b.String())
	}
}

func TestRunUsage(t *testing.T) {
	var out, err strings.Builder
	if code := run(nil, &out, &err); code != 2 {
		t.Fatalf("code=%d err=%s", code, err.String())
	}
	if code := run([]string{"-version"}, &out, &err); code != 0 {
		t.Fatalf("version code=%d", code)
	}
	if !strings.Contains(out.String(), "0.1.0") {
		t.Fatalf("version output: %s", out.String())
	}
}

func TestDumpExamples(t *testing.T) {
	if os.Getenv("SSHWHY_DUMP") == "" {
		t.Skip("set SSHWHY_DUMP=1 to print README examples")
	}
	cases := []struct {
		name, dest, fixture, user, host string
		port                            int
		cfg                             Config
	}{
		{"denied", "git@github.com", "ssh-v-permission-denied.txt", "git", "github.com", 22, Config{Hostname: "github.com", User: "git", Port: 22, IdentitiesOnly: true}},
		{"github-ok", "git@github.com", "ssh-v-github-ok.txt", "git", "github.com", 22, Config{Hostname: "github.com", User: "git", Port: 22}},
		{"too-many", "git@git.example.com", "ssh-v-too-many-keys.txt", "git", "git.example.com", 22, Config{Hostname: "git.example.com", User: "git", Port: 22}},
		{"hostkey", "example.com", "ssh-v-hostkey-changed.txt", "", "example.com", 22, Config{Hostname: "example.com", Port: 22}},
	}
	for _, tc := range cases {
		log := ParseVerbose(testdata(t, tc.fixture))
		report := &Report{Destination: tc.dest, User: tc.user, Host: tc.host, Hostname: tc.cfg.Hostname, Port: tc.port}
		applyProbe(report, log, tc.cfg)
		fmt.Fprintf(os.Stderr, "\n===== %s =====\n", tc.name)
		_ = WriteReport(os.Stderr, report, false, false, false, "")
	}
}
