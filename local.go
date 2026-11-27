package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func expandPath(p string) string {
	if p == "" {
		return p
	}
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	if strings.HasPrefix(p, "~") {
		if home, err := os.UserHomeDir(); err == nil && p == "~" {
			return home
		}
	}
	return p
}

func sshDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".ssh"), nil
}

func fileMode(path string) (os.FileMode, bool, error) {
	st, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, false, nil
		}
		return 0, false, err
	}
	return st.Mode().Perm(), true, nil
}

func othersCanAccess(mode os.FileMode) bool {
	return mode&0077 != 0
}

func othersCanWrite(mode os.FileMode) bool {
	return mode&0022 != 0
}

func checkLocal(report *Report, cfg Config, identities []string) {
	if runtime.GOOS == "windows" {
		report.add(Finding{
			ID:       "windows-perms",
			Severity: SevInfo,
			Title:    "POSIX permission checks are skipped on Windows",
			Detail:   "OpenSSH on Windows uses ACLs instead of Unix modes. Key paths are still checked for existence.",
		})
	}

	dir, err := sshDir()
	if err != nil {
		report.add(Finding{
			ID:       "home",
			Severity: SevError,
			Title:    "Cannot determine the home directory",
			Detail:   err.Error(),
		})
		return
	}

	mode, exists, err := fileMode(dir)
	if err != nil {
		report.add(Finding{
			ID:       "ssh-dir",
			Severity: SevError,
			Title:    "Cannot stat ~/.ssh",
			Detail:   err.Error(),
		})
		return
	}
	if !exists {
		report.add(Finding{
			ID:       "ssh-dir",
			Severity: SevWarning,
			Title:    "~/.ssh does not exist",
			Detail:   fmt.Sprintf("Expected a directory at %s. This is only a problem if your keys or config live there.", dir),
			Fix:      "mkdir -m 700 ~/.ssh",
		})
	} else if runtime.GOOS != "windows" && othersCanAccess(mode) {
		report.add(Finding{
			ID:       "ssh-dir-perms",
			Severity: SevError,
			Title:    "~/.ssh permissions are too open",
			Detail:   fmt.Sprintf("%s is mode %04o. OpenSSH requires that group and other have no access.", dir, mode),
			Fix:      "chmod 700 ~/.ssh",
		})
	} else {
		report.add(Finding{
			ID:       "ssh-dir",
			Severity: SevOK,
			Title:    fmt.Sprintf("~/.ssh permissions are %04o", mode),
		})
	}

	configPath := filepath.Join(dir, "config")
	if cmode, cexists, err := fileMode(configPath); err == nil && cexists {
		if runtime.GOOS != "windows" && othersCanWrite(cmode) {
			report.add(Finding{
				ID:       "config-perms",
				Severity: SevError,
				Title:    "~/.ssh/config is writable by group or other",
				Detail:   fmt.Sprintf("%s is mode %04o.", configPath, cmode),
				Fix:      "chmod 600 ~/.ssh/config",
			})
		}
	}

	paths := identityPaths(cfg, identities)
	found := 0
	for _, p := range paths {
		ep := expandPath(p)
		mode, exists, err := fileMode(ep)
		if err != nil {
			report.add(Finding{
				ID:       "key-stat",
				Severity: SevWarning,
				Title:    "Cannot stat identity file " + ep,
				Detail:   err.Error(),
			})
			continue
		}
		if !exists {
			// Default identity files are listed by ssh -G even when missing.
			// Only warn when the user or config named the file explicitly,
			// or when no identity exists at all (handled after the loop).
			continue
		}
		found++
		if runtime.GOOS != "windows" && othersCanAccess(mode) {
			report.add(Finding{
				ID:       "key-perms",
				Severity: SevError,
				Title:    "Private key permissions are too open",
				Detail:   fmt.Sprintf("%s is mode %04o. OpenSSH will refuse to use it.", ep, mode),
				Fix:      "chmod 600 " + ep,
			})
		} else {
			report.add(Finding{
				ID:       "key-ok",
				Severity: SevOK,
				Title:    fmt.Sprintf("Private key %s permissions are %04o", ep, mode),
			})
		}
		pub := ep + ".pub"
		if _, pubExists, _ := fileMode(pub); !pubExists {
			report.add(Finding{
				ID:       "key-pub",
				Severity: SevWarning,
				Title:    "No public key file next to " + ep,
				Detail:   "Expected " + pub + ".",
				Fix:      "ssh-keygen -y -f " + ep + " > " + pub,
			})
		}
	}

	if found == 0 {
		report.add(Finding{
			ID:       "no-keys",
			Severity: SevError,
			Title:    "No private key files were found",
			Detail:   "sshwhy looked for " + strings.Join(expandAll(paths), ", ") + ".",
			Fix:      "ssh-keygen -t ed25519 -C \"your@email\"",
		})
	}

	checkAgent(report)
}

func expandAll(paths []string) []string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		out = append(out, expandPath(p))
	}
	return out
}

func identityPaths(cfg Config, extra []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if p == "" {
			return
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, p := range extra {
		add(p)
	}
	for _, p := range cfg.IdentityFiles {
		add(p)
	}
	if len(out) == 0 {
		// OpenSSH default search list (subset of current OpenSSH).
		for _, name := range []string{"id_ed25519", "id_ed25519_sk", "id_ecdsa", "id_ecdsa_sk", "id_rsa", "id_dsa"} {
			if dir, err := sshDir(); err == nil {
				add(filepath.Join(dir, name))
			}
		}
	}
	return out
}

func checkAgent(report *Report) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		report.add(Finding{
			ID:       "agent",
			Severity: SevInfo,
			Title:    "No SSH agent is configured (SSH_AUTH_SOCK is empty)",
			Detail:   "An agent is optional if you use an IdentityFile and are comfortable typing a passphrase.",
			Fix:      "eval \"$(ssh-agent -s)\" && ssh-add",
		})
		return
	}
	if _, err := os.Stat(sock); err != nil {
		report.add(Finding{
			ID:       "agent-sock",
			Severity: SevWarning,
			Title:    "SSH_AUTH_SOCK is set but the socket is not usable",
			Detail:   sock + ": " + err.Error(),
			Fix:      "Start a new agent: eval \"$(ssh-agent -s)\" && ssh-add",
		})
		return
	}
	out, err := exec.Command("ssh-add", "-l").CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		if strings.Contains(strings.ToLower(text), "no identities") {
			report.add(Finding{
				ID:       "agent-empty",
				Severity: SevInfo,
				Title:    "SSH agent is running but has no keys",
				Fix:      "ssh-add ~/.ssh/id_ed25519",
			})
			return
		}
		report.add(Finding{
			ID:       "agent-error",
			Severity: SevWarning,
			Title:    "Could not list keys in the SSH agent",
			Detail:   text,
		})
		return
	}
	n := 0
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) != "" {
			n++
		}
	}
	f := Finding{
		ID:       "agent",
		Severity: SevOK,
		Title:    fmt.Sprintf("SSH agent has %d key(s)", n),
	}
	if n >= 6 {
		f.Severity = SevWarning
		f.Title = fmt.Sprintf("SSH agent has %d keys, which can exceed the server's MaxAuthTries", n)
		f.Detail = "If the working key is tried after the server's limit, authentication fails with \"Too many authentication failures\" or Permission denied (publickey)."
		f.Fix = "In ~/.ssh/config, set IdentitiesOnly yes and a single IdentityFile for this host."
	}
	report.add(f)
}
