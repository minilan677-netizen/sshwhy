package main

import (
	"fmt"
	"strings"
)

// Diagnose inspects a destination and returns a structured report.
func Diagnose(opts Options) (*Report, error) {
	if strings.TrimSpace(opts.Destination) == "" {
		return nil, fmt.Errorf("destination is required, for example git@github.com or user@host")
	}
	bin := sshBinary(opts)
	if err := lookupSSH(bin); err != nil {
		return nil, err
	}

	report := &Report{
		Destination: opts.Destination,
		Port:        22,
		Outcome:     "failed",
	}

	cfg, cfgOut, err := loadConfig(opts)
	if err != nil {
		return nil, fmt.Errorf("ssh -G failed: %w\n%s", err, cfgOut)
	}
	user, host, port := destinationParts(opts.Destination, opts.User, opts.Port, cfg)
	report.User = user
	report.Host = host
	report.Hostname = cfg.Hostname
	report.Port = port
	if cfg.Hostname != "" && cfg.Hostname != host {
		report.Hostname = cfg.Hostname
	}

	if cfg.ProxyJump != "" {
		report.add(Finding{
			ID:       "proxyjump",
			Severity: SevInfo,
			Title:    "This host uses ProxyJump " + cfg.ProxyJump,
			Detail:   "A jump host must also accept your key, or the connection will fail before this destination is reached.",
		})
	}

	checkLocal(report, cfg, opts.Identities)

	if opts.LocalOnly {
		report.Outcome = "local-only"
		if report.hasError() {
			report.Summary = "Local SSH setup has problems. Fix the errors above before connecting."
			report.NextStep = firstFix(report)
		} else {
			report.Summary = "Local SSH setup looks usable. Network and server checks were skipped (--local)."
		}
		return report, nil
	}

	log, raw, _, err := runProbe(opts)
	if err != nil {
		return nil, fmt.Errorf("running ssh: %w", err)
	}
	_ = raw
	applyProbe(report, log, cfg)
	return report, nil
}

func applyProbe(report *Report, log ProbeLog, cfg Config) {
	if log.Address != "" {
		report.Address = log.Address
	}
	if log.Port > 0 {
		report.Port = log.Port
	}
	if len(log.AuthMethods) > 0 {
		report.AuthMethods = log.AuthMethods
	}

	for _, o := range log.Offers {
		result := "rejected"
		switch {
		case o.Accepted:
			result = "accepted"
		case !o.Offered:
			result = "not-offered"
		}
		report.Keys = append(report.Keys, KeyAttempt{
			Path:      o.Path,
			Type:      o.Type,
			SHA256:    o.SHA256,
			FromAgent: o.FromAgent,
			Result:    result,
		})
	}

	switch log.ConnState {
	case "dns":
		report.add(Finding{
			ID:       "dns",
			Severity: SevError,
			Title:    "Hostname could not be resolved",
			Detail:   or(log.ConnDetail, log.ErrorLine, "DNS lookup failed for "+report.Hostname),
			Fix:      "Check the spelling of the host, or try `dig " + valueOr(report.Hostname, report.Host) + "`.",
		})
		fail(report, "The hostname does not resolve.", firstFix(report))
		return
	case "refused":
		report.add(Finding{
			ID:       "tcp",
			Severity: SevError,
			Title:    "The server refused the TCP connection",
			Detail:   or(log.ConnDetail, fmt.Sprintf("%s is not accepting connections.", formatHostPort(valueOr(report.Address, report.Hostname), report.Port))),
			Fix:      "Confirm the port and that sshd is running on the server. The default port is 22.",
		})
		fail(report, "Nothing is listening on "+formatHostPort(valueOr(report.Address, report.Hostname), report.Port)+".", firstFix(report))
		return
	case "timeout":
		report.add(Finding{
			ID:       "tcp",
			Severity: SevError,
			Title:    "The TCP connection timed out",
			Detail:   or(log.ConnDetail, "The server did not accept the connection in time."),
			Fix:      "Check the host, port, VPN or firewall, and whether the server is reachable from this network.",
		})
		fail(report, "The server did not accept a TCP connection in time.", firstFix(report))
		return
	case "unreachable":
		report.add(Finding{
			ID:       "tcp",
			Severity: SevError,
			Title:    "The network path to the server is unreachable",
			Detail:   or(log.ConnDetail, log.ErrorLine),
			Fix:      "Check the route, VPN, and that the address is a reachable public or private IP.",
		})
		fail(report, "There is no network route to the server.", firstFix(report))
		return
	case "reset":
		report.add(Finding{
			ID:       "tcp",
			Severity: SevError,
			Title:    "The connection was reset",
			Detail:   or(log.ConnDetail, log.ErrorLine),
			Fix:      "A firewall or the remote sshd may be closing the session. Retry, and check server logs.",
		})
		fail(report, "The TCP connection was reset before authentication finished.", firstFix(report))
		return
	case "established":
		report.add(Finding{
			ID:       "tcp",
			Severity: SevOK,
			Title:    fmt.Sprintf("TCP connection to %s succeeded", formatHostPort(valueOr(report.Address, report.Hostname), report.Port)),
		})
	}

	if log.UnprotectedKey != "" {
		report.add(Finding{
			ID:       "unprotected-key",
			Severity: SevError,
			Title:    "OpenSSH rejected a private key because its permissions are too open",
			Detail:   log.UnprotectedKey,
			Fix:      "chmod 600 " + log.UnprotectedKey,
		})
	}

	if log.HostKeyChanged {
		report.add(Finding{
			ID:       "hostkey-changed",
			Severity: SevError,
			Title:    "Remote host identification has changed",
			Detail:   "The host key no longer matches known_hosts. This can mean the server was rebuilt, or it can mean a man-in-the-middle attack.",
			Fix:      "If you expected this, remove the old key with `ssh-keygen -R " + valueOr(cfg.HostKeyAlias, report.Hostname, report.Host) + "` and verify the new fingerprint out of band.",
		})
		fail(report, "The server's host key does not match known_hosts.", firstFix(report))
		return
	}
	if log.HostKeyFailed && !log.HostKeyChanged {
		report.add(Finding{
			ID:       "hostkey",
			Severity: SevError,
			Title:    "Host key verification failed",
			Detail:   "The client could not verify the server's host key (unknown host, bad known_hosts entry, or changed key).",
			Fix:      "Connect once with `ssh` to review and accept the fingerprint, or set a correct UserKnownHostsFile.",
		})
		fail(report, "The server's host key could not be verified.", firstFix(report))
		return
	}

	if log.AuthSucceeded || log.GitForgeOK || log.Accepted != nil {
		title := "Public-key authentication succeeded"
		if log.GitForgeOK {
			who := log.GitForgeUser
			if who == "" {
				who = report.User
			}
			title = fmt.Sprintf("Authenticated to %s as %s", displayForge(log.GitForgeName), who)
		} else if log.Accepted != nil && log.Accepted.Path != "" {
			title = "Authenticated with " + log.Accepted.Path
		}
		report.add(Finding{
			ID:       "auth",
			Severity: SevOK,
			Title:    title,
		})
		report.Outcome = "ok"
		report.Summary = "SSH authentication works for this destination."
		if log.GitForgeOK {
			report.Summary = fmt.Sprintf("Authentication works. %s does not give you a shell, which is expected.", displayForge(log.GitForgeName))
		}
		return
	}

	if log.TooManyAuth {
		n := len(report.Keys)
		if n == 0 {
			n = len(log.Offers)
		}
		report.add(Finding{
			ID:       "too-many-keys",
			Severity: SevError,
			Title:    "The server stopped accepting attempts (too many authentication failures)",
			Detail:   fmt.Sprintf("The client offered %d key(s). OpenSSH servers often allow only 5 or 6 tries (MaxAuthTries). If the correct key is later in the list, it is never tried.", n),
			Fix: "Add a host block to ~/.ssh/config so only one key is offered:\n\n" +
				hostBlock(report, cfg),
		})
		fail(report, "The server cut off key offers before the client could finish (MaxAuthTries).", firstFix(report))
		return
	}

	if log.PermissionDen || log.ConnState == "established" || log.ConnState == "" {
		detail := permissionDetail(report, log)
		fix := permissionFix(report, cfg, log)
		report.add(Finding{
			ID:       "publickey",
			Severity: SevError,
			Title:    "The server rejected every key that was offered",
			Detail:   detail,
			Fix:      fix,
		})
		summary := "Permission denied (publickey). None of the offered keys were accepted."
		if len(report.Keys) == 0 && !log.PermissionDen {
			summary = "The client did not complete public-key authentication."
		}
		fail(report, summary, fix)
		return
	}

	if log.ErrorLine != "" {
		report.add(Finding{
			ID:       "ssh-error",
			Severity: SevError,
			Title:    "The SSH client reported an error",
			Detail:   log.ErrorLine,
		})
		fail(report, log.ErrorLine, firstFix(report))
		return
	}

	report.add(Finding{
		ID:       "unknown",
		Severity: SevError,
		Title:    "The connection did not authenticate, and sshwhy could not classify the failure",
		Detail:   or(log.ErrorLine, log.Disconnect, "See sshwhy -v for the raw client log."),
	})
	fail(report, "SSH authentication did not succeed.", firstFix(report))
}

func permissionDetail(report *Report, log ProbeLog) string {
	var b strings.Builder
	if len(report.Keys) > 0 {
		b.WriteString("Keys offered:\n")
		for _, k := range report.Keys {
			line := "  - " + k.Path
			if k.Type != "" {
				line += "  " + k.Type
			}
			if k.SHA256 != "" {
				line += "  " + k.SHA256
			}
			if k.FromAgent {
				line += "  (agent)"
			}
			line += "  " + k.Result
			b.WriteString(line + "\n")
		}
	} else {
		b.WriteString("The client did not offer any public keys.\n")
	}
	methods := report.AuthMethods
	if len(methods) == 0 {
		methods = log.PermDeniedAlgs
	}
	if len(methods) > 0 {
		b.WriteString("Server accepts: " + strings.Join(methods, ", ") + ".")
	}
	return strings.TrimSpace(b.String())
}

func permissionFix(report *Report, cfg Config, log ProbeLog) string {
	dest := valueOr(report.Hostname, report.Host)
	isGitHub := strings.EqualFold(dest, "github.com") || log.GitForgeName == "github" || strings.HasSuffix(strings.ToLower(report.Destination), "github.com")
	key := suggestedKey(report, cfg)
	var b strings.Builder
	if key != "" {
		fmt.Fprintf(&b, "Copy the public key and add it to the server's authorized_keys (or to the git host):\n  cat %s.pub\n", key)
	} else {
		b.WriteString("Generate a key, then add the public key to the server:\n  ssh-keygen -t ed25519\n")
	}
	if isGitHub {
		b.WriteString("  https://github.com/settings/keys\n")
		b.WriteString("Then test with:  ssh -T git@github.com")
	} else if report.User != "" && dest != "" {
		fmt.Fprintf(&b, "Then test with:  ssh %s@%s", report.User, dest)
	}
	if len(report.Keys) >= 6 || (cfg.IdentitiesOnly == false && len(report.Keys) > 1) {
		b.WriteString("\n\nIf you have several keys, offer only one:\n\n")
		b.WriteString(hostBlock(report, cfg))
	}
	return strings.TrimSpace(b.String())
}

func suggestedKey(report *Report, cfg Config) string {
	for _, k := range report.Keys {
		if k.Path != "" && !strings.Contains(k.Path, " ") {
			p := strings.TrimSuffix(k.Path, ".pub")
			return p
		}
	}
	paths := identityPaths(cfg, nil)
	for _, p := range paths {
		ep := expandPath(p)
		if mode, exists, _ := fileMode(ep); exists && mode != 0 {
			return ep
		}
	}
	return ""
}

func hostBlock(report *Report, cfg Config) string {
	alias := report.Host
	if alias == "" {
		alias = report.Destination
	}
	hostname := valueOr(cfg.Hostname, report.Hostname, report.Host)
	user := report.User
	key := suggestedKey(report, cfg)
	if key == "" {
		key = "~/.ssh/id_ed25519"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Host %s\n", alias)
	if hostname != "" && hostname != alias {
		fmt.Fprintf(&b, "  HostName %s\n", hostname)
	}
	if user != "" {
		fmt.Fprintf(&b, "  User %s\n", user)
	}
	if report.Port > 0 && report.Port != 22 {
		fmt.Fprintf(&b, "  Port %d\n", report.Port)
	}
	fmt.Fprintf(&b, "  IdentityFile %s\n", key)
	b.WriteString("  IdentitiesOnly yes\n")
	return b.String()
}

func fail(report *Report, summary, next string) {
	report.Outcome = "failed"
	report.Summary = summary
	report.NextStep = strings.TrimSpace(next)
}

func firstFix(report *Report) string {
	for _, f := range report.Findings {
		if f.Severity == SevError && f.Fix != "" {
			return f.Fix
		}
	}
	for _, f := range report.Findings {
		if f.Fix != "" {
			return f.Fix
		}
	}
	return ""
}

func or(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func valueOr(vals ...string) string {
	return or(vals...)
}

func displayForge(name string) string {
	switch name {
	case "github":
		return "GitHub"
	case "gitlab":
		return "GitLab"
	case "bitbucket":
		return "Bitbucket"
	default:
		return "This git host"
	}
}
