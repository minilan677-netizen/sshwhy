package main

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func sshBinary(opts Options) string {
	if opts.SSHBinary != "" {
		return opts.SSHBinary
	}
	return "ssh"
}

func runSSH(ctx context.Context, bin string, args ...string) (string, int, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
			err = nil
		} else {
			return buf.String(), -1, err
		}
	}
	return buf.String(), code, nil
}

func loadConfig(opts Options) (Config, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	args := []string{"-G"}
	args = append(args, sshCommonArgs(opts)...)
	args = append(args, opts.Destination)
	out, _, err := runSSH(ctx, sshBinary(opts), args...)
	if err != nil {
		return Config{}, out, err
	}
	return ParseConfig(out), out, nil
}

func sshCommonArgs(opts Options) []string {
	var args []string
	if opts.ConfigFile != "" {
		args = append(args, "-F", opts.ConfigFile)
	}
	for _, id := range opts.Identities {
		args = append(args, "-i", id)
	}
	if opts.User != "" {
		args = append(args, "-l", opts.User)
	}
	if opts.Port > 0 {
		args = append(args, "-p", strconv.Itoa(opts.Port))
	}
	if opts.KnownHosts != "" {
		args = append(args, "-o", "UserKnownHostsFile="+opts.KnownHosts)
	}
	for _, o := range opts.ExtraOptions {
		args = append(args, "-o", o)
	}
	return args
}

func runProbe(opts Options) (ProbeLog, string, int, error) {
	timeout := opts.TimeoutSec
	if timeout <= 0 {
		timeout = 8
	}
	// Allow the process a little longer than ConnectTimeout so we can
	// capture the client's own timeout message.
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeout+5)*time.Second)
	defer cancel()

	args := []string{"-vvv", "-T"}
	args = append(args, sshCommonArgs(opts)...)
	args = append(args,
		"-o", "BatchMode=yes",
		"-o", "PasswordAuthentication=no",
		"-o", "KbdInteractiveAuthentication=no",
		"-o", "PreferredAuthentications=publickey",
		"-o", "ConnectTimeout="+strconv.Itoa(timeout),
		"-o", "NumberOfPasswordPrompts=0",
		opts.Destination,
	)

	out, code, err := runSSH(ctx, sshBinary(opts), args...)
	lastRawLog = out
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			log := ParseVerbose(out)
			if log.ConnState == "" {
				log.ConnState = "timeout"
				log.ConnDetail = fmt.Sprintf("sshwhy stopped waiting after %d seconds", timeout+5)
			}
			return log, out, -1, nil
		}
		return ProbeLog{}, out, code, err
	}
	return ParseVerbose(out), out, code, nil
}

func lookupSSH(bin string) error {
	_, err := exec.LookPath(bin)
	if err != nil {
		return fmt.Errorf("cannot find %q in PATH; install OpenSSH and try again", bin)
	}
	return nil
}

func destinationParts(dest, userFlag string, portFlag int, cfg Config) (user, host string, port int) {
	user = cfg.User
	host = cfg.Hostname
	port = cfg.Port
	if port == 0 {
		port = 22
	}
	// Destination may be [user@]name; ssh -G already applied this, but
	// fall back if -G was skipped.
	if host == "" {
		u, h := splitDest(dest)
		if u != "" {
			user = u
		}
		host = h
	}
	if userFlag != "" {
		user = userFlag
	}
	if portFlag > 0 {
		port = portFlag
	}
	if user == "" {
		user = userFlag
	}
	return user, host, port
}

func splitDest(dest string) (user, host string) {
	dest = strings.TrimSpace(dest)
	if dest == "" {
		return "", ""
	}
	// user@host, but not an IPv6 literal in brackets.
	if strings.HasPrefix(dest, "[") {
		return "", dest
	}
	if i := strings.LastIndex(dest, "@"); i >= 0 {
		return dest[:i], dest[i+1:]
	}
	return "", dest
}
