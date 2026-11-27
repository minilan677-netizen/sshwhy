package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

var version = "0.1.0"

type identityFlags []string

func (i *identityFlags) String() string { return strings.Join(*i, ",") }
func (i *identityFlags) Set(v string) error {
	*i = append(*i, v)
	return nil
}

type optionFlags []string

func (o *optionFlags) String() string { return strings.Join(*o, ",") }
func (o *optionFlags) Set(v string) error {
	*o = append(*o, v)
	return nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sshwhy", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var identities identityFlags
	var extra optionFlags
	config := fs.String("F", "", "use an alternate SSH config file")
	fs.Var(&identities, "i", "identity file (can be repeated)")
	user := fs.String("l", "", "username")
	port := fs.Int("p", 0, "port")
	timeout := fs.Int("timeout", 8, "connection timeout in seconds")
	local := fs.Bool("local", false, "run local checks only, do not connect")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	verbose := fs.Bool("v", false, "include the raw SSH client log")
	showVersion := fs.Bool("version", false, "print the version and exit")
	color := fs.String("color", "auto", "color output: auto, always, or never")
	sshBin := fs.String("ssh", "ssh", "SSH client binary")
	knownHosts := fs.String("known-hosts", "", "override UserKnownHostsFile")
	fs.Var(&extra, "o", "extra ssh -o option (can be repeated)")

	fs.Usage = func() {
		fmt.Fprintf(stderr, `sshwhy — explain why an SSH connection fails.

Usage:
  sshwhy [flags] destination

Examples:
  sshwhy git@github.com
  sshwhy deploy@192.0.2.10
  sshwhy -p 2222 -i ~/.ssh/id_ed25519 user@host
  sshwhy --local git@github.com
  sshwhy --json user@host

Flags:
`)
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if *showVersion {
		fmt.Fprintf(stdout, "sshwhy %s\n", version)
		return 0
	}
	dest := fs.Arg(0)
	if dest == "" {
		fs.Usage()
		return 2
	}

	opts := Options{
		Destination:  dest,
		ConfigFile:   *config,
		Identities:   identities,
		User:         *user,
		Port:         *port,
		TimeoutSec:   *timeout,
		LocalOnly:    *local,
		SSHBinary:    *sshBin,
		KnownHosts:   *knownHosts,
		ExtraOptions: extra,
	}

	report, raw, err := diagnoseWithLog(opts)
	if err != nil {
		fmt.Fprintf(stderr, "sshwhy: %v\n", err)
		return 2
	}

	wantColor := false
	switch strings.ToLower(*color) {
	case "always", "on", "yes":
		wantColor = true
	case "never", "off", "no":
		wantColor = false
	default:
		if f, ok := stdout.(*os.File); ok {
			wantColor = isTTY(f) && os.Getenv("NO_COLOR") == ""
		}
	}

	if err := WriteReport(stdout, report, *asJSON, wantColor, *verbose, raw); err != nil {
		fmt.Fprintf(stderr, "sshwhy: %v\n", err)
		return 2
	}
	return exitCode(report, nil)
}

func diagnoseWithLog(opts Options) (*Report, string, error) {
	// Re-run probe capture is already inside Diagnose; pull the log only
	// when needed by wrapping. Diagnose currently discards the raw log.
	// We keep a thin wrapper that stores it.
	lastRawLog = ""
	report, err := Diagnose(opts)
	return report, lastRawLog, err
}

// lastRawLog is set by runProbe so -v can print it. Diagnose is single-threaded.
var lastRawLog string
