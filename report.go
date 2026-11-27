package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	ansiReset  = "\033[0m"
	ansiBold   = "\033[1m"
	ansiRed    = "\033[31m"
	ansiGreen  = "\033[32m"
	ansiYellow = "\033[33m"
	ansiDim    = "\033[2m"
	ansiCyan   = "\033[36m"
)

func paint(enabled bool, code, s string) string {
	if !enabled {
		return s
	}
	return code + s + ansiReset
}

func WriteReport(w io.Writer, report *Report, asJSON, color, verbose bool, rawLog string) error {
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}

	c := color
	if os.Getenv("NO_COLOR") != "" {
		c = false
	}

	fmt.Fprintln(w, paint(c, ansiBold, "sshwhy"))
	fmt.Fprintf(w, "  destination  %s\n", report.Destination)
	resolved := formatHostPort(valueOr(report.Hostname, report.Host), report.Port)
	if report.User != "" {
		resolved = report.User + "@" + resolved
	}
	if report.Address != "" && report.Address != report.Hostname && report.Address != report.Host {
		resolved += "  (" + report.Address + ")"
	}
	fmt.Fprintf(w, "  resolved     %s\n", resolved)
	fmt.Fprintln(w)

	fmt.Fprintln(w, paint(c, ansiBold, "checks"))
	for _, f := range report.Findings {
		label, code := severityLabel(f.Severity)
		fmt.Fprintf(w, "  %s  %s\n", paint(c, code, label), f.Title)
		if f.Detail != "" {
			for _, line := range strings.Split(f.Detail, "\n") {
				fmt.Fprintf(w, "         %s\n", paint(c, ansiDim, line))
			}
		}
	}
	fmt.Fprintln(w)

	fmt.Fprintln(w, paint(c, ansiBold, "diagnosis"))
	fmt.Fprintf(w, "  %s\n", paint(c, outcomeColor(c, report.Outcome), report.Summary))
	if report.NextStep != "" {
		fmt.Fprintln(w)
		fmt.Fprintln(w, paint(c, ansiBold, "next step"))
		for _, line := range strings.Split(report.NextStep, "\n") {
			fmt.Fprintf(w, "  %s\n", line)
		}
	}
	if verbose && rawLog != "" {
		fmt.Fprintln(w)
		fmt.Fprintln(w, paint(c, ansiBold, "ssh log"))
		for _, line := range strings.Split(strings.TrimRight(rawLog, "\n"), "\n") {
			fmt.Fprintf(w, "  %s\n", paint(c, ansiDim, line))
		}
	}
	return nil
}

func severityLabel(s Severity) (string, string) {
	switch s {
	case SevError:
		return "error", ansiRed
	case SevWarning:
		return "warn ", ansiYellow
	case SevOK:
		return "ok   ", ansiGreen
	default:
		return "info ", ansiCyan
	}
}

func outcomeColor(color bool, outcome string) string {
	if !color {
		return ""
	}
	if outcome == "ok" {
		return ansiGreen
	}
	return ansiRed
}

func exitCode(report *Report, err error) int {
	if err != nil {
		return 2
	}
	if report == nil {
		return 2
	}
	if report.Outcome == "ok" {
		return 0
	}
	// local-only with errors is a failure; local-only without errors is ok.
	if report.Outcome == "local-only" && !report.hasError() {
		return 0
	}
	return 1
}
