package main

// Severity ranks a finding. "error" is a likely cause of failure.
type Severity string

const (
	SevError   Severity = "error"
	SevWarning Severity = "warning"
	SevInfo    Severity = "info"
	SevOK      Severity = "ok"
)

// Finding is one check or diagnosis step shown to the user.
type Finding struct {
	ID       string   `json:"id"`
	Severity Severity `json:"severity"`
	Title    string   `json:"title"`
	Detail   string   `json:"detail,omitempty"`
	Fix      string   `json:"fix,omitempty"`
}

// KeyAttempt is a public key the client offered, or would have offered.
type KeyAttempt struct {
	Path      string `json:"path"`
	Type      string `json:"type,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	FromAgent bool   `json:"from_agent,omitempty"`
	Result    string `json:"result"` // accepted, rejected, skipped, local-only
}

// Report is the full diagnosis for one destination.
type Report struct {
	Destination string       `json:"destination"`
	User        string       `json:"user,omitempty"`
	Host        string       `json:"host,omitempty"`
	Hostname    string       `json:"hostname,omitempty"`
	Port        int          `json:"port"`
	Address     string       `json:"address,omitempty"`
	ConfigHost  string       `json:"config_host,omitempty"`
	Outcome     string       `json:"outcome"` // ok, failed, local-only
	Summary     string       `json:"summary"`
	NextStep    string       `json:"next_step,omitempty"`
	Findings    []Finding    `json:"findings"`
	Keys        []KeyAttempt `json:"keys,omitempty"`
	AuthMethods []string     `json:"auth_methods,omitempty"`
}

// Options controls a diagnosis run.
type Options struct {
	Destination  string
	ConfigFile   string
	Identities   []string
	User         string
	Port         int
	TimeoutSec   int
	LocalOnly    bool
	SSHBinary    string
	KnownHosts   string
	ExtraOptions []string
}

func (r *Report) add(f Finding) {
	r.Findings = append(r.Findings, f)
}

func (r *Report) hasError() bool {
	for _, f := range r.Findings {
		if f.Severity == SevError {
			return true
		}
	}
	return false
}
