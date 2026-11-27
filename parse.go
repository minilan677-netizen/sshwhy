package main

import (
	"bufio"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Config is the effective client configuration from `ssh -G`.
type Config struct {
	User            string
	Hostname        string
	Port            int
	IdentityFiles   []string
	IdentitiesOnly  bool
	KnownHostsFiles []string
	HostKeyAlias    string
	ProxyJump       string
	AppliedFrom     string
}

// ParseConfig parses the output of `ssh -G destination`.
func ParseConfig(output string) Config {
	cfg := Config{Port: 22}
	seenIdent := map[string]bool{}
	seenKnown := map[string]bool{}
	scanner := bufio.NewScanner(strings.NewReader(output))
	// ssh -G lines can be long (algorithms lists)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		key, val, ok := strings.Cut(line, " ")
		if !ok {
			key = line
			val = ""
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		switch key {
		case "user":
			cfg.User = val
		case "hostname":
			cfg.Hostname = val
		case "port":
			if p, err := strconv.Atoi(val); err == nil && p > 0 {
				cfg.Port = p
			}
		case "identityfile":
			if val != "" && !seenIdent[val] {
				seenIdent[val] = true
				cfg.IdentityFiles = append(cfg.IdentityFiles, val)
			}
		case "identitiesonly":
			cfg.IdentitiesOnly = isSSHYes(val)
		case "userknownhostsfile":
			for _, f := range strings.Fields(val) {
				if !seenKnown[f] {
					seenKnown[f] = true
					cfg.KnownHostsFiles = append(cfg.KnownHostsFiles, f)
				}
			}
		case "hostkeyalias":
			cfg.HostKeyAlias = val
		case "proxyjump":
			cfg.ProxyJump = val
		}
	}
	return cfg
}

func isSSHYes(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "yes", "true", "1":
		return true
	default:
		return false
	}
}

// KeyOffer is a key mentioned in verbose SSH output.
type KeyOffer struct {
	Path      string
	Type      string
	SHA256    string
	FromAgent bool
	Accepted  bool
	Offered   bool
}

// ProbeLog is a structured view of `ssh -v` output.
type ProbeLog struct {
	ConnectingHost string
	Address        string
	Port           int
	ConnState      string // established, refused, timeout, unreachable, dns, reset, unknown
	ConnDetail     string
	RemoteVersion  string
	AuthUser       string
	AuthMethods    []string
	Offers         []KeyOffer
	Accepted       *KeyOffer
	AuthSucceeded  bool
	AuthMethod     string
	PermissionDen  bool
	PermDeniedAlgs []string
	TooManyAuth    bool
	HostKeyChanged bool
	HostKeyFailed  bool
	UnprotectedKey string
	GitForgeOK     bool
	GitForgeUser   string
	GitForgeName   string // github, gitlab, bitbucket
	ErrorLine      string
	Disconnect     string
}

// ParseVerbose parses stderr/stdout from a verbose SSH client invocation.
func ParseVerbose(output string) ProbeLog {
	log := ProbeLog{}
	offers := map[string]int{} // fingerprint or path -> index in log.Offers

	indexOf := func(k KeyOffer) int {
		id := k.SHA256
		if id == "" {
			id = k.Path
		}
		if i, ok := offers[id]; ok {
			return i
		}
		i := len(log.Offers)
		log.Offers = append(log.Offers, k)
		if id != "" {
			offers[id] = i
		}
		return i
	}

	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimRight(raw, "\r")
		trim := strings.TrimSpace(line)
		lower := strings.ToLower(trim)

		// Strip debug prefixes for some matches, keep original for extractors.
		debugBody := trim
		if body, ok := cutDebugPrefix(trim); ok {
			debugBody = body
		}

		switch {
		case strings.HasPrefix(debugBody, "Connecting to "):
			host, addr, port := parseConnectingTo(debugBody)
			log.ConnectingHost = host
			if addr != "" {
				log.Address = addr
			}
			if port > 0 {
				log.Port = port
			}

		case strings.HasPrefix(debugBody, "Connection established."):
			log.ConnState = "established"

		case strings.Contains(lower, "connection timed out") || strings.Contains(lower, "connect timeout") || strings.Contains(lower, "operation timed out"):
			log.ConnState = "timeout"
			log.ConnDetail = firstSSHError(trim)

		case strings.Contains(lower, "connection refused"):
			log.ConnState = "refused"
			log.ConnDetail = firstSSHError(trim)

		case strings.Contains(lower, "network is unreachable") || strings.Contains(lower, "no route to host"):
			log.ConnState = "unreachable"
			log.ConnDetail = firstSSHError(trim)

		case strings.Contains(lower, "connection reset"):
			log.ConnState = "reset"
			log.ConnDetail = firstSSHError(trim)

		case strings.Contains(lower, "could not resolve hostname") || strings.Contains(lower, "name or service not known") || strings.Contains(lower, "nodename nor servname"):
			log.ConnState = "dns"
			log.ConnDetail = firstSSHError(trim)

		case strings.HasPrefix(debugBody, "Remote protocol version"):
			log.RemoteVersion = strings.TrimSpace(strings.TrimPrefix(debugBody, "Remote protocol version"))
			if log.ConnState == "" {
				log.ConnState = "established"
			}

		case strings.HasPrefix(debugBody, "Authenticating to "):
			user, addr, port := parseAuthenticatingTo(debugBody)
			if user != "" {
				log.AuthUser = user
			}
			// "Authenticating to host:port" uses the hostname, not the
			// resolved IP already captured from "Connecting to".
			if addr != "" && log.Address == "" {
				log.Address = addr
			}
			if port > 0 && log.Port == 0 {
				log.Port = port
			}

		case strings.HasPrefix(debugBody, "Offering public key:") || strings.HasPrefix(debugBody, "Offering"):
			if k, ok := parseKeyLine(debugBody); ok {
				k.Offered = true
				i := indexOf(k)
				log.Offers[i].Offered = true
				if k.Path != "" {
					log.Offers[i].Path = k.Path
				}
				if k.Type != "" {
					log.Offers[i].Type = k.Type
				}
				if k.SHA256 != "" {
					log.Offers[i].SHA256 = k.SHA256
				}
				if k.FromAgent {
					log.Offers[i].FromAgent = true
				}
			}

		case strings.HasPrefix(debugBody, "Server accepts key:") || strings.HasPrefix(debugBody, "Server accepted key:"):
			if k, ok := parseKeyLine(debugBody); ok {
				i := indexOf(k)
				log.Offers[i].Accepted = true
				log.Offers[i].Offered = true
				accepted := log.Offers[i]
				log.Accepted = &accepted
			}

		case strings.HasPrefix(debugBody, "Authentications that can continue:"):
			methods := strings.TrimSpace(strings.TrimPrefix(debugBody, "Authentications that can continue:"))
			log.AuthMethods = splitMethods(methods)

		case strings.HasPrefix(debugBody, "Authentication succeeded"):
			log.AuthSucceeded = true
			method := strings.TrimPrefix(debugBody, "Authentication succeeded")
			log.AuthMethod = strings.Trim(method, " .()")

		case strings.Contains(trim, "You've successfully authenticated") || strings.Contains(trim, "You have successfully authenticated"):
			log.GitForgeOK = true
			log.AuthSucceeded = true
			log.GitForgeUser, log.GitForgeName = parseGitForgeHello(trim)

		case strings.Contains(lower, "too many authentication failures") || strings.Contains(lower, "too many authentication"):
			log.TooManyAuth = true

		case strings.Contains(trim, "REMOTE HOST IDENTIFICATION HAS CHANGED") || strings.Contains(lower, "remote host identification has changed"):
			log.HostKeyChanged = true

		case strings.Contains(lower, "host key verification failed"):
			log.HostKeyFailed = true

		case strings.Contains(trim, "UNPROTECTED PRIVATE KEY FILE") || strings.Contains(lower, "unprotected private key file"):
			// next lines usually have the path; also try this line
			if p := extractQuotedPath(trim); p != "" {
				log.UnprotectedKey = p
			}

		case strings.HasPrefix(lower, "permissions ") && strings.Contains(lower, "are too open"):
			if p := extractQuotedPath(trim); p != "" {
				log.UnprotectedKey = p
			}

		case strings.Contains(lower, "permission denied"):
			log.PermissionDen = true
			log.PermDeniedAlgs = parseDeniedMethods(trim)
			if log.ErrorLine == "" {
				log.ErrorLine = trim
			}

		case strings.HasPrefix(debugBody, "Received disconnect") || strings.HasPrefix(lower, "disconnected from"):
			log.Disconnect = debugBody

		case strings.HasPrefix(lower, "ssh:"):
			if log.ErrorLine == "" {
				log.ErrorLine = trim
			}
			classifySSHError(&log, trim)
		}
	}

	return log
}

func cutDebugPrefix(line string) (string, bool) {
	for _, p := range []string{"debug1: ", "debug2: ", "debug3: ", "debug: "} {
		if strings.HasPrefix(line, p) {
			return strings.TrimSpace(line[len(p):]), true
		}
	}
	return line, false
}

func parseConnectingTo(body string) (host, addr string, port int) {
	// Connecting to github.com [140.82.112.3] port 22.
	// Connecting to 127.0.0.1 [127.0.0.1] port 2222.
	body = strings.TrimPrefix(body, "Connecting to ")
	body = strings.TrimSuffix(body, ".")
	hostPart, rest, ok := strings.Cut(body, " ")
	if !ok {
		return strings.TrimSpace(body), "", 0
	}
	host = hostPart
	rest = strings.TrimSpace(rest)
	if strings.HasPrefix(rest, "[") {
		inside, after, found := strings.Cut(rest[1:], "]")
		if found {
			addr = inside
			after = strings.TrimSpace(after)
			if strings.HasPrefix(after, "port ") {
				port, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(after, "port ")))
			}
		}
	}
	return host, addr, port
}

func parseAuthenticatingTo(body string) (user, addr string, port int) {
	// Authenticating to github.com:22 as 'git'
	body = strings.TrimPrefix(body, "Authenticating to ")
	dest, as, ok := strings.Cut(body, " as ")
	if ok {
		user = strings.Trim(strings.TrimSpace(as), "'\"")
	}
	dest = strings.TrimSpace(dest)
	host, portStr, err := net.SplitHostPort(dest)
	if err == nil {
		addr = host
		port, _ = strconv.Atoi(portStr)
		return user, addr, port
	}
	return user, dest, 0
}

func parseKeyLine(body string) (KeyOffer, bool) {
	// Offering public key: /path/id_ed25519 ED25519 SHA256:xxxx agent
	// Server accepts key: /path/id_ed25519 ED25519 SHA256:xxxx
	body = strings.TrimSpace(body)
	for _, p := range []string{"Offering public key:", "Offering pubkey:", "Offering:", "Server accepts key:", "Server accepted key:"} {
		if strings.HasPrefix(body, p) {
			body = strings.TrimSpace(body[len(p):])
			break
		}
	}
	if body == "" {
		return KeyOffer{}, false
	}
	k := KeyOffer{}
	if strings.Contains(body, " agent") || strings.HasSuffix(body, " agent") || strings.Contains(body, " agent ") {
		k.FromAgent = true
	}
	fields := strings.Fields(body)
	if len(fields) == 0 {
		return KeyOffer{}, false
	}
	// path is first field unless it is a bare type (rare)
	k.Path = fields[0]
	for _, f := range fields[1:] {
		switch {
		case strings.HasPrefix(f, "SHA256:"):
			k.SHA256 = f
		case f == "agent" || f == "explicit" || f == "explicit-agent":
			if f == "agent" || f == "explicit-agent" {
				k.FromAgent = true
			}
		case isKeyType(f):
			k.Type = f
		}
	}
	return k, k.Path != ""
}

func isKeyType(s string) bool {
	switch s {
	case "RSA", "DSA", "ECDSA", "ED25519", "ED25519-SK", "ECDSA-SK", "XMSS",
		"ssh-rsa", "ssh-ed25519", "ssh-dss", "ecdsa-sha2-nistp256",
		"ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
		return true
	default:
		return false
	}
}

func splitMethods(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	seen := map[string]bool{}
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

func parseGitForgeHello(line string) (user, forge string) {
	lower := strings.ToLower(line)
	switch {
	case strings.Contains(lower, "github"):
		forge = "github"
	case strings.Contains(lower, "gitlab"):
		forge = "gitlab"
	case strings.Contains(lower, "bitbucket"):
		forge = "bitbucket"
	default:
		forge = "git"
	}
	// Hi username! You've successfully authenticated...
	if strings.HasPrefix(line, "Hi ") {
		rest := strings.TrimPrefix(line, "Hi ")
		name, _, found := strings.Cut(rest, "!")
		if found {
			return strings.TrimSpace(name), forge
		}
	}
	// Welcome to GitLab, @username!
	if i := strings.Index(line, "@"); i >= 0 {
		rest := line[i+1:]
		name, _, _ := strings.Cut(rest, "!")
		name, _, _ = strings.Cut(name, " ")
		return strings.TrimSpace(name), forge
	}
	return "", forge
}

func parseDeniedMethods(line string) []string {
	// Permission denied (publickey).
	// Permission denied (publickey,password).
	start := strings.LastIndex(line, "(")
	end := strings.LastIndex(line, ")")
	if start >= 0 && end > start {
		return splitMethods(line[start+1 : end])
	}
	return nil
}

func extractQuotedPath(line string) string {
	start := strings.Index(line, "'")
	end := strings.LastIndex(line, "'")
	if start >= 0 && end > start {
		return line[start+1 : end]
	}
	start = strings.Index(line, `"`)
	end = strings.LastIndex(line, `"`)
	if start >= 0 && end > start {
		return line[start+1 : end]
	}
	return ""
}

func firstSSHError(line string) string {
	if i := strings.Index(strings.ToLower(line), "ssh:"); i >= 0 {
		return strings.TrimSpace(line[i:])
	}
	return line
}

func classifySSHError(log *ProbeLog, line string) {
	if log.ConnState != "" && log.ConnState != "unknown" {
		return
	}
	lower := strings.ToLower(line)
	switch {
	case strings.Contains(lower, "connection refused"):
		log.ConnState = "refused"
	case strings.Contains(lower, "timed out") || strings.Contains(lower, "timeout"):
		log.ConnState = "timeout"
	case strings.Contains(lower, "unreachable") || strings.Contains(lower, "no route"):
		log.ConnState = "unreachable"
	case strings.Contains(lower, "could not resolve") || strings.Contains(lower, "name or service") || strings.Contains(lower, "nodename nor servname"):
		log.ConnState = "dns"
	case strings.Contains(lower, "connection reset"):
		log.ConnState = "reset"
	}
	if log.ConnDetail == "" {
		log.ConnDetail = line
	}
}

func formatHostPort(host string, port int) string {
	if port <= 0 {
		port = 22
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return fmt.Sprintf("[%s]:%d", host, port)
	}
	return fmt.Sprintf("%s:%d", host, port)
}
