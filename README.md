# sshwhy

Explain why an SSH connection failed.

`ssh -v` already has the answer, buried in dozens of debug lines. `sshwhy` runs the same OpenSSH client, then turns the result into a diagnosis and a next step: which keys were offered, which were rejected, whether permissions are wrong, whether the server closed the door after too many tries, or whether the host key changed.

```
$ sshwhy git@github.com

sshwhy
  destination  git@github.com
  resolved     git@github.com:22  (140.82.112.3)

checks
  ok     ~/.ssh permissions are 0700
  ok     Private key /home/sam/.ssh/id_ed25519 permissions are 0600
  ok     TCP connection to 140.82.112.3:22 succeeded
  error  The server rejected every key that was offered
         Keys offered:
           - /home/sam/.ssh/id_ed25519  ED25519  SHA256:abcde12345  rejected
           - /home/sam/.ssh/id_rsa  RSA  SHA256:fghij67890  (agent)  rejected
         Server accepts: publickey.

diagnosis
  Permission denied (publickey). None of the offered keys were accepted.

next step
  Copy the public key and add it to the server's authorized_keys (or to the git host):
    cat /home/sam/.ssh/id_ed25519.pub
    https://github.com/settings/keys
  Then test with:  ssh -T git@github.com
```

## Install

Requires [Go](https://go.dev/dl/) 1.23 or later:

```
go install github.com/minilan677-netizen/sshwhy@latest
```

Or download a binary from [Releases](https://github.com/minilan677-netizen/sshwhy/releases) and put it on your `PATH`.

From source:

```
git clone https://github.com/minilan677-netizen/sshwhy.git
cd sshwhy
go build -o sshwhy .
```

The tool calls the `ssh` binary already on your system (OpenSSH). It does not replace it.

## Usage

```
sshwhy git@github.com
sshwhy deploy@192.0.2.10
sshwhy -p 2222 -i ~/.ssh/id_ed25519 user@host
sshwhy --local git@github.com
sshwhy --json user@host
sshwhy -v user@host
```

Flags accept the same short letters as OpenSSH where that is useful: `-F`, `-i`, `-l`, `-p`, and `-o`.

| Flag | Meaning |
| --- | --- |
| `-F file` | Alternate SSH config file |
| `-i file` | Identity file (repeatable) |
| `-l user` | Username |
| `-p port` | Port |
| `--timeout 8` | TCP/connect timeout in seconds |
| `--local` | Check keys and permissions only, do not connect |
| `--json` | Machine-readable report |
| `-v` | Include the raw SSH client log |
| `--color auto` | `auto`, `always`, or `never` (also honors `NO_COLOR`) |
| `--version` | Print the version |

## What it diagnoses

- `~/.ssh` and private-key permissions OpenSSH will refuse
- Missing identity files
- DNS failures, connection refused, timeouts, and unreachable routes
- Host-key mismatch (`REMOTE HOST IDENTIFICATION HAS CHANGED`)
- Every public key the client offered, and whether the server accepted it
- `MaxAuthTries` / "Too many authentication failures" (often caused by too many keys in the agent)
- GitHub, GitLab, and Bitbucket succeeding even when they exit 1 because they do not offer a shell

When too many keys are the problem, `sshwhy` prints a ready-to-paste `~/.ssh/config` block with `IdentitiesOnly yes`.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Authentication works (or `--local` checks are clean) |
| 1 | A problem was found |
| 2 | Usage error or the tool itself failed |

`--json` writes the same report to stdout, so you can use it in scripts without scraping the text output.

## License

[MIT](LICENSE)
