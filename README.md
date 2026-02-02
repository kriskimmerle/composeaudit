# composeaudit

**Docker Compose Security Auditor**

Static security analysis of `docker-compose.yml` files. Detects privileged containers, dangerous capabilities, Docker socket mounts, host namespace sharing, missing resource limits, hardcoded secrets, and more.

Zero dependencies. Stdlib only. Python 3.8+.

## Why?

Docker Compose files define your container security posture. Common misconfigurations silently create attack surfaces:

- **`privileged: true`** → container has full host access (effectively root on the host)
- **Docker socket mount** → container can control all other containers and the host
- **`network_mode: host`** → container shares the host's network stack
- **`cap_add: SYS_ADMIN`** → nearly equivalent to privileged mode
- **No resource limits** → a single container can exhaust host CPU/memory
- **Hardcoded secrets** → credentials exposed in version control

Existing tools like [dclint](https://github.com/zavoloklom/docker-compose-linter) focus on style and formatting. composeaudit focuses exclusively on **security**.

## Install

```bash
# Just copy the script
curl -o composeaudit.py https://raw.githubusercontent.com/kriskimmerle/composeaudit/main/composeaudit.py
chmod +x composeaudit.py

# Or clone
git clone https://github.com/kriskimmerle/composeaudit.git
```

## Usage

```bash
# Scan compose files in current directory
python3 composeaudit.py

# Scan a specific file
python3 composeaudit.py docker-compose.yml

# JSON output for CI
python3 composeaudit.py --json

# CI mode (exit 1 for HIGH, exit 2 for CRITICAL)
python3 composeaudit.py --ci

# Show all rules
python3 composeaudit.py --rules

# Verbose (include INFO findings)
python3 composeaudit.py -v
```

## Rules (15)

| Rule | Severity | Description |
|------|----------|-------------|
| CA001 | CRITICAL | Privileged mode (full host access) |
| CA002 | CRITICAL/HIGH | Dangerous capabilities (SYS_ADMIN, NET_ADMIN, ALL, etc.) |
| CA003 | CRITICAL/HIGH | Sensitive host path mounts (Docker socket, /etc, /proc, /sys, /dev) |
| CA004 | HIGH | Host network mode (shared network stack) |
| CA005 | HIGH | Host PID namespace (can see/signal host processes) |
| CA006 | HIGH | Host IPC namespace (shared memory with host) |
| CA007 | MEDIUM | No resource limits (CPU/memory) |
| CA008 | HIGH | Hardcoded secrets in environment variables |
| CA009 | MEDIUM | Image without explicit tag or using :latest |
| CA010 | LOW | No healthcheck configured |
| CA011 | MEDIUM | Running as root (no user specified or user: root) |
| CA012 | LOW | Writable root filesystem (read_only not set) |
| CA013 | MEDIUM | Ports bound to all interfaces (0.0.0.0) |
| CA014 | HIGH/INFO | Security options disabled (seccomp/AppArmor unconfined) |
| CA015 | INFO | No restart policy configured |

### Capabilities Knowledge Base

composeaudit recognizes 20 dangerous Linux capabilities including SYS_ADMIN, SYS_PTRACE, NET_ADMIN, NET_RAW, DAC_OVERRIDE, SYS_MODULE, BPF, and more — each with an explanation of why it's dangerous.

### Secret Detection

Detects hardcoded secrets in environment variables:
- Keys containing `PASSWORD`, `SECRET`, `TOKEN`, `API_KEY`, etc.
- GitHub PATs (`ghp_...`)
- OpenAI keys (`sk-...`, `sk-proj-...`)
- AWS access keys (`AKIA...`)
- Slack tokens (`xox[bpsa]-...`)
- Stripe keys (`sk_live_...`)
- Private key blocks

Secrets are **masked** in output — composeaudit never displays the actual credential values.

## Example Output

### Secure compose file
```
composeaudit — Docker Compose Security Audit

  Grade: A+  Risk: SAFE (0/100)
  Files scanned: 1  Services found: 1
  Findings: 0

  ✓ No security issues found
```

### Insecure compose file
```
composeaudit — Docker Compose Security Audit

  Grade: F  Risk: CRITICAL (100/100)
  Files scanned: 1  Services found: 1
  Findings: 12

  CRITICAL (3)
    [CA001] [danger] Container runs in privileged mode — has full host access
      docker-compose.yml:5
      → privileged: true
      ⚡ Remove privileged: true; use specific capabilities instead

    [CA002] [danger] ALL capabilities added — equivalent to privileged mode
      docker-compose.yml:7
      → cap_add: ALL
      ⚡ Add only the specific capabilities needed

    [CA003] [danger] Sensitive host path mounted: Docker socket — full host Docker control
      docker-compose.yml:9
      → /var/run/docker.sock:/var/run/docker.sock
      ⚡ Remove mount of /var/run/docker.sock or use read-only mode (:ro)
  ...
```

## CI Integration

### GitHub Actions

```yaml
- name: Audit Docker Compose security
  run: python3 composeaudit.py --ci
```

Exit codes:
- `0` — No HIGH or CRITICAL findings
- `1` — HIGH findings detected
- `2` — CRITICAL findings detected

### JSON output

```bash
python3 composeaudit.py --json | jq '.findings[] | select(.severity == "CRITICAL")'
```

## File Detection

When scanning a directory, composeaudit automatically finds files matching:
- `docker-compose.yml` / `docker-compose.yaml`
- `compose.yml` / `compose.yaml`
- `docker-compose.*.yml` variants (override, prod, dev, etc.)

## License

MIT
