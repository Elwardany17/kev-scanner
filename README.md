# KEV Scanner

Active recon + CISA KEV CVE verification for live targets.
Single file, zero external dependencies — Python 3.8+ and the standard library only.

## What it does

1. **Resolve** — layered DNS: `getaddrinfo` → `www.` fallback → DoH (Cloudflare / Google) → `nslookup`/`dig`/`host` subprocess
2. **Port scan** — TCP connect over `top20`, `top100` (default), or `all` port sets
3. **Service fingerprint** — banner grab per open port, protocol detect (SSH, FTP, SMTP, MySQL, PostgreSQL, RDP, SMB, LDAP, Redis, Memcached, MongoDB, VNC, HTTP/HTTPS), version extraction
4. **OS detection** — HTTP headers, SSH banner, service mix heuristics
5. **Common vuln checks**
   - anonymous FTP / LDAP
   - Redis / Memcached without auth
   - SMB1 enabled
   - default credentials on common login paths
   - exposed secrets: `.git`, `.env`, `.svn`, `.htpasswd`, `.aws/credentials`, `phpinfo()`, `server-status`, `actuator`, `swagger`, backups
   - directory listing
   - TLS: expired certs, weak versions
   - missing security headers, wildcard CORS
6. **KEV integration** — optional CISA CSV; matches discovered service products against known-exploited CVEs

## Requirements

- Python 3.8+
- No pip installs — stdlib only
- Linux / macOS / Windows

## Usage

```bash
# Basic recon
python3 kev_scanner.py https://target.example

# Full target with KEV CSV
python3 kev_scanner.py https://target.example --kev-csv known_exploited_vulnerabilities.csv

# 50 targets, 20 threads, JSON report
python3 kev_scanner.py targets.txt --threads 20 --json report.json

# Fast scan (20 ports, no POST)
python3 kev_scanner.py target.example --ports top20 --no-post

# Debug DNS resolution
python3 kev_scanner.py target.example --debug

# Force a specific DoH endpoint
python3 kev_scanner.py target.example --dns https://cloudflare-dns.com/dns-query

# Full port sweep
python3 kev_scanner.py target.example --ports all --verbose
