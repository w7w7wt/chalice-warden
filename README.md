# chalice-warden

An Nginx log analyzer for self-hosted web servers, intended to run on a VM. Reads and places requests
as one of three possible categories:

- **Normal Traffic:** Average visitors and other non-malicious assets
- **Suspicious Traffic:** Scanners, exploit attempts, brute force attempts, etc.
- **Errors:** Cloudflare, Nginx, and Docker errors

> **Status:** Very early development

## Planned

### 1. Core Components
- Read log files and sort lines into categories
- Access & error log parsing
- Categorize log events into their three batches (Regular Traffic, Possible Threats, & Errors)
- Establish scanning/detection functionalities
- JSON output
- CLI summaries post-output

### 2. Terminal UI
- Interact with the tool from anywhere, and navigate output intuitively
- Filters, detail expands, per-IP grouping
- Possibly take inspiration from Wireshark’s design

### 3. Threat Intelligence
- Describe attacks and suspicious traffic
- Future-proof YAML config file for adding new flags/signatures
- Retrieve signatures from OWASP CRS
- Retrieve technique labels from MITRE ATT&CK
- Locate and match CVEs with CISA KEV and NVD, cached in SQLite
- Compare client IPs to AbuseIPDB and VirusTotal

### 4. Live Monitoring
- Run the tool continuously, and send alerts via Discord webhook in real time
- Instantiate Chalice Warden as a systemd service on the Bookstack VM
- Unprivileged user, read-only access to logs + native systemd hardening
- Live tailing that persists through log rotations and VM restarts
- Access to Cloudflared tunnel logs via file into the Errors category
- Discord webhooks
- Daily summary statistics separate from Cloudflare’s

### 5. Cloudflare Integration
- Catch edge cases and allow the tool to cover more ground
- Use GraphQL to see Cloudflare’s security events
- Automate blocking through Cloudflare’s IP list
- Dry run by default, whitelist, block expiry, rate limiting, and audit log

### 6. Polish & Touchups
- Making everything look nice and run a bit smoother
- Create the web dashboard
- Publish full documentation
- Push v1.0 to gitHub

### 7. Expansion
- Cover more aspects of my Homelab
- Create microservices/collectors to put on other machines so Chalice Warden can access their logs
- Read Wings logs
- Read Minecraft server logs
- Read Proxmox firewall  logs
- Integrate Wings, Minecraft, and Proxmox firewall filters

## For Devs

Currently Requires:
- Python 3.12+
- [uv](https://docs.astral.sh/uv/).

```bash
uv sync                    # create .venv and install everything
uv run pre-commit install  # run lint and secret checks on each commit
uv run chalice-warden --help

uv run pytest              # tests
uv run ruff check          # lint
uv run ruff format         # format
uv run mypy                # type check
```

## Privacy

Because real web server logs contain visitors' IP addresses, these logs
are run through the santizer and never committed.

`.gitignore` excludes `*.log`, and test files are created with
`scripts/sanitize_logs.py`, which swaps real addresses with
 `example.com`.

## License

[MIT](LICENSE)
