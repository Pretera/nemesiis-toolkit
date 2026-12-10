# nemesiis-toolkit

Defensive command-line tools for responding to **NemesIIS** (**CVE-2026-142748**), a pre-authentication remote code execution vulnerability in ASP.NET on .NET Framework, reachable through Microsoft IIS. Microsoft released a fix on December 8, 2026. The vulnerability is being exploited in the wild.

nemesiis-toolkit helps defenders **discover** exposed endpoints, **hunt** through IIS logs for exploitation indicators, and **report** on patch status across a fleet. It is published by [Pretera](https://pretera.com), an offensive security firm, as open-source tooling for the community.

> **This tool is strictly defensive.** Its sole purpose is to **identify** systems that may be affected by CVE-2026-142748 so they can be **patched as instructed by Microsoft**. It never sends exploit traffic, payloads, traversal sequences, or anything that attempts to trigger the vulnerability. It makes no network calls other than the ones you ask for. It has no telemetry. This tool must only be used against systems you own or have explicit written authorisation to test.

## Credits

- **Discovery and research:** Adam Kues and Searchlight Cyber — [NemesIIS writeup](https://www.slcyber.io/research/nemesiis-writeup)
- **Exploitation indicators:** Huntress and Bitdefender
- **Fixed builds data:** Tenable FAQ (2026-12-09); Microsoft Security Update Guide is authoritative

## Recommended workflow

```
1. Discover    Find where IIS and ASP.NET are exposed
2. Host check  Run Test-NemesIIS.ps1 on each IIS server (baseline)
3. Patch       Install the December 2026 .NET Framework security update
4. Restart     Restart each server (not just IIS)
5. Verify      Run Test-NemesIIS.ps1 again (-Mode Verify)
6. Hunt        Search IIS logs for exploitation indicators
7. Report      Merge state files into a summary for the client
```

## Installation

### Prebuilt binaries

Download the latest release for your platform from the [Releases](https://github.com/pretera/nemesiis-toolkit/releases) page.

**Verify the download** against the `checksums-sha256.txt` file included in each release:

```bash
# Linux / macOS
shasum -a 256 -c checksums-sha256.txt

# Windows (PowerShell)
Get-FileHash nemesiis-toolkit-*.zip -Algorithm SHA256
# Compare with the hash in checksums-sha256.txt
```

### Build from source

Requires Go 1.22 or later.

```bash
git clone https://github.com/pretera/nemesiis-toolkit.git
cd nemesiis-toolkit
make build        # builds ./nemesiis-toolkit
make test         # runs all tests
make release-local  # cross-compiles for all platforms into dist/
```

## Commands

### `discover` — Find IIS and ASP.NET endpoints

Sends one ordinary `GET /` over HTTP and HTTPS to each target. Fingerprints from the response headers and cookies only. Does not follow redirects to other hosts. Accepts invalid TLS certificates but records that they were invalid.

**Discovery cannot tell whether a host is patched.** Only the PowerShell host check can determine patch status.

```bash
# Scan a list of hosts
nemesiis-toolkit discover 10.0.0.1 10.0.0.2 web.example.com

# From a file
nemesiis-toolkit discover -f targets.txt

# From stdin
cat targets.txt | nemesiis-toolkit discover -f -

# CIDR range with custom ports
nemesiis-toolkit discover -p 80,443,8080 10.0.1.0/24

# JSON output
nemesiis-toolkit discover -json 10.0.0.0/24
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `-f` | | File of targets (one per line; `-` for stdin) |
| `-p` | `80,443` | Comma-separated ports |
| `-c` | `20` | Concurrent requests |
| `-timeout` | `5s` | Per-request timeout |
| `-rate` | `0` | Max requests/second (0 = no limit) |
| `-json` | | JSON output |
| `-csv` | | CSV output |
| `-shodan` | | Shodan API key (also read from `SHODAN_API_KEY` env var) |
| `-shodan-query` | | Override the default Shodan search query |
| `-country` | | Append `country:XX` filter to Shodan query |
| `-org` | | Append `org:"..."` filter to Shodan query |
| `-net` | | Append `net:x.x.x.x/xx` filter to Shodan query |
| `-active` | | Also actively probe Shodan results (requires authorisation) |
| `-check` | | Run risk assessment probes on IIS/ASP.NET endpoints |

**Classification:** IIS with ASP.NET, IIS only, not IIS, or unreachable.

#### Shodan integration (passive)

When a Shodan API key is provided, discover queries the Shodan search API instead of actively probing targets. This is a passive data source — no hosts are contacted.

```bash
# Passive discovery via Shodan
nemesiis-toolkit discover -shodan YOUR_API_KEY

# Or via environment variable
export SHODAN_API_KEY=YOUR_API_KEY
nemesiis-toolkit discover -shodan ""

# Filter by country and organisation
nemesiis-toolkit discover -shodan YOUR_KEY -country US -org "Acme Corp"

# Filter by network range
nemesiis-toolkit discover -shodan YOUR_KEY -net 10.0.0.0/8

# Custom query
nemesiis-toolkit discover -shodan YOUR_KEY -shodan-query 'product:"Microsoft-IIS" port:8080'

# Passive discovery, then actively probe the results
nemesiis-toolkit discover -shodan YOUR_KEY -active
```

The default Shodan query is `product:"Microsoft-IIS" http.component:"asp.net"`. The `-country`, `-org`, and `-net` flags append filters to it.

**Shodan results are cached observations, not proof of current vulnerability.** A host that appeared in Shodan may have been patched, taken offline, or changed configuration since the last scan. Active scanning (`-active`) confirms the current state but requires authorisation from the asset owner.

#### Risk assessment (`-check`)

The `-check` flag sends two additional benign HTTP requests to each IIS/ASP.NET endpoint:

1. **Cookieless session test** — `GET /(S(test))/` is a standard ASP.NET URL format. If the server processes it like a normal request (same status code and similar response), legacy path handling is active, which the published exploit chain requires.
2. **Error page probe** — `GET /<random>.aspx` triggers ASP.NET error handling. If custom errors are off, the error page may reveal the .NET Framework version.

Neither request is exploit traffic — any browser makes these requests. The result is a **risk level**, not a definitive vulnerability verdict.

| Risk level | Meaning |
|------------|---------|
| `HIGH` | ASP.NET confirmed and cookieless sessions active (published chain reachable), or old IIS version (7.5/8.0/8.5), or .NET 2.0 runtime |
| `MEDIUM` | ASP.NET confirmed but no high-risk signals observed |
| `LOW` | IIS only (no ASP.NET indicators) |
| `N/A` | Not IIS |
| `UNKNOWN` | Host unreachable during check |

```bash
# Active scan with risk assessment
nemesiis-toolkit discover -check 10.0.0.1

# Shodan passive + active probes + risk assessment
nemesiis-toolkit discover -active -check -country US
```

**Risk assessment is not a substitute for the PowerShell host check.** A host classified as MEDIUM may still be vulnerable — it may just have a modern `targetFramework` that blocks the published chain but not all variants. Only `Test-NemesIIS.ps1` can read the `System.Web.dll` file version and give a definitive verdict.

**Limits:** Discovery relies on response headers. A reverse proxy or WAF that strips the `Server` header will cause a host to appear as "not IIS". ASP.NET indicators (`X-Powered-By`, `X-AspNet-Version`, cookies) may also be stripped. A host classified as "not IIS" may still run IIS behind a proxy.

### `check` — Web UI for single-host risk assessment

Starts a local web server with a browser-based interface for checking individual hosts. Enter a hostname or IP, acknowledge the authorisation disclaimer, and get a risk assessment with detailed findings.

```bash
# Start the web UI (default: http://127.0.0.1:8384)
nemesiis-toolkit check

# Custom listen address
nemesiis-toolkit check -listen 0.0.0.0:9090
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `-listen` | `127.0.0.1:8384` | Address to listen on |
| `-timeout` | `8s` | Per-request timeout for checks |

The web UI requires the user to acknowledge an authorisation disclaimer before scanning. It performs the same fingerprinting and risk assessment probes as `discover -check`, presented in a focused single-host report.

**Risk levels:** HIGH (published chain likely reachable), MEDIUM (ASP.NET confirmed, no high-risk signals), LOW (IIS only), N/A (not IIS), UNKNOWN (unreachable).

### `hunt` — Search IIS logs for exploitation indicators

Parses W3C extended log format. Reads the `#Fields:` header and maps columns by name, so it handles any field order. Works offline on any OS with exported log files. Streams — does not load whole files into memory.

```bash
# Search a directory of logs
nemesiis-toolkit hunt /path/to/iis/logs/

# Specific files, with time filter
nemesiis-toolkit hunt -since 2026-12-08 -until 2026-12-10 access.log

# Gzip-compressed logs
nemesiis-toolkit hunt logs/*.log.gz

# JSON output with limited samples
nemesiis-toolkit hunt -json -max-samples 5 /var/log/iis/
```

**Indicators:**

| ID | Description |
|----|-------------|
| `WINSXS_ASPX` | Request for an `.aspx` file under a `WinSxS` path |
| `PATH_TRAVERSAL` | Three or more consecutive `/.../` path segments |
| `LONG_URI_DOTS` | URI stem longer than 250 characters with a run of three or more dots |
| `UNICODE_SMUGGLE` | Unicode right double quotation mark (U+201D) or line separator (U+2028) in the URL, raw or encoded |
| `COOKIELESS_COMBO` | Cookieless-session token (`/(X(...))/` or `/(S(...))/)` combined with another indicator |
| `DROP_FILE_GET` | GET for `/o_` followed by six lowercase alphanumeric characters and `.txt` |
| `NEMESIIS_MARKER` | `NEMESIIS-RCE`, `NEMESIIS-CMD-BEGIN`, or `NEMESIIS-CMD-END` |
| `WINSXS_CORRELATION` | Same client IP requesting two or more different WinSxS paths within two seconds |

An empty User-Agent raises the severity of a match but is not a match on its own.

**The HTTP status code is not used to determine whether an exploitation attempt succeeded.** A `404` or `500` does not mean the attack failed — the vulnerability can succeed regardless of the returned status.

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `-since` | | Only lines on or after this date (YYYY-MM-DD) |
| `-until` | | Only lines on or before this date (YYYY-MM-DD) |
| `-max-samples` | `10` | Max sample lines per indicator (0 = unlimited) |
| `-json` | | JSON output |
| `-csv` | | CSV output |

**Limits:** The indicator list covers the published attack chain and known post-exploitation patterns. It will not detect novel variants that use different paths or encodings. Absence of indicators does not prove a server was not compromised.

### `report` — Merge state files into a summary

Reads the JSON state files written by `Test-NemesIIS.ps1` (baseline from `-Mode Check` and post-patch from `-Mode Verify`). Pairs results by `ComputerName` and shows before/after verdicts, DLL versions, restart status, legacy-path-handling application counts, and hunt indicator counts.

```bash
# From specific files
nemesiis-toolkit report NemesIIS-state.json NemesIIS-state.verify.json

# From a directory of state files
nemesiis-toolkit report ./state-files/

# Markdown for a report
nemesiis-toolkit report -format markdown ./state-files/

# JSON for automation
nemesiis-toolkit report -format json ./state-files/
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `-format` | `table` | Output format: `table`, `markdown`, `csv`, `json` |

**Totals:** Hosts protected, hosts still needing action, hosts with possible compromise indicators.

### `version`

```bash
nemesiis-toolkit version
# nemesiis-toolkit v1.0.0 (commit abc1234, built 2026-12-10T00:00:00Z)
```

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Nothing needing action |
| `1` | Findings that need action (exposed ASP.NET for `discover`, indicator matches for `hunt`, unprotected hosts for `report`) |
| `2` | Usage or input error |

## PowerShell host check

The `scripts/Test-NemesIIS.ps1` script is the host-level checker. It runs on each Windows IIS server locally or via WinRM and audits:

- IIS installation and W3SVC state
- ASP.NET registration
- `System.Web.dll` file versions against the fixed builds
- Per-application `httpRuntime targetFramework` (legacy path handling)
- Pending reboots and stale worker processes
- Optional: exploitation indicators in IIS logs and `C:\Windows\Temp`

```powershell
# Baseline check (local server)
.\Test-NemesIIS.ps1

# Remote servers with hunt
.\Test-NemesIIS.ps1 -ComputerName web01,web02 -Hunt -LogDays 14

# Verify after patching
.\Test-NemesIIS.ps1 -Mode Verify -ComputerName web01,web02
```

## Fixed System.Web.dll builds

Source: Tenable FAQ, 2026-12-09. Microsoft's Security Update Guide for CVE-2026-142748 is authoritative.

| .NET Framework | Fixed build |
|----------------|-------------|
| 4.8.1 | 4.8.9366.0 |
| 4.8.1 (Windows 11 26H2) | 4.8.10011.0 |
| 4.8 | 4.8.4813.0 |
| 4.6.2 to 4.7.2 | 4.7.4152.0 |
| 3.5 | 2.0.50727.8990, .9077, or .9192 (by Windows version) |

**Not affected:** ASP.NET Core and .NET 5 or later.

## Dependencies

Standard library only. No third-party dependencies.

## Licence

[MIT](LICENSE)

## Project layout

```
cmd/nemesiis-toolkit/main.go     CLI entry point
internal/discover/               IIS/ASP.NET endpoint discovery and risk checks
internal/hunt/                   IIS log indicator hunting
internal/report/                 State file merging and reporting
internal/refdata/                Fixed builds, indicator definitions
internal/web/                    Web UI for single-host check
scripts/Test-NemesIIS.ps1        PowerShell host checker
testdata/                        Synthetic test fixtures
```
