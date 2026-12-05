
# LogSentinel

[![CI](https://github.com/gustavobergercangiani/logsentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/gustavobergercangiani/logsentinel/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)

**English** | [Português (Brasil)](README.pt-BR.md)

A Python-based SSH log analyzer for detecting suspected brute-force attacks and checking the reputation of suspicious IP addresses using AbuseIPDB.

## About the project

I developed this project as part of my Information Security studies to gain practical experience in log analysis, event correlation, Python automation and Threat Intelligence.

During development, I used AI assistance, studied how the code works and performed local tests to validate the tool's functionality.

The idea behind LogSentinel is to automate a common security analysis task: identifying repeated authentication failures in log files. Instead of reviewing each line manually, the tool extracts failed login events, groups them by IP address and reports activity that meets a configurable detection threshold.

The project focuses on Blue Team operations, log analysis and Threat Intelligence. External lookups are optional, and the detection engine works offline without an API key.

## How it works

1. The parser uses regular expressions (`re`) to extract timestamps, IP addresses and usernames from OpenSSH `Failed password` messages.
2. The detection engine groups failed login events by IP address, sorts them chronologically and applies a sliding window of 120 seconds. Six or more failures within this interval trigger a suspected brute-force incident.
3. Detection windows that share events are merged into a single incident to avoid duplicate alerts. Reports include the total number of grouped failures and the peak count within a single window.
4. When `--enrich` is enabled, the tool queries AbuseIPDB for public IP reputation data, including abuse confidence score, country, ISP and reports. Each IP is queried only once per execution.
5. Detected incidents are displayed in the terminal and exported to JSON and CSV files.

## Requirements

- Python 3.10 or later
- `requests` and `python-dotenv` for API enrichment and running the complete test suite

## Installation

```bash
git clone https://github.com/gustavobergercangiani/logsentinel.git
cd logsentinel
python -m venv .venv
```

Activate the virtual environment:

- Windows (PowerShell): `.\.venv\Scripts\Activate.ps1`
- Windows (CMD): `.venv\Scripts\activate.bat`
- Linux/macOS: `source .venv/bin/activate`

Install the dependencies:

```bash
python -m pip install -r requirements.txt
```

If the `python` command is not recognized on Windows, try using `py` to create the virtual environment.

If Git is not installed, you can also download the repository as a ZIP file, extract it and run the commands from the project directory.

## Quick start (without API)

```bash
python logsentinel.py samples/auth.log --year 2026
```

Expected output:

```text
Lines: 17 | Parsed failures: 15 | Incidents: 2
[HIGH] 203.0.113.42 | 7 failures | peak: 7/120s | TI: disabled
[HIGH] 198.51.100.17 | 6 failures | peak: 6/120s | TI: disabled
Reports: reports/incidents.json, reports/incidents.csv
```

Path separators may vary depending on the operating system.

The sample IP addresses belong to ranges reserved for documentation and do not represent real attacks.

The `samples/normal.log` file contains events that do not meet the detection threshold.

```bash
python logsentinel.py samples/normal.log --year 2026
```

## Threat Intelligence (optional)

1. Create an account at [AbuseIPDB](https://www.abuseipdb.com/) and generate an API key.
2. Copy `.env.example` to `.env` in the project root directory and enter your own API key.

```dotenv
ABUSEIPDB_API_KEY=
```

3. Run the tool with an authorized log file and the `--enrich` option:

```bash
python logsentinel.py samples/auth.log --year 2026 --enrich
```

The sample IP addresses are reserved for documentation and will return `non_public_ip` without making external requests.

To validate the actual API integration, use logs containing public IP addresses that you are authorized to analyze.

Automated tests simulate successful API responses, network errors and rate limits.

Threat Intelligence enrichment does not change the detection rule. An IP address with no abuse reports may still trigger an alert, and a high reputation score does not prove that the IP owner carried out an attack.

LogSentinel does not submit abuse reports or block IP addresses.

API lookups share suspicious IP addresses with a third-party service. Make sure this is permitted by your environment's security and privacy policies.

## Command-line options

| Option | Description |
| --- | --- |
| `--min-attempts 6` | Minimum failed login attempts per window. |
| `--window-seconds 120` | Window duration in seconds, including its boundaries. |
| `--year 2026` | Year for traditional syslog entries without a year. |
| `--utc-offset=-03:00` | Fixed timezone offset for entries without one (default: UTC). |
| `--output reports` | Output directory. |
| `--enrich` | Enables external IP reputation lookups. |
| `--help` | Displays the available command-line options. |

Examples:

```bash
python logsentinel.py samples/auth.log --year 2026 --min-attempts 6 --window-seconds 120
```

```bash
python logsentinel.py /var/log/auth.log --year 2026 --utc-offset=-03:00
```

The second example applies to Linux systems that store authentication logs at this location and requires read permission.

Do not run the tool as root just to simplify testing. Use an authorized copy of the log file instead.

Always use the correct year and timezone for the environment being analyzed.

## Incident reports

Reports are generated in the `reports/` directory by default and are overwritten on each execution.

Sample reports are available in the `examples/` directory:

- [JSON report](examples/incidents.json)
- [CSV report](examples/incidents.csv)

The main report fields include:

- Source IP address
- Detection rule
- Severity
- First and last event timestamps in UTC
- Total number of grouped failures
- Peak number of attempts within the detection window
- Usernames
- Threat Intelligence status

The `HIGH` severity level is assigned by the local detection rule, not by AbuseIPDB.

Usernames are stored as a JSON list in CSV reports.

Possible enrichment statuses:

- `disabled`
- `non_public_ip`
- `missing_api_key`
- `ok`
- `timeout`
- `rate_limited`
- `request_error`
- `http_error`
- `invalid_response`

Local detection results are preserved even if the external API request fails.

## Project structure

```text
logsentinel/
├── .github/
│   └── workflows/
│       └── ci.yml
├── examples/
│   ├── incidents.json
│   └── incidents.csv
├── samples/
│   ├── auth.log
│   └── normal.log
├── tests/
│   └── test_logsentinel.py
├── .env.example
├── .gitignore
├── LICENSE
├── README.md
├── README.pt-BR.md
├── logsentinel.py
└── requirements.txt
```

## Automated tests

Run the test suite with:

```bash
python -m unittest discover -s tests -v
```

All 18 automated tests passed in the local development environment.

The tests cover:

- Log parsing
- IPv6 address handling
- Chronological event sorting
- Detection window boundaries
- Incident grouping
- API errors and rate limits
- Report generation

The automated tests use simulated API responses and do not require a real AbuseIPDB API key.

The actual AbuseIPDB integration was also tested successfully in the local development environment.

## Continuous Integration

GitHub Actions automatically runs the test suite whenever changes are pushed to the `main` branch or a pull request targets it.

The CI workflow uses Ubuntu and tests the project with Python 3.10 and 3.12.

The workflow can also be triggered manually from the [Actions tab](https://github.com/gustavobergercangiani/logsentinel/actions).

## Security considerations

API credentials are stored in a local `.env` file or environment variables.

The `.gitignore` file excludes sensitive configuration files, local reports and log files (`*.log`), except for the synthetic samples included in the `samples/` directory.

Never commit API keys, personal information or production logs to a public repository.

CSV fields include basic protection against spreadsheet formula injection.

## Limitations

- The current version supports OpenSSH password failure messages in traditional syslog and ISO 8601 formats. It is not a generic parser for Apache, Nginx, Windows or binary journald logs.
- Traditional syslog entries do not include a year or timezone. Files spanning a year boundary or timezone change should be separated before analysis.
- Logs are processed in batches, and parsed events are kept in memory.
- Real-time monitoring and identical log line deduplication are not implemented.
- Shared networks and legitimate authentication mistakes may cause false positives.
- Distributed or low-frequency brute-force attacks may go undetected.

## Future improvements

- Support for additional log formats
- Continuous log monitoring
- Password spraying detection
- SIEM integration

## References

- [AbuseIPDB API v2](https://docs.abuseipdb.com/)
- [Python — Regular Expressions](https://docs.python.org/3/library/re.html)
- [MITRE ATT&CK — T1110: Brute Force](https://attack.mitre.org/techniques/T1110/)
- [GitHub Actions](https://docs.github.com/en/actions)

## License

This project is distributed under the [MIT License](LICENSE).
