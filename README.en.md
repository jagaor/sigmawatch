![banner](docs/banner.png)

## Architecture

![architecture](docs/architecture.png)

## Demo

![demo](docs/demo.png)

> 🇪🇸 Lee esto en [español](README.md).

# SigmaWatch

Detect persistence mechanisms on Linux using Sigma rules — ready for your SIEM.

SigmaWatch is an open-source tool that loads Sigma rules, scans log sources (files or stdin) for persistence techniques, and outputs findings in a terminal-friendly table or JSON. It can also convert rules into Splunk SPL or Elasticsearch DSL queries for integration with your SIEM.

## Features

- **Detection**: Scans syslog, auth.log, or any text log for persistence indicators (cron, systemd, bashrc, at, profile, XDG autostart).
- **Conversion**: Exports Sigma rules to Splunk SPL (.spl) or Elasticsearch DSL (.json) for direct use in SIEM platforms.
- **Terminal output**: Rich-formatted table for real-time analysis.
- **JSON output**: Structured results for automated ingestion.
- **Extensible**: Add your own Sigma YAML rules in the `rules/` directory.

## Quick Start

### Prerequisites

- Python 3.11+
- pip

### Installation

Clone the repository and install dependencies:

```bash
git clone https://github.com/yourusername/sigmawatch.git
cd sigmawatch
pip install -r requirements.txt
```

### Usage

SigmaWatch provides two commands: `scan` and `convert`.

#### Scan logs

Scan a log file for persistence indicators:

```bash
python src/main.py scan /var/log/syslog
```

Or pipe logs via stdin:

```bash
journalctl -u cron | python src/main.py scan -
```

Output is a Rich table. For JSON output:

```bash
python src/main.py scan --format json /var/log/syslog
```

#### Convert rules to SIEM queries

Convert all rules to Splunk SPL and Elasticsearch DSL:

```bash
python src/main.py convert --splunk --elasticsearch
```

Files are written to `output/splunk/` and `output/elasticsearch/`.

## Rules

The project ships with 6 Sigma rules covering common Linux persistence techniques:

| Rule file | Technique | MITRE ATT&CK ID |
|---|---|---|
| `rules/persistence_cron_new_job.yml` | Cron job creation by non-root user | T1053.003 |
| `rules/persistence_systemd_new_unit.yml` | Systemd user unit enable | T1543.002 |
| `rules/persistence_bashrc_modified.yml` | .bashrc or .bash_profile modification | T1546.004 |
| `rules/persistence_at_job_created.yml` | At job creation | T1053.002 |
| `rules/persistence_profile_modified.yml` | /etc/profile.d/ modification | T1037.001 |
| `rules/persistence_xdg_autostart.yml` | XDG autostart entry creation | T1547.001 |

Each rule includes `title`, `status`, `logsource`, `detection`, and `tags` (MITRE ATT&CK).

## Project Structure

```
sigmawatch/
├── README.md
├── README.en.md
├── LICENSE
├── .gitignore
├── requirements.txt
├── rules/
│   ├── persistence_cron_new_job.yml
│   ├── persistence_systemd_new_unit.yml
│   ├── persistence_bashrc_modified.yml
│   ├── persistence_at_job_created.yml
│   ├── persistence_profile_modified.yml
│   └── persistence_xdg_autostart.yml
├── src/
│   ├── main.py
│   ├── loader.py
│   ├── matcher.py
│   ├── converter.py
│   └── reporter.py
└── tests/
    └── test_main.py
```

## Dependencies

- Python 3.11
- sigma-cli 1.0
- pySigma 0.11
- pySigma-backend-splunk
- pySigma-backend-elasticsearch
- PyYAML 6.0
- Rich 13
- pytest 8.2
- Click 8.1

## Development

Run tests:

```bash
pytest tests/
```

## License

MIT License. See [LICENSE](LICENSE) for details.

## Author

Javier Garrido Ortiz

## Contributing

Pull requests are welcome. For major changes, please open an issue first to discuss what you would like to change.
