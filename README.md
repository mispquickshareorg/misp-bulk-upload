# misp-bulk-upload

A CLI tool for bulk-creating **DDoS** and **Artex** events in [MISP](https://www.misp-project.org/) from a CSV file, following the Streamlined MISP DDoS Playbook.

It validates every row up front, then creates one structured MISP event per row with progress tracking and a detailed success/failure report.

## What it creates

For each CSV row, an event is created with:

- **TLP tag** (`clear`, `green`, `amber`, `red`; default `green`)
- **Event-type galaxy tags** (see [Event types](#event-types))
- **Workflow state** `draft`
- An **`ip-port` object** containing attacker (source) IPs, and optional destination IPs/ports
- An **`annotation` object** with the row's description
- Optional **TLS fingerprints** (JA3/JA3S/JA4 family as MISP objects; JARM/HASSH as attributes)

## Event types

Every row is either **DDoS** (default) or **Artex**, set with the `event_type` column. The type decides which galaxy tags the event gets. Everything else is identical.

| | DDoS (default) | Artex |
|---|---|---|
| Fixed tag | `misp-galaxy:mitre-attack-pattern="Network Denial of Service - T1498"` | `misp-galaxy:tool="ARTEX"` |
| Techniques | Not allowed | Optional, 0 to 3 |

Artex techniques (semicolon-separated; the key or the T-ID both work, case-insensitive):

| Key | Also accepted | Tag added |
|---|---|---|
| `scanning` | `T1595` | `misp-galaxy:mitre-attack-pattern="Active Scanning - T1595"` |
| `exploitation` | `T1190` | `misp-galaxy:mitre-attack-pattern="Exploit Public-Facing Application - T1190"` |
| `brute-force` | `T1110` | `misp-galaxy:mitre-attack-pattern="Brute Force - T1110"` |

Techniques are optional. After upload the tool checks that MISP attached every expected tag **as a galaxy cluster** (a plain tag with the same name does not count); if the upload reply does not list the clusters, it reads the event back once. If a tag is missing (for example the server's galaxies are out of date, or the API user cannot tag), the event still exists as a draft. It is listed under **Created, tags incomplete** with its full URL and the missing tags, and is counted neither as created nor as failed. Fix the tags in MISP and **do not upload those rows again** (that would create duplicates).

## Why it's minimal

- **No update check, no subprocess calls** - the tool never shells out or contacts anything other than your configured MISP URL.
- Single, focused command.
- Path/size validation and per-row validation are isolated in [csv_processor.py](csv_processor.py) for easy auditing.

## Requirements

- Python 3.8+
- Dependencies in [requirements.txt](requirements.txt) (`pymisp`, `click`, `rich`, `python-dotenv`)

## Installation

```bash
git clone https://github.com/mispquickshareorg/misp-bulk-upload.git
cd misp-bulk-upload
pip install -r requirements.txt
```

## Configuration

Copy the example environment file and fill in your MISP details:

```bash
cp .env.example .env
```

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `MISP_URL` | Yes | - | Base URL of your MISP instance (`https://...`) |
| `MISP_API_KEY` | Yes | - | Your MISP API authentication key |
| `MISP_VERIFY_SSL` | No | `true` | Set to `false` for self-signed certificates |
| `MISP_TIMEOUT` | No | `30` | Request timeout in seconds |

> **Note:** `.env` is git-ignored. Never commit real credentials.

## CSV format

See [templates/ddos_event_template.csv](templates/ddos_event_template.csv) for the full template, or run `python main.py --template` for field descriptions.

**Required columns:** `date`, `event_name`, `attacker_ips`, `annotation_text`
**Optional columns:** `event_type`, `techniques`, `tlp`, `destination_ips`, `destination_ports`, and TLS fingerprint columns (`ja3`, `ja3s`, `ja4`, `ja4s`, `ja4h`, `ja4x`, `ja4t`, `ja4ts`, `ja4ssh`, `jarm`, `hassh`, `hasshserver`).

- Use a semicolon (`;`) to separate multiple values within a field.
- Lines starting with `#` are treated as comments and ignored.
- Date format: `YYYY-MM-DD` or `YYYY-MM-DD HH:MM:SS`.
- `event_type` is `ddos` or `artex` (case-insensitive). Blank or a missing column means `ddos`.
- `techniques` is for Artex rows only; a DDoS row with techniques is rejected.
- Domains and file hashes have no column of their own; put them in `annotation_text`.
- UTF-8 files saved by Excel (with a BOM) are accepted.
- Column names are matched case-insensitively with spaces trimmed (`Event_Type` works). A column that looks like a type or technique column but is not exactly `event_type` or `techniques` (for example `type` or `Event Type`) stops the file with an error, so Artex rows are never uploaded as DDoS by mistake. Other unknown columns are ignored.
- A row with more filled cells than the header has columns, or with a value under a header column that has no name (for example after trailing commas in the header), is rejected (empty cells there are fine). A short row counts its missing cells as empty.
- Errors are reported with the row number (unknown event type, unknown technique, techniques on a DDoS row).

**Templates and samples** (in [templates/](templates/)):

- `ddos_event_template.csv` and `artex_event_template.csv` are templates: instructions and examples are commented out with `#` and only the header line is live. Copy one and add your rows; a template alone gives "No valid events".
- `sample_artex_events.csv` and `sample_mixed_events.csv` are ready-to-run samples that pass `--dry-run`.

Example (DDoS row with a blank type, then Artex rows):

```csv
date,event_name,event_type,techniques,tlp,attacker_ips,destination_ips,destination_ports,annotation_text
2026-03-11,HTTP Flood on Login API,,,amber,198.51.100.80,192.0.2.5,443,Blank event_type means DDoS
2026-03-03,Artex Port Scanning Campaign,artex,scanning,green,198.51.100.20,,,Wide port sweep across the perimeter
2026-03-05,Artex Exploit Attempt,Artex,T1190; T1110,amber,192.0.2.44,,,Exploit and password guessing using T-IDs
```

Wrap annotation text containing commas in double quotes.

## Usage

```bash
# Validate and upload events from a CSV
python main.py events.csv

# Validate only - do not upload
python main.py events.csv --dry-run

# Skip invalid rows instead of failing
python main.py events.csv --skip-invalid

# Try the Artex and mixed samples without uploading
python main.py templates/sample_artex_events.csv --dry-run
python main.py templates/sample_mixed_events.csv --dry-run

# Show CSV field descriptions and exit
python main.py --template

# Use a specific env file
python main.py events.csv --env-file /path/to/.env
```

The tool prints a validation summary, an upload progress bar, and a final report of created events, events created with tags incomplete, and failed events. It exits `0` only if all events upload successfully with all their tags.

## Security notes

- Input files are limited to 10 MB and validated (path, extension, size) before parsing to prevent abuse.
- All row values (IPs, dates, ports, fingerprints) are validated before submission.
- The API key is read from the environment only and is never logged.
- The only network destination is the `MISP_URL` you configure.

## License

MIT
