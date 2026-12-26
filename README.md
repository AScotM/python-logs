# python-logs 5.0.0

A lightweight, read-only log analyzer for Linux. It parses traditional syslog,
ISO timestamps, RFC 5424 messages and systemd journal JSON, normalizes dates to
UTC, and provides a service-oriented tree, summary and consistent JSON/CSV
exports. It is the successor to RSyslogAnalyzer 4.0.0.

No third-party Python packages, services, databases or background processes
are required. The application does not modify logs or create its own audit log.

## Requirements

- Linux (including Fedora, RHEL-compatible distributions and Debian).
- Python 3.10 or later; standard library only.
- Read access to the selected log or system journal.
- `journalctl` when reading the system journal directly.
- Installed IANA timezone data when using named zones.

## Usage

```bash
chmod +x main.py
./main.py --help
./main.py --version
```

On Fedora systems using the systemd journal:

```bash
python3 main.py --journal --summary
python3 main.py --journal --max-days 1 --find-errors --summary
python3 main.py --journal --journal-unit sshd.service --max-days 7
python3 main.py --journal --filter-level WARNING --format json
```

If access is denied, use your distribution's normal journal permissions.
The tool does not require root for files or journal entries already readable
by the current account. Journal visibility depends on the invoking account;
a successful scan does not establish that all system logs were accessible.

Analyze text logs and compressed archives:

```bash
python3 main.py --log-file /var/log/messages --summary
python3 main.py --log-file /path/to/messages.gz --max-days 0
python3 main.py --log-file /path/to/syslog.xz --max-days 0 --year 2024
python3 main.py --log-file /path/to/export.jsonl --input-format journal --max-days 0
journalctl --no-pager -o json | python3 main.py --log-file - --max-days 0 --summary
```

When no source is specified the program selects the first readable **known**
standard syslog file, or falls back to journalctl. Use `--journal` explicitly
to inspect the journal on systems where older syslog files also exist. Binary
`.journal` files must be read through journalctl first; they are not text
inputs. The program does not automatically traverse arbitrary rotated logs.

## Filtering and export

```bash
python3 main.py --journal --service sshd.service --find-errors --summary
python3 main.py --journal --filter-service 'ssh|NetworkManager' --filter-message failed
python3 main.py --journal --filter-level ERR --max-days 7 --format json
python3 main.py --journal --max-days 7 --summary --export analysis.json --export-csv entries.csv
```

All active filters are combined (logical AND). The exact service filter,
regex and message substring work on every output mode, including exports.
Regex is supplied by the local operator; use literal `--filter-message` to
search content. `--find-errors` selects error severities and inferred errors.

JSON contains source and scan metadata, summary and the retained entry list;
CSV contains the same retained records in the same chronological order.
Neither export re-reads the source. Explicit output files are written through
private temporary files and atomically replaced on successful completion.
The source file and output destinations must be different. The two exports
are independently atomic, not a single multi-file transaction.

CSV protects spreadsheet users from common formula prefixes in untrusted
fields by inserting an apostrophe. Use `--csv-raw` if exact raw strings are
required and the data will not be opened as formulas. Exported logs can contain
sensitive information; review them before sharing.

### Dates and severity

- Entries, hourly counts, dates and summaries are normalized to **UTC**.
- A timezone-aware timestamp retains the meaning of its original offset.
- Naive timestamps use the system's local timezone or `--timezone UTC` /
  `--timezone Europe/Vilnius`. Ambiguous local times use the normal Python
  default interpretation; use offset-aware logs when precise ordering matters.
- Traditional syslog has no recorded year. The parser chooses the most recent
  valid occurrence relative to scan time, allowing one day of clock skew.
  For historical yearless archives, set `--year YYYY` explicitly; a single
  fixed year cannot describe an archive spanning multiple calendar years.
- Default lookback is 30 days. `--max-days 0` disables the date filter, useful
  for archived data. For nonzero lookback, timestamps more than one day in the
  future are excluded.
- Explicit syslog PRI and journald PRIORITY take precedence, followed by
  recognized message-level prefixes. Error-keyword inference is used only
  when no explicit severity was available. The `severity_source` field
  distinguishes explicit, prefix, heuristic and unknown classifications.
  Heuristic errors are not proof of actual failure.
- Supported text formats are conventional RFC 3164-like records (including
  optional PRI), ISO syslog with hostname and service tag, and RFC 5424
  version 1 with a timestamp. Multiline text continuations and arbitrary
  custom log templates are not reconstructed. Journal JSON is read one record
  per line; malformed records and unavailable timestamps are counted as
  unparsed. UTF-8 decoding errors are replaced; binary journal message arrays
  are decoded as UTF-8 with replacement.

### Analysis

```bash
python3 main.py --journal --summary --window-minutes 5 --rate-threshold 100
python3 main.py --journal --enable-analysis --max-days 1
```

Summary/JSON reports include counts by service, severity, severity source,
hour and format. Summary mode, JSON output, JSON export or explicit
`--enable-analysis` also includes heuristic error-message grouping and observed
message bursts. The burst algorithm aggregates by service and UTC minute,
then uses a moving window on sorted buckets. Qualifying minute buckets count
only minutes containing messages; they are not proof of actual rate limiting.
The analysis describes the retained records, not omitted or inaccessible logs.

## Resource policy

| Option | Default | Meaning |
| --- | ---: | --- |
| `--max-days` | 30 | Date lookback; 0 includes all dates |
| `--max-file-size` | 100 MiB | Maximum regular input size and decoded scan bytes |
| `--max-processed-lines` | 1,000,000 | Maximum physical lines scanned |
| `--max-memory-entries` | 100,000 | Maximum retained matching records |
| `--max-line-bytes` | 65,536 | Maximum decoded bytes per physical line, including newline |
| `--max-lines-per-service` | 5 | Display limit per UTC date and service only |

The input is streamed in bounded chunks. Oversized physical lines are discarded
without allocating the entire line. The compressed input size and decoded byte
budget are both enforced. The tool retains only matching records and sorts
them chronologically; input limits stop a scan explicitly, rather than silently
presenting incomplete results as complete. A bounded lookahead distinguishes
an exact limit from EOF. At the entry cap, the first extra matching record
establishes that the result is partial.

These are record and byte budgets, not a hard process RSS guarantee. Python
objects, compression libraries (particularly xz dictionaries), subprocesses,
regexes and analytical structures add memory/CPU overhead. Lower the budgets
for smaller machines; use OS resource controls when processing untrusted
archives or when strict process-level limits are required.

If a limit interrupts scanning, the JSON `metadata.complete` flag is false,
the specific limit is recorded and the process returns **3**. Any exported
records remain valid but partial. A complete scan means EOF reached without
a scan limit; malformed, oversized, date-excluded or filtered lines may still
exist. Their counts are included in scan metadata. If reading fails, exports
are not generated from the failed scan.

Exit status:

- `0`: completed scan, successful informational command or intentional pipe close.
- `1`: source, read or output error.
- `2`: invalid command-line arguments or configuration.
- `3`: partial results due to a scan limit.
- `130`: interrupted.

## Configuration

Optional JSON configuration defaults can be loaded with `--config-file`.
Example:

```bash
python3 main.py --config-file config.example.json --journal --summary
```

Explicit CLI values override configuration defaults. Legacy setting names
`max_file_size_mb`, `color_output`, and `use_rsyslog_detection` are accepted
and translated. Unknown settings and invalid types are rejected.
Plain text output replaces the old optional Rich UI; `--no-color` remains
accepted for CLI compatibility. `--system-info` checks available logging
tools without changing parser availability. `--dry-run` verifies source
selection and option compatibility without reading content or exporting.

## Tests

```bash
python3 -m unittest discover -s tests -v
# or
make test
```

Tests use synthetic records and temporary files. They cover offset-aware
timestamps, year inference, severity, RFC 5424, journal JSON, compressed files,
resource budgets, exports, invalid CLI arguments, spreadsheet-safe CSV and
a mock journalctl invocation. They do not read the host's logs or require root.

## Project structure

```text
main.py                 Analyzer and CLI, standard library only
tests/test_logs.py       Regression tests
config.example.json     Optional configuration defaults
Makefile                Test and smoke commands
README.md
CHANGELOG.md
LICENSE
```

## License

GNU General Public License v3 (see LICENSE).
