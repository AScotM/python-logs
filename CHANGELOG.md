# Changelog

## 5.0.0

- Reworked RSyslogAnalyzer 4.0.0 into a standard-library-only Linux CLI.
- Parse traditional syslog, ISO syslog, RFC 5424 and journal JSON independently of rsyslog installation.
- Normalize offsets to UTC; infer or explicitly specify missing syslog years.
- Preserve explicit severity and label message-based inference.
- Read plain and compressed files, stdin or journalctl.
- Bound decoded bytes, physical lines, individual line lengths and retained records.
- Report actual scan counters and an explicit partial-result exit status.
- Apply consistent filters and export identical retained records to JSON and CSV.
- Publish explicit exports atomically; protect CSV against common formula injection.
- Replace repeated rate-window scans with minute aggregation and a moving window.
- Remove mandatory psutil, dateutil/Rich dependencies, audit-log side effects and hidden RSS cutoff.
- Retain the date/service tree, summary, legacy CLI options and validated configuration compatibility.
- Add regression tests, operator documentation and an example configuration.
