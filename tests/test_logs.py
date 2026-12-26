"""Regression tests. All records are synthetic; no host logs are accessed."""

import csv
import gzip
import bz2
import lzma
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
from zoneinfo import ZoneInfo

import main as logs

NOW = datetime(2026, 12, 26, 12, tzinfo=timezone.utc)
ROOT = Path(__file__).resolve().parents[1]
SAMPLE = (
    "2026-12-26T10:00:00+02:00 host sshd[42]: [INFO] accepted\n"
    "not a log\n"
    "2026-12-26T10:00:00Z host svc: failed to open\n"
    "<34>1 2026-12-26T10:01:00Z host sshd 42 ID - CRITICAL event\n"
)
JOURNAL = {
    "__REALTIME_TIMESTAMP": str(int(NOW.timestamp()) * 1_000_000),
    "_SYSTEMD_UNIT": "example.service", "SYSLOG_IDENTIFIER": "example",
    "_HOSTNAME": "testhost", "_PID": "42", "PRIORITY": "4", "MESSAGE": "test warning",
}


class ParserTests(unittest.TestCase):
    def setUp(self):
        self.parser = logs.LogParser(NOW, timezone.utc)

    def test_timezone_offsets(self):
        cases = (
            ("2026-12-26T10:00:00+02:00", 8),
            ("2026-12-26T10:00:00+0200", 8),
            ("2026-12-26T10:00:00Z", 10),
            ("2026-12-26T10:00:00-03:00", 13),
            ("2026-12-26T10:00:00", 10),
        )
        for text, hour in cases:
            with self.subTest(text=text):
                entry = self.parser.parse(f"{text} host sshd[42]: normal")
                self.assertIsNotNone(entry)
                self.assertEqual(entry.timestamp, NOW.replace(hour=hour))
                self.assertEqual(entry.pid, "42")

    def test_naive_iana_timezone(self):
        parser = logs.LogParser(NOW, ZoneInfo("Europe/Vilnius"))
        entry = parser.parse("2026-12-26T10:00:00 host svc: test")
        self.assertEqual(entry.timestamp, NOW.replace(hour=8))
        entry = parser.parse("2026-07-26T10:00:00 host svc: test")
        self.assertEqual(entry.timestamp.hour, 7)

    def test_year_boundary(self):
        parser = logs.LogParser(datetime(2027, 1, 2, tzinfo=timezone.utc), timezone.utc)
        self.assertEqual(parser.parse("Dec 31 23:59:59 host svc: old").timestamp.year, 2026)
        self.assertEqual(parser.parse("Jan  1 00:00:00 host svc: new").timestamp.year, 2027)

    def test_fixed_year_and_fractional_time(self):
        parser = logs.LogParser(NOW, timezone.utc, year=2024)
        entry = parser.parse("Feb 29 12:00:01.123 host svc[2]: leap")
        self.assertEqual(entry.timestamp, datetime(2024, 2, 29, 12, 0, 1, 123000, tzinfo=timezone.utc))

    def test_explicit_priority_overrides_heuristic(self):
        entry = self.parser.parse("<14>Dec 26 12:00:00 host svc: previous error resolved")
        self.assertEqual(entry.level, "INFO")
        self.assertFalse(entry.is_error)
        self.assertEqual(entry.severity_source, "syslog-priority")

    def test_canonical_level_and_heuristics(self):
        self.assertEqual(self.parser.parse("Dec 26 12:00:00 host svc: [WARN] sample").level, "WARNING")
        self.assertEqual(self.parser.parse("Dec 26 12:00:00 host svc: ERR: sample").level, "ERROR")
        self.assertEqual(self.parser.parse("Dec 26 12:00:00 host svc: failed").severity_source, "message-heuristic")
        self.assertEqual(self.parser.parse("Dec 26 12:00:00 host svc: ordinary").level, "UNKNOWN")
        self.assertFalse(self.parser.parse("Dec 26 12:00:00 host svc: INFO: no failure").is_error)

    def test_rfc5424_structured_data(self):
        entry = self.parser.parse(r'<34>1 2026-12-26T10:00:00Z host sshd 42 ID [a x="a\]b"][b y="abc"] Example')
        self.assertEqual(entry.source_format, "rfc5424")
        self.assertEqual(entry.message, "Example")
        self.assertEqual(entry.level, "CRITICAL")

    def test_invalid_records(self):
        for line in ("bad record", "Dec 32 12:00:00 host svc: bad",
                     "2026-99-26T10:00:00Z host svc: bad",
                     "<999>Dec 26 12:00:00 host svc: bad",
                     "<34>1 2026-12-26 host svc 1 ID - invalid",
                     "<34>1 - host svc 1 ID - no timestamp",
                     '{"MESSAGE":"missing timestamp"}', "{broken"):
            with self.subTest(line=line):
                self.assertIsNone(self.parser.parse(line))

    def test_journal_json(self):
        entry = self.parser.parse(json.dumps(JOURNAL))
        self.assertEqual(entry.timestamp, NOW)
        self.assertEqual(entry.service, "example.service")
        self.assertEqual(entry.level, "WARNING")
        self.assertEqual(entry.source_format, "journal-json")
        self.assertEqual(entry.severity_source, "journal-priority")

    def test_journal_binary_message_and_fallback(self):
        data = dict(JOURNAL, MESSAGE=[104, 105, 255])
        data.pop("_SYSTEMD_UNIT")
        entry = self.parser.parse(json.dumps(data))
        self.assertEqual(entry.service, "example")
        self.assertEqual(entry.message, "hi\ufffd")

    def test_journal_surrogate_replaced(self):
        entry = self.parser.parse(json.dumps(dict(JOURNAL, MESSAGE="\ud800")))
        self.assertEqual(entry.message, "?")

    def test_empty_message(self):
        entry = self.parser.parse("Dec 26 10:00:00 host svc:")
        self.assertEqual(entry.message, "")


class ScanTests(unittest.TestCase):
    def test_physical_line_stats(self):
        args = logs.parse_arguments(["--max-days", "0"])
        stats = logs.ScanStats()
        entries = logs.analyze(io.BytesIO((SAMPLE + "\n").encode()), logs.LogParser(NOW),
                               logs.Filters(), args, NOW, stats)
        self.assertEqual((stats.lines_read, stats.parsed, stats.unparsed, stats.blank, stats.retained),
                         (5, 3, 1, 1, 3))
        self.assertEqual(len(entries), 3)
        self.assertEqual(stats.bytes_read, len((SAMPLE + "\n").encode()))

    def test_oversized_line_drained(self):
        stats = logs.ScanStats()
        lines = list(logs.limited_lines(io.BytesIO(b"x"*400 + b"\nabc\n"), stats, 1000, 10, 128))
        self.assertEqual(lines, [None, b"abc\n"])
        self.assertEqual(stats.lines_read, 2)
        self.assertEqual(stats.oversized, 1)

    def test_exact_line_and_byte_limits(self):
        stats = logs.ScanStats()
        self.assertEqual(list(logs.limited_lines(io.BytesIO(b"a\n"), stats, 2, 1, 128)), [b"a\n"])
        self.assertIsNone(stats.limit)

    def test_line_limit(self):
        stats = logs.ScanStats()
        self.assertEqual(list(logs.limited_lines(io.BytesIO(b"a\nb\n"), stats, 50, 1, 128)), [b"a\n"])
        self.assertEqual(stats.limit, "line-limit")

    def test_byte_limit(self):
        stats = logs.ScanStats()
        self.assertEqual(list(logs.limited_lines(io.BytesIO(b"a\nbbb\n"), stats, 4, 10, 128)), [b"a\n"])
        self.assertEqual(stats.limit, "byte-limit")
        self.assertEqual(stats.bytes_read, 4)

    def test_filter_and_memory_limit(self):
        args = logs.parse_arguments(["--max-days", "0", "--max-memory-entries", "1"])
        stats = logs.ScanStats()
        entries = logs.analyze(io.BytesIO(SAMPLE.encode()), logs.LogParser(NOW),
                               logs.Filters(errors_only=True), args, NOW, stats)
        self.assertEqual(len(entries), 1)
        self.assertEqual(stats.limit, "entry-limit")
        self.assertEqual(stats.filtered, 1)

    def test_date_filter(self):
        args = logs.parse_arguments(["--max-days", "1"])
        stats = logs.ScanStats()
        entries = logs.analyze(io.BytesIO(b"2026-10-01T10:00:00Z host svc: old\n"),
                               logs.LogParser(NOW), logs.Filters(), args, NOW, stats)
        self.assertEqual(entries, [])
        self.assertEqual(stats.outside_period, 1)

    def test_burst_order_and_window(self):
        entries = [logs.Entry(NOW + timedelta(minutes=m), "svc", "message")
                   for m in (5, 0, 1, 1, 6)]
        results = logs.burst_summary(entries, 2, 2)
        self.assertEqual(results["services"],
                         [{"service": "svc", "qualifying_minute_buckets": 2, "peak_messages_in_window": 3}])

    def test_terminal_sanitization(self):
        self.assertEqual(logs.safe_text("a\x1b[2J\nb"), r"a\x1b[2J\nb")


class CLITests(unittest.TestCase):
    def run_cli(self, *args, data=None):
        return subprocess.run([sys.executable, str(ROOT / "main.py"), *args],
                              input=data, capture_output=True, text=True, timeout=15)

    def test_json_csv_export_consistency(self):
        with tempfile.TemporaryDirectory() as directory:
            jp, cp = Path(directory)/"out.json", Path(directory)/"out.csv"
            result = self.run_cli("--log-file", "-", "--max-days", "0", "--find-errors",
                                  "--format", "json", "--export", str(jp), "--export-csv", str(cp), data=SAMPLE)
            self.assertEqual(result.returncode, 0, result.stderr)
            data = json.loads(result.stdout)
            self.assertEqual(data, json.loads(jp.read_text()))
            with cp.open(newline="") as stream:
                records = list(csv.DictReader(stream))
            self.assertEqual(len(records), data["summary"]["total_entries"])
            self.assertEqual([r["message"] for r in records], [r["message"] for r in data["entries"]])
            self.assertEqual(len(records), 2)

    def test_compression(self):
        with tempfile.TemporaryDirectory() as directory:
            for suffix, compress in ((".gz", gzip.compress), (".bz2", bz2.compress), (".xz", lzma.compress)):
                with self.subTest(suffix=suffix):
                    path = Path(directory)/("test.log"+suffix)
                    path.write_bytes(compress(SAMPLE.encode()))
                    result = self.run_cli("--log-file", str(path), "--max-days", "0", "--format", "json")
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(json.loads(result.stdout)["summary"]["total_entries"], 3)

    def test_corrupt_file_preserves_existing_export(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/"bad.gz"
            path.write_bytes(b"not gzip")
            output = Path(directory)/"out.json"
            output.write_text("keep")
            result = self.run_cli("--log-file", str(path), "--export", str(output))
            self.assertEqual(result.returncode, 1)
            self.assertEqual(output.read_text(), "keep")

    def test_partial_exit_and_valid_json(self):
        result = self.run_cli("--log-file", "-", "--max-days", "0", "--max-memory-entries", "1",
                              "--format", "json", data=SAMPLE)
        self.assertEqual(result.returncode, 3)
        report = json.loads(result.stdout)
        self.assertFalse(report["metadata"]["complete"])
        self.assertEqual(report["metadata"]["scan"]["limit"], "entry-limit")
        self.assertEqual(len(report["entries"]), 1)

    def test_invalid_cli_errors(self):
        for args in (("--log-file", "/nonexistent/log"), ("--max-days", "-1"),
                     ("--filter-service", "["), ("--filter-level", "nonsense")):
            with self.subTest(args=args):
                self.assertNotEqual(self.run_cli(*args).returncode, 0)

    def test_csv_formula_mitigation(self):
        line = "2026-12-26T10:00:00Z host svc: =FORMULA()\n"
        for raw in (False, True):
            flags = ["--csv-raw"] if raw else []
            result = self.run_cli("--log-file", "-", "--max-days", "0", "--format", "csv", *flags, data=line)
            row = next(csv.DictReader(io.StringIO(result.stdout)))
            self.assertEqual(row["message"], ("=" if raw else "'=") + "FORMULA()")

    def test_config_legacy_names_and_cli_override(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory)/"config.json"
            config.write_text(json.dumps({"max_file_size_mb": 10, "max_days": 7, "color_output": False}))
            args = logs.parse_arguments(["--config-file", str(config), "--max-days", "0"])
            self.assertEqual(args.max_file_size, 10)
            self.assertEqual(args.max_days, 0)
            self.assertTrue(args.no_color)
            config.write_text('{"max_days": true}')
            self.assertEqual(self.run_cli("--config-file", str(config)).returncode, 2)

    def test_input_cannot_be_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/"input.log"
            path.write_text(SAMPLE)
            result = self.run_cli("--log-file", str(path), "--export", str(path))
            self.assertEqual(result.returncode, 1)
            self.assertEqual(path.read_text(), SAMPLE)

    def test_journal_csv_embedded_line_breaks(self):
        message = "first\rsecond\nthird"
        data = json.dumps(dict(JOURNAL, MESSAGE=message)) + "\n"
        result = self.run_cli("--log-file", "-", "--max-days", "0", "--format", "csv", data=data)
        self.assertEqual(result.returncode, 0, result.stderr)
        # subprocess text mode normalizes CRLF; use the writer directly to
        # verify exact preservation of carriage returns in a CSV record.
        output = io.StringIO(newline="")
        logs.write_csv(output, [logs.Entry(NOW, "svc", message)])
        row = next(csv.DictReader(io.StringIO(output.getvalue(), newline="")))
        self.assertEqual(row["message"], message)

    def test_decompressed_byte_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/"large.gz"
            path.write_bytes(gzip.compress(b"x" * (1024 * 1024 + 128) + b"\n"))
            result = self.run_cli("--log-file", str(path), "--max-file-size", "1",
                                  "--max-days", "0", "--format", "json")
            self.assertEqual(result.returncode, 3, result.stderr)
            metadata = json.loads(result.stdout)["metadata"]
            self.assertEqual(metadata["scan"]["limit"], "byte-limit")
            self.assertEqual(metadata["scan"]["bytes_read"], 1024 * 1024)

    def test_journal_json_via_stdin(self):
        result = self.run_cli("--log-file", "-", "--input-format", "journal",
                              "--max-days", "0", "--format", "json", data=json.dumps(JOURNAL)+"\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["entries"][0]["service"], "example.service")

    def test_journalctl_subprocess_mock(self):
        # Exercise invocation/stream handling without reading the real journal.
        with tempfile.TemporaryDirectory() as directory:
            program = Path(directory)/"journalctl"
            program.write_text("#!/bin/sh\nprintf '%s\\n' '" + json.dumps(JOURNAL) + "'\n")
            program.chmod(0o755)
            with patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ.get("PATH", "")}):
                result = self.run_cli("--journal", "--max-days", "0", "--format", "json")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["entries"][0]["source_format"], "journal-json")


if __name__ == "__main__":
    unittest.main()
