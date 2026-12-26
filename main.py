#!/usr/bin/env python3
"""python-logs: read-only Linux log analysis (GPL-3.0)."""

from __future__ import annotations

import argparse
import bz2
import csv
import gzip
import json
import lzma
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import unicodedata
from collections import Counter, defaultdict, deque
from contextlib import contextmanager
from dataclasses import dataclass, fields
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import BinaryIO, Iterator, TextIO
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

VERSION = "5.0.0"
UTC = timezone.utc
SYSLOG_PATHS = ("/var/log/messages", "/var/log/syslog", "/var/log/system.log",
                "/var/log/auth.log", "/var/log/secure", "/var/log/kern.log")
LEVELS = ("EMERGENCY", "ALERT", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFO", "DEBUG")
ERROR_LEVELS = frozenset(LEVELS[:4])
ALIASES = {"EMERG": "EMERGENCY", "PANIC": "EMERGENCY", "CRIT": "CRITICAL",
           "FATAL": "CRITICAL", "ERR": "ERROR", "WARN": "WARNING", "INFORMATIONAL": "INFO"}
ERROR_WORDS = re.compile(r"\b(error|failed|failure|exception|critical|panic|fatal)\b", re.I)
LEVEL_PREFIX = re.compile(r"^(?:\[(?P<bracket>[A-Za-z]+)\]|(?P<prefix>[A-Za-z]+):)\s*")
MONTHS = {name: index for index, name in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}
ISO = r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
TAG = r"(?P<host>\S+)\s+(?P<service>[^\s:\[\]]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)"
TRADITIONAL = re.compile(
    r"^(?:<(?P<priority>\d{1,3})>)?(?P<month>[A-Z][a-z]{2})\s+"
    r"(?P<day>\d{1,2})\s+(?P<clock>\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+" + TAG + "$")
ISO_SYSLOG = re.compile(r"^(?:<(?P<priority>\d{1,3})>)?(?P<timestamp>" + ISO + r")\s+" + TAG + "$")
RFC5424 = re.compile(
    r"^<(?P<priority>\d{1,3})>1 (?P<timestamp>\S+) (?P<host>\S+) "
    r"(?P<service>\S+) (?P<pid>\S+) \S+ "
    r"(?:-|(?:\[(?:\\.|[^\]\\])*\])+)(?: (?P<message>.*))?$")


class LogError(Exception):
    """Invalid source, configuration or analysis operation."""


@dataclass(frozen=True, slots=True)
class Entry:
    timestamp: datetime
    service: str
    message: str
    level: str = "UNKNOWN"
    severity_source: str = "unknown"
    host: str = ""
    pid: str = ""
    source_format: str = ""

    @property
    def is_error(self) -> bool:
        return self.level in ERROR_LEVELS

    def as_record(self) -> dict:
        return {
            "timestamp": self.timestamp.isoformat(), "service": self.service,
            "level": self.level, "severity_source": self.severity_source,
            "host": self.host, "pid": self.pid, "message": self.message,
            "source_format": self.source_format, "is_error": self.is_error,
        }


@dataclass(slots=True)
class ScanStats:
    lines_read: int = 0
    bytes_read: int = 0
    parsed: int = 0
    unparsed: int = 0
    blank: int = 0
    oversized: int = 0
    outside_period: int = 0
    filtered: int = 0
    retained: int = 0
    limit: str | None = None

    def as_record(self) -> dict:
        return {field.name: getattr(self, field.name) for field in fields(self)}


def canonical_level(value: str) -> str:
    value = value.strip().upper()
    return ALIASES.get(value, value)


def text_field(value: object) -> str:
    if isinstance(value, str):
        return value.encode("utf-8", errors="replace").decode("utf-8")
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    if isinstance(value, list) and all(type(x) is int and 0 <= x <= 255 for x in value):
        return bytes(value).decode("utf-8", errors="replace")
    return ""


def priority_level(value: object, *, journal: bool = False) -> str | None:
    try:
        # Journal priorities are 0..7; syslog PRI includes the facility.
        if isinstance(value, bool) or not re.fullmatch(r"[0-9]{1,3}", text_field(value)):
            return None
        number = int(text_field(value))
        if 0 <= number <= (7 if journal else 191):
            return LEVELS[number % 8]
    except (TypeError, ValueError):
        pass
    return None


def severity(message: str, explicit: str | None, source: str) -> tuple[str, str]:
    if explicit is not None:
        return explicit, source
    match = LEVEL_PREFIX.match(message)
    if match:
        level = canonical_level(match.group("bracket") or match.group("prefix"))
        if level in LEVELS:
            return level, "message-prefix"
    if ERROR_WORDS.search(message):
        return "ERROR", "message-heuristic"
    return "UNKNOWN", "unknown"


def to_utc(value: datetime, zone: ZoneInfo | timezone | None) -> datetime:
    if value.tzinfo is None and zone is not None:
        value = value.replace(tzinfo=zone)
    # astimezone on a naive datetime uses the system's local offset for its date.
    return value.astimezone(UTC)


def parse_iso(value: str, zone: ZoneInfo | timezone | None) -> datetime:
    if not re.fullmatch(ISO, value):
        raise ValueError("Invalid ISO timestamp")
    return to_utc(datetime.fromisoformat(value), zone)


def infer_traditional_timestamp(groups: dict, now: datetime,
                                zone: ZoneInfo | timezone | None,
                                year: int | None) -> datetime:
    local_now = now.astimezone(zone)
    month = MONTHS[groups["month"]]
    day = int(groups["day"])
    clock = groups["clock"]
    # With no supplied year, select the most recent valid occurrence,
    # allowing one day of clock skew. This is inference, not a recorded year.
    years = (year,) if year is not None else range(local_now.year, max(0, local_now.year - 5), -1)
    for candidate in years:
        try:
            value = parse_iso(f"{candidate:04d}-{month:02d}-{day:02d}T{clock}", zone)
        except ValueError:
            continue
        if year is not None or value <= now + timedelta(days=1):
            return value
    raise ValueError("Invalid traditional timestamp")


class LogParser:
    def __init__(self, now: datetime, zone: ZoneInfo | timezone | None = None,
                 year: int | None = None, input_format: str = "auto"):
        self.now = now
        self.zone = zone
        self.year = year
        self.input_format = input_format

    def parse(self, line: str) -> Entry | None:
        try:
            if self.input_format == "journal" or (
                    self.input_format == "auto" and line.lstrip().startswith("{")):
                return self.parse_journal(line)
            if self.input_format in ("auto", "syslog"):
                return self.parse_syslog(line)
        except (ValueError, KeyError, TypeError, OverflowError, OSError, RecursionError):
            return None
        return None

    def parse_syslog(self, line: str) -> Entry | None:
        for pattern, kind in ((RFC5424, "rfc5424"), (ISO_SYSLOG, "iso-syslog"),
                              (TRADITIONAL, "traditional-syslog")):
            match = pattern.fullmatch(line)
            if not match:
                continue
            groups = match.groupdict()
            if kind == "traditional-syslog":
                timestamp = infer_traditional_timestamp(groups, self.now, self.zone, self.year)
            else:
                timestamp = parse_iso(groups["timestamp"], self.zone)
            pri = groups.get("priority")
            explicit = priority_level(pri)
            if pri is not None and explicit is None:
                return None
            message = groups.get("message") or ""
            level, origin = severity(message, explicit, "syslog-priority")
            return Entry(timestamp, self.nil(groups.get("service")) or "unknown",
                         message, level, origin, self.nil(groups.get("host")),
                         self.nil(groups.get("pid")), kind)
        return None

    @staticmethod
    def nil(value: str | None) -> str:
        return "" if value in (None, "-") else value

    def parse_journal(self, line: str) -> Entry | None:
        record = json.loads(line)
        if not isinstance(record, dict):
            return None
        micros = text_field(record.get("__REALTIME_TIMESTAMP"))
        if not re.fullmatch(r"[0-9]{1,18}", micros):
            return None
        timestamp = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(microseconds=int(micros))
        message = text_field(record.get("MESSAGE"))
        service = (text_field(record.get("_SYSTEMD_UNIT")) or
                   text_field(record.get("SYSLOG_IDENTIFIER")) or
                   text_field(record.get("_COMM")) or "unknown")
        level, origin = severity(message, priority_level(record.get("PRIORITY"), journal=True),
                                 "journal-priority")
        return Entry(timestamp, service, message, level, origin,
                     text_field(record.get("_HOSTNAME")),
                     text_field(record.get("_PID")) or text_field(record.get("SYSLOG_PID")),
                     "journal-json")


def safe_text(value: object) -> str:
    """Prevent log content from injecting terminal escape/control sequences."""
    return "".join(char if not unicodedata.category(char).startswith("C")
                   else ascii(char)[1:-1] for char in str(value))


def regular_file(path: Path) -> bool:
    try:
        return stat.S_ISREG(path.stat().st_mode) and os.access(path, os.R_OK)
    except OSError:
        return False


@dataclass(frozen=True, slots=True)
class Source:
    kind: str
    path: str

    @property
    def description(self) -> str:
        return "system journal" if self.kind == "journal" else self.path


def select_source(args: argparse.Namespace) -> Source:
    if args.journal:
        if not shutil.which("journalctl"):
            raise LogError("journalctl is not installed")
        return Source("journal", "journalctl")
    if args.log_file == "-":
        return Source("stdin", "-")
    if args.log_file is not None:
        if not regular_file(Path(args.log_file)):
            raise LogError(f"Not a readable regular file: {args.log_file}")
        return Source("file", args.log_file)
    for path in SYSLOG_PATHS:
        if regular_file(Path(path)):
            return Source("file", path)
    if shutil.which("journalctl"):
        return Source("journal", "journalctl")
    raise LogError("No readable standard log or journalctl found; specify --log-file")


@contextmanager
def open_source(source: Source, args: argparse.Namespace,
                now: datetime, stats: ScanStats) -> Iterator[BinaryIO]:
    if source.kind == "stdin":
        yield sys.stdin.buffer
        return
    if source.kind == "journal":
        command = [
            "journalctl", "--no-pager", "--output=json", "--all",
            "--output-fields=__REALTIME_TIMESTAMP,_SYSTEMD_UNIT,SYSLOG_IDENTIFIER,_COMM,"
            "_HOSTNAME,_PID,SYSLOG_PID,PRIORITY,MESSAGE",
        ]
        if args.max_days:
            start = now - timedelta(days=args.max_days)
            command.append(f"--since=@{int(start.timestamp())}")
        for unit in args.journal_unit:
            command.extend(["--unit", unit])
        with subprocess.Popen(command, stdout=subprocess.PIPE) as process:
            try:
                assert process.stdout is not None
                yield process.stdout
                if stats.limit is None:
                    code = process.wait(timeout=15)
                    if code != 0:
                        raise LogError(f"journalctl exited with status {code}")
            finally:
                if process.stdout is not None:
                    process.stdout.close()
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
        return

    # Nonblocking open avoids waiting on a replaced FIFO; verify the open
    # descriptor rather than trusting a prior pathname check.
    fd = os.open(source.path, os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as raw:
        info = os.fstat(raw.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise LogError("Input must be a regular file")
        if info.st_size > args.max_file_size * 1024 * 1024:
            raise LogError("Input file exceeds --max-file-size")
        suffix = Path(source.path).suffix.lower()
        if suffix == ".gz":
            with gzip.GzipFile(fileobj=raw) as stream:
                yield stream
        elif suffix == ".bz2":
            with bz2.BZ2File(raw) as stream:
                yield stream
        elif suffix == ".xz":
            with lzma.LZMAFile(raw) as stream:
                yield stream
        else:
            yield raw


def limited_lines(stream: BinaryIO, stats: ScanStats,
                  max_bytes: int, max_lines: int, max_line_bytes: int) -> Iterator[bytes | None]:
    """Yield physical lines (None for oversized ones), bounded by decoded bytes.

    Input is read in chunks so maliciously long lines cannot become large
    allocations. A one-byte lookahead distinguishes exact limits from EOF.
    """
    while True:
        if stats.lines_read >= max_lines:
            if stream.read(1):
                stats.limit = "line-limit"
            return
        remaining = max_bytes - stats.bytes_read
        if remaining <= 0:
            if stream.read(1):
                stats.limit = "byte-limit"
            return
        chunk = stream.readline(min(max_line_bytes + 1, remaining + 1))
        if not chunk:
            return
        if len(chunk) > remaining:
            stats.bytes_read += remaining
            stats.limit = "byte-limit"
            return
        stats.bytes_read += len(chunk)
        stats.lines_read += 1
        if len(chunk) <= max_line_bytes:
            yield chunk
            continue
        # The first chunk is already over the per-line limit: discard
        # until newline or EOF without holding the discarded content.
        stats.oversized += 1
        while not chunk.endswith(b"\n"):
            remaining = max_bytes - stats.bytes_read
            chunk = stream.readline(min(max_line_bytes + 1, remaining + 1))
            if len(chunk) > remaining:
                stats.bytes_read += remaining
                stats.limit = "byte-limit"
                return
            stats.bytes_read += len(chunk)
            if not chunk:
                break
        yield None


@dataclass(slots=True)
class Filters:
    exact_service: str | None = None
    service_pattern: re.Pattern | None = None
    level: str | None = None
    message: str | None = None
    errors_only: bool = False

    def matches(self, entry: Entry) -> bool:
        return (
            (self.exact_service is None or entry.service == self.exact_service)
            and (self.service_pattern is None or self.service_pattern.search(entry.service) is not None)
            and (self.level is None or entry.level == self.level)
            and (self.message is None or self.message.casefold() in entry.message.casefold())
            and (not self.errors_only or entry.is_error)
        )


def analyze(stream: BinaryIO, parser: LogParser, filters: Filters,
            args: argparse.Namespace, now: datetime, stats: ScanStats) -> list[Entry]:
    entries: list[Entry] = []
    cutoff = now - timedelta(days=args.max_days) if args.max_days else None
    for raw in limited_lines(stream, stats, args.max_file_size * 1024 * 1024,
                             args.max_processed_lines, args.max_line_bytes):
        if raw is None:
            continue
        if not raw.strip():
            stats.blank += 1
            continue
        entry = parser.parse(raw.decode("utf-8", errors="replace").rstrip("\r\n"))
        if entry is None:
            stats.unparsed += 1
            continue
        stats.parsed += 1
        if cutoff is not None and (entry.timestamp < cutoff or entry.timestamp > now + timedelta(days=1)):
            stats.outside_period += 1
            continue
        if not filters.matches(entry):
            stats.filtered += 1
            continue
        if len(entries) >= args.max_memory_entries:
            stats.limit = "entry-limit"
            break
        entries.append(entry)
        stats.retained += 1
    entries.sort(key=lambda item: item.timestamp)
    return entries


def error_pattern(message: str) -> str:
    normalized = re.sub(r"\b(?:0x[\da-fA-F]+|\d+)\b", "#", message)
    return " ".join(normalized.split()[:5])[:160] or "(empty message)"


def burst_summary(entries: list[Entry], window: int, threshold: int) -> dict:
    """Count qualifying minute buckets using a moving, per-service window."""
    buckets: dict[str, Counter] = defaultdict(Counter)
    for entry in entries:
        minute = int(entry.timestamp.timestamp() // 60)
        buckets[entry.service][minute] += 1
    findings = []
    for service, counts in sorted(buckets.items()):
        queue = deque()
        total = peak = qualifying = 0
        for minute, count in sorted(counts.items()):
            while queue and queue[0][0] <= minute - window:
                total -= queue.popleft()[1]
            queue.append((minute, count))
            total += count
            peak = max(peak, total)
            if total >= threshold:
                qualifying += 1
        if qualifying:
            findings.append({"service": service, "qualifying_minute_buckets": qualifying,
                             "peak_messages_in_window": peak})
    findings.sort(key=lambda item: (-item["peak_messages_in_window"], item["service"]))
    return {"window_minutes": window, "threshold": threshold, "services": findings}


def summarize(entries: list[Entry], args: argparse.Namespace) -> dict:
    services = Counter(entry.service for entry in entries)
    error_entries = [entry for entry in entries if entry.is_error]
    summary = {
        "total_entries": len(entries),
        "unique_services": len(services),
        "date_range_utc": [entries[0].timestamp.isoformat(), entries[-1].timestamp.isoformat()] if entries else [],
        "days_with_logs": len({entry.timestamp.date() for entry in entries}),
        "error_count": len(error_entries),
        "heuristic_errors": sum(entry.severity_source == "message-heuristic" for entry in error_entries),
        "service_counts": dict(services.most_common()),
        "level_distribution": dict(Counter(entry.level for entry in entries).most_common()),
        "severity_sources": dict(Counter(entry.severity_source for entry in entries).most_common()),
        "hourly_distribution_utc": dict(sorted(Counter(entry.timestamp.strftime("%H:00") for entry in entries).items())),
        "formats": dict(Counter(entry.source_format for entry in entries).most_common()),
    }
    if args.enable_analysis or args.summary or args.format in ("summary", "json") or args.export:
        summary["top_error_patterns"] = dict(Counter(error_pattern(entry.message)
                                                   for entry in error_entries).most_common(10))
        summary["bursts"] = burst_summary(entries, args.window_minutes, args.rate_threshold)
    return summary


def display_tree(entries: list[Entry], args: argparse.Namespace, output: TextIO) -> None:
    print("Syslog analysis tree (UTC)", file=output)
    groups: dict[str, dict[str, list[Entry]]] = defaultdict(lambda: defaultdict(list))
    for entry in entries:
        groups[entry.timestamp.strftime("%Y-%m-%d")][entry.service].append(entry)
    if not groups:
        print("No matching log entries.", file=output)
        return
    for date, services in sorted(groups.items()):
        print(f"\n{date}", file=output)
        for service, records in sorted(services.items()):
            failures = sum(entry.is_error for entry in records)
            print(f"├── {safe_text(service)} ({len(records)} entries, {failures} errors)", file=output)
            displayed = records[:args.max_lines_per_service]
            for entry in displayed:
                prefix = f"│   ├── {entry.timestamp:%H:%M:%S} [{entry.level}] "
                message = safe_text(entry.message)
                if args.show_full_lines:
                    lines = [message]
                elif args.wrap_lines:
                    lines = textwrap.wrap(message, width=args.truncate_length) or [""]
                else:
                    lines = [message[:args.truncate_length] +
                             ("…" if len(message) > args.truncate_length else "")]
                print(prefix + lines[0], file=output)
                for line in lines[1:]:
                    print(" " * len(prefix) + line, file=output)
            if len(records) > len(displayed):
                print(f"│   └── … {len(records) - len(displayed)} more entries", file=output)


def display_summary(summary: dict, stats: ScanStats, output: TextIO) -> None:
    print("Log analysis summary (UTC)", file=output)
    print(f"  Retained entries:        {summary['total_entries']:,}", file=output)
    print(f"  Unique services:         {summary['unique_services']:,}", file=output)
    print(f"  Error entries:           {summary['error_count']:,}", file=output)
    print(f"  Of which heuristic:      {summary['heuristic_errors']:,}", file=output)
    if summary["date_range_utc"]:
        print("  Date range:              " + " — ".join(summary["date_range_utc"]), file=output)
    print(f"  Physical lines read:     {stats.lines_read:,}", file=output)
    print(f"  Parsed / unparsed:       {stats.parsed:,} / {stats.unparsed:,}", file=output)
    print(f"  Blank / oversized:       {stats.blank:,} / {stats.oversized:,}", file=output)
    print(f"  Outside period:          {stats.outside_period:,}", file=output)
    print(f"  Excluded by filters:     {stats.filtered:,}", file=output)
    print(f"  Decoded bytes read:      {stats.bytes_read:,}", file=output)
    print(f"  Scan incomplete:         {stats.limit or 'no'}", file=output)
    for title, key in (("Top services", "service_counts"), ("Severity", "level_distribution"),
                       ("Formats", "formats"), ("Error patterns (heuristic)", "top_error_patterns")):
        values = summary.get(key, {})
        if values:
            print(f"\n{title}:", file=output)
            for name, count in list(values.items())[:10]:
                print(f"  {safe_text(name)}: {count:,}", file=output)
    bursts = summary.get("bursts")
    if bursts and bursts["services"]:
        print(f"\nObserved bursts ({bursts['threshold']} messages / {bursts['window_minutes']} minutes):", file=output)
        for item in bursts["services"][:10]:
            print(f"  {safe_text(item['service'])}: peak {item['peak_messages_in_window']:,}, "
                  f"{item['qualifying_minute_buckets']:,} qualifying buckets", file=output)


def write_json(output: TextIO, metadata: dict, summary: dict, entries: list[Entry]) -> None:
    # Stream individual records instead of building a second full record list.
    output.write('{"metadata": ')
    json.dump(metadata, output, ensure_ascii=True)
    output.write(',\n"summary": ')
    json.dump(summary, output, ensure_ascii=True)
    output.write(',\n"entries": [\n')
    for index, entry in enumerate(entries):
        if index:
            output.write(",\n")
        json.dump(entry.as_record(), output, ensure_ascii=True)
    output.write("\n]}\n")


def csv_cell(value: object, raw: bool) -> object:
    if raw or not isinstance(value, str):
        return value
    # Protect spreadsheet users from formulas in externally supplied fields.
    if value.lstrip().startswith(("=", "+", "-", "@")) or value.startswith(("\t", "\r", "\n")):
        return "'" + value
    return value


def write_csv(output: TextIO, entries: list[Entry], raw: bool = False) -> None:
    columns = ["timestamp", "service", "level", "severity_source", "host", "pid",
               "message", "source_format", "is_error"]
    writer = csv.DictWriter(output, fieldnames=columns, lineterminator="\r\n")
    writer.writeheader()
    for entry in entries:
        writer.writerow({key: csv_cell(value, raw) for key, value in entry.as_record().items()})


@contextmanager
def atomic_output(path: Path) -> Iterator[TextIO]:
    """Publish a complete export using a private temporary file."""
    temporary: str | None = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="",
                                         dir=path.parent, prefix=f".{path.name}.",
                                         suffix=".tmp", delete=False) as output:
            temporary = output.name
            yield output
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary is not None:
            Path(temporary).unlink(missing_ok=True)


def check_export_paths(args: argparse.Namespace, source: Source) -> None:
    paths = [Path(name) for name in (args.export, args.export_csv) if name is not None]
    if source.kind == "file":
        paths.append(Path(source.path))
    for index, path in enumerate(paths):
        for other in paths[index + 1:]:
            same = path.resolve() == other.resolve()
            if not same and path.exists() and other.exists():
                same = os.path.samefile(path, other)
            if same:
                raise LogError("Input and requested exports must be different files")


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Read-only system log analyzer for syslog and journald JSON.",
        epilog="Examples: %(prog)s --journal --summary | %(prog)s --log-file messages.gz --max-days 0 --format json")
    sources = parser.add_mutually_exclusive_group()
    sources.add_argument("--log-file", metavar="PATH", help="Log file (.gz/.bz2/.xz supported), or - for stdin")
    sources.add_argument("--journal", action="store_true", help="Read the system journal using journalctl")
    parser.add_argument("--journal-unit", action="append", default=[], metavar="UNIT",
                        help="Restrict direct journal reads to units (repeatable)")
    parser.add_argument("--input-format", choices=("auto", "syslog", "journal"), default="auto")
    parser.add_argument("--timezone", default="local", help="Timezone for naive timestamps: local, UTC or IANA name")
    parser.add_argument("--year", type=int, help="Explicit calendar year for yearless traditional syslog")
    parser.add_argument("--max-days", type=int, default=30, help="Lookback in days; 0 includes all dates (default: 30)")
    parser.add_argument("--max-file-size", type=int, default=100, metavar="MIB",
                        help="Maximum input file size and decoded scan bytes in MiB (default: 100)")
    parser.add_argument("--max-processed-lines", type=int, default=1_000_000)
    parser.add_argument("--max-memory-entries", type=int, default=100_000)
    parser.add_argument("--max-line-bytes", type=int, default=65_536)
    parser.add_argument("--service", help="Exact service or unit name")
    parser.add_argument("--filter-service", help="Service-name regular expression")
    parser.add_argument("--filter-level", help="Severity, including UNKNOWN")
    parser.add_argument("--filter-message", help="Case-insensitive message substring")
    parser.add_argument("--find-errors", action="store_true", help="Retain error-level and inferred error entries")
    parser.add_argument("--format", choices=("tree", "summary", "json", "csv"), default="tree")
    parser.add_argument("--summary", "-s", action="store_true", help="Print summary instead of the default tree")
    parser.add_argument("--enable-analysis", action="store_true", help="Include error grouping and burst analysis")
    parser.add_argument("--window-minutes", type=int, default=5, help="Burst detection window (default: 5)")
    parser.add_argument("--rate-threshold", type=int, default=100, help="Burst message threshold (default: 100)")
    parser.add_argument("--export", metavar="FILE", help="Atomic JSON export, including retained entries")
    parser.add_argument("--export-csv", metavar="FILE", help="Atomic CSV export of the same entries")
    parser.add_argument("--csv-raw", action="store_true", help="Disable CSV spreadsheet formula-prefix protection")
    parser.add_argument("--truncate-length", type=int, default=80)
    parser.add_argument("--max-lines-per-service", type=int, default=5)
    parser.add_argument("--show-full-lines", action="store_true")
    parser.add_argument("--wrap-lines", action="store_true")
    parser.add_argument("--no-color", action="store_true", help="Compatibility option: output is always plain text")
    parser.add_argument("--verbose", "-v", action="store_true")
    parser.add_argument("--system-info", action="store_true", help="Show parser and local logging capabilities")
    parser.add_argument("--no-rsyslog-detection", action="store_true", help="Skip rsyslog inspection in --system-info")
    parser.add_argument("--config-file", metavar="FILE", help="Load validated JSON configuration defaults")
    parser.add_argument("--dry-run", action="store_true", help="Validate source and options without scanning")
    parser.add_argument("--version", action="version", version=f"python-logs {VERSION}")
    return parser


NUMERIC_LIMITS = {
    "max_days": (0, 36500), "max_file_size": (1, 1024),
    "max_processed_lines": (1, 10_000_000), "max_memory_entries": (1, 1_000_000),
    "max_line_bytes": (128, 1_048_576), "window_minutes": (1, 1440),
    "rate_threshold": (1, 10_000_000), "truncate_length": (10, 4096),
    "max_lines_per_service": (1, 10000), "year": (1, 9999),
}


def config_defaults(path: str) -> dict:
    # Preserve the old analyzer's JSON settings, including legacy names.
    with open(path, encoding="utf-8") as file:
        raw = file.read(1_048_577)
    if len(raw) > 1_048_576:
        raise LogError("Configuration file is too large")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise LogError("Configuration must be a JSON object")
    result = {}
    bool_keys = {"show_full_lines", "wrap_lines", "verbose", "enable_analysis",
                 "no_rsyslog_detection", "no_color"}
    for key, value in data.items():
        name = {"max_file_size_mb": "max_file_size", "color_output": "no_color",
                "use_rsyslog_detection": "no_rsyslog_detection"}.get(key, key)
        if name in NUMERIC_LIMITS:
            if type(value) is not int:
                raise LogError(f"Configuration setting {key} must be an integer")
        elif name in bool_keys:
            if type(value) is not bool:
                raise LogError(f"Configuration setting {key} must be a boolean")
            if key in ("color_output", "use_rsyslog_detection"):
                value = not value
        elif name in ("timezone", "input_format"):
            if not isinstance(value, str):
                raise LogError(f"Configuration setting {key} must be a string")
        else:
            raise LogError(f"Unknown configuration setting: {key}")
        if name in result:
            raise LogError(f"Duplicate configuration setting: {name}")
        result[name] = value
    return result


def parse_arguments(argv: list[str] | None = None) -> argparse.Namespace:
    parser = create_parser()
    preliminary, _ = parser.parse_known_args(argv)
    if preliminary.config_file:
        try:
            parser.set_defaults(**config_defaults(preliminary.config_file))
        except (OSError, ValueError, LogError) as error:
            parser.error(safe_text(error))
    args = parser.parse_args(argv)
    for key, (low, high) in NUMERIC_LIMITS.items():
        value = getattr(args, key)
        if value is not None and not low <= value <= high:
            parser.error(f"--{key.replace('_', '-')} must be between {low} and {high}")
    if args.input_format not in ("auto", "syslog", "journal"):
        parser.error("Invalid configured input format")
    if args.log_file is not None and not args.log_file:
        parser.error("--log-file must not be empty")
    if args.journal_unit and not args.journal:
        parser.error("--journal-unit requires --journal")
    if args.journal and args.input_format == "syslog":
        parser.error("--journal produces journal JSON, not syslog text")
    if args.filter_level:
        args.filter_level = canonical_level(args.filter_level)
        if args.filter_level not in (*LEVELS, "UNKNOWN"):
            parser.error("Invalid severity level")
    try:
        args.service_pattern = re.compile(args.filter_service) if args.filter_service is not None else None
    except re.error as error:
        parser.error(f"Invalid service regex: {safe_text(error)}")
    try:
        args.zone = None if args.timezone == "local" else ZoneInfo(args.timezone)
    except (ZoneInfoNotFoundError, ValueError):
        parser.error("Invalid timezone; use local, UTC or an installed IANA timezone")
    if args.summary and args.format == "tree":
        args.format = "summary"
    return args


def system_info(args: argparse.Namespace) -> None:
    print(f"python-logs {VERSION}")
    print("Parsers: traditional syslog, ISO syslog, RFC 5424 v1, journal JSON")
    print("Parser availability is independent of installed logging daemons.")
    print("journalctl:", safe_text(shutil.which("journalctl") or "not found"))
    if not args.no_rsyslog_detection:
        executable = shutil.which("rsyslogd")
        if executable:
            try:
                result = subprocess.run([executable, "-v"], capture_output=True,
                                        text=True, errors="replace", timeout=5)
                lines = result.stdout.splitlines()
                print("rsyslogd:", safe_text(lines[0] if lines and result.returncode == 0 else "version unavailable"))
            except (OSError, subprocess.TimeoutExpired):
                print("rsyslogd: version unavailable")
        else:
            print("rsyslogd: not found")


def main(argv: list[str] | None = None) -> int:
    args = parse_arguments(argv)
    if args.system_info:
        system_info(args)
        return 0
    now = datetime.now(UTC)
    try:
        source = select_source(args)
        check_export_paths(args, source)
        if source.kind == "journal" and args.input_format == "syslog":
            raise LogError("The selected source produces journal JSON; choose auto or journal")
        if args.dry_run:
            print(f"Source: {safe_text(source.description)}")
            print("No log data read or exported.")
            return 0
        if args.verbose:
            print(f"Source: {safe_text(source.description)}", file=sys.stderr)
        stats = ScanStats()
        parser = LogParser(now, args.zone, args.year,
                           "journal" if source.kind == "journal" else args.input_format)
        filters = Filters(args.service, args.service_pattern, args.filter_level,
                          args.filter_message, args.find_errors)
        with open_source(source, args, now, stats) as stream:
            entries = analyze(stream, parser, filters, args, now, stats)
        summary = summarize(entries, args)
        metadata = {
            "application": "python-logs", "version": VERSION,
            "read_at_utc": now.isoformat(), "source": source.description,
            "source_kind": source.kind, "max_days": args.max_days,
            "assumed_timezone": args.timezone, "traditional_year": args.year,
            "filters": {"service": args.service, "service_regex": args.filter_service,
                        "level": args.filter_level, "message": args.filter_message,
                        "errors_only": args.find_errors},
            "scan": stats.as_record(), "complete": stats.limit is None,
        }
        if args.export:
            with atomic_output(Path(args.export)) as output:
                write_json(output, metadata, summary, entries)
        if args.export_csv:
            with atomic_output(Path(args.export_csv)) as output:
                write_csv(output, entries, args.csv_raw)
        if args.format == "json":
            write_json(sys.stdout, metadata, summary, entries)
        elif args.format == "csv":
            write_csv(sys.stdout, entries, args.csv_raw)
        elif args.format == "summary":
            display_summary(summary, stats, sys.stdout)
        else:
            display_tree(entries, args, sys.stdout)
            if args.enable_analysis:
                display_summary(summary, stats, sys.stdout)
        if stats.limit is not None:
            print(f"python-logs: partial result ({stats.limit}); exports contain only retained entries",
                  file=sys.stderr)
            return 3
        return 0
    except BrokenPipeError:
        # A downstream command such as head closed the output normally.
        # Avoid a second BrokenPipeError during Python's automatic flush.
        with open(os.devnull, "w") as sink:
            os.dup2(sink.fileno(), sys.stdout.fileno())
        return 0
    except (LogError, OSError, EOFError, ValueError, lzma.LZMAError,
            subprocess.SubprocessError, OverflowError) as error:
        print(f"python-logs: {safe_text(error)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("python-logs: interrupted", file=sys.stderr)
        sys.exit(130)
