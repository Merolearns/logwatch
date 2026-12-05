"""Parse Apache/Nginx combined log format lines into dicts.

Example line:
    203.0.113.21 - - [03/Oct/2026:13:02:11 +0000] "GET / HTTP/1.1" 200 4523 "-" "Mozilla/5.0 ..."
"""

import re
from datetime import datetime

# https://httpd.apache.org/docs/2.4/logs.html#combined
# The request group also accepts "-" (logged when the request line
# itself was unparseable -- TLS to an HTTP port, scanner garbage) and
# protocol-less requests like "GET /". Dropping those lines would hide
# exactly the traffic this tool exists to spot.
# The referer/agent groups are escape-aware: Apache escapes '"' and
# '\' inside header-derived fields as \" and \\ so lines can't be
# forged, and a plain [^"]* stops at the first escaped quote -- the
# line then fails to parse (referer) or the agent is silently
# truncated at the backslash.
COMBINED_RE = re.compile(
    r'(?P<ip>\S+) \S+ (?P<user>\S+) '
    r'\[(?P<time>[^\]]+)\] '
    r'"(?:(?P<method>\S+) (?P<path>\S+)(?: (?P<protocol>[^"]*))?|-)" '
    r'(?P<status>\d{3}) (?P<size>\S+) '
    r'"(?P<referer>(?:\\.|[^"\\])*)" "(?P<agent>(?:\\.|[^"\\])*)"'
)


def _unescape(value):
    """Undo Apache's log escaping of '"' and '\\' in a quoted field."""
    return re.sub(r'\\(["\\])', r"\1", value)

TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


def parse_line(line):
    """Parse a single combined-log line.

    Returns a dict with keys: ip, user, time (datetime), method, path,
    protocol, status (int), size (int, 0 when '-'), referer, agent.
    Returns None when the line doesn't look like a combined log entry.
    """
    match = COMBINED_RE.match(line)
    if not match:
        return None

    entry = match.groupdict()
    entry["referer"] = _unescape(entry["referer"])
    entry["agent"] = _unescape(entry["agent"])
    # "-" request lines and protocol-less requests leave these unset;
    # "-" keeps downstream code (top paths, probe matching) safe
    entry["method"] = entry["method"] or "-"
    entry["path"] = entry["path"] or "-"
    entry["protocol"] = entry["protocol"] or "-"
    try:
        entry["time"] = datetime.strptime(entry["time"], TIME_FORMAT)
    except ValueError:
        return None  # timestamp didn't parse, treat as malformed

    entry["status"] = int(entry["status"])
    try:
        entry["size"] = 0 if entry["size"] == "-" else int(entry["size"])
    except ValueError:
        return None  # size isn't a number or '-', treat as malformed
    return entry


def parse_stream(stream):
    """Parse log lines from an already-open text stream (e.g. sys.stdin).

    Returns (entries, skipped): parsed entry dicts and the count of
    malformed/blank lines that were skipped. Each entry carries its
    source "line" number (1-based), so reports that cite a line -- the
    probe list, for instance -- point at the real line in the file,
    not at the entry's position after skipped lines were dropped.
    """
    entries = []
    skipped = 0
    for lineno, line in enumerate(stream, start=1):
        line = line.rstrip("\n")
        if not line.strip():
            continue
        entry = parse_line(line)
        if entry is None:
            skipped += 1
        else:
            entry["line"] = lineno
            entries.append(entry)
    return entries, skipped


def parse_file(path):
    """Parse every line of a log file.

    Returns (entries, skipped): parsed entry dicts and the count of
    malformed/blank lines that were skipped.
    """
    with open(path, encoding="utf-8", errors="replace") as f:
        return parse_stream(f)
