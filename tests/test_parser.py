"""Tests for the combined-log parser."""

import os

from parser import parse_file, parse_line, parse_stream

SAMPLE = os.path.join(os.path.dirname(__file__), "access.log.sample")

GOOD_LINE = (
    '203.0.113.21 - - [03/Oct/2026:13:02:11 +0000] "GET /about HTTP/1.1" '
    '200 6210 "http://example.com/" '
    '"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0.0.0"'
)


def test_parse_valid_line():
    e = parse_line(GOOD_LINE)
    assert e["ip"] == "203.0.113.21"
    assert e["user"] == "-"
    assert e["method"] == "GET"
    assert e["path"] == "/about"
    assert e["protocol"] == "HTTP/1.1"
    assert e["status"] == 200
    assert e["size"] == 6210
    assert e["referer"] == "http://example.com/"
    assert "Chrome/126.0.0.0" in e["agent"]
    assert (e["time"].year, e["time"].month, e["time"].day) == (2026, 10, 3)
    assert e["time"].hour == 13


def test_parse_dash_request_line():
    # servers log "-" as the request when the request line itself was
    # unparseable (TLS to an HTTP port, scanner garbage) -- those 400s
    # are real traffic and must not vanish into the skipped count
    e = parse_line(
        '198.51.100.7 - - [03/Oct/2026:13:02:11 +0000] "-" '
        '400 157 "-" "-"'
    )
    assert e["ip"] == "198.51.100.7"
    assert e["status"] == 400
    assert e["method"] == "-"
    assert e["path"] == "-"
    assert e["protocol"] == "-"


def test_parse_protocol_less_request():
    # HTTP/0.9-style requests have no protocol token: "GET /"
    e = parse_line(
        '198.51.100.7 - - [03/Oct/2026:13:02:11 +0000] "GET /" '
        '400 157 "-" "curl/8.5.0"'
    )
    assert e["method"] == "GET"
    assert e["path"] == "/"
    assert e["protocol"] == "-"
    assert e["status"] == 400


def test_dash_request_burst_counts_as_entries():
    import io

    line = (
        '198.51.100.7 - - [03/Oct/2026:13:02:11 +0000] "-" '
        '400 157 "-" "-"\n'
    )
    entries, skipped = parse_stream(io.StringIO(line * 5))
    assert len(entries) == 5
    assert skipped == 0


def test_parse_escaped_quotes_in_referer_and_agent():
    # Apache escapes '"' inside header-derived fields as \" so log
    # lines can't be forged. A parser that stops at the first quote
    # drops the referer line as malformed and truncates the agent.
    import io

    referer_line = (
        r'203.0.113.21 - - [03/Oct/2026:13:02:11 +0000] "GET / HTTP/1.1" '
        r'200 12 "http://example.com/\"x\"" "curl/8.5.0"'
    )
    e = parse_line(referer_line)
    assert e["referer"] == 'http://example.com/"x"'
    assert e["agent"] == "curl/8.5.0"

    agent_line = (
        r'203.0.113.21 - - [03/Oct/2026:13:02:11 +0000] "GET / HTTP/1.1" '
        r'200 12 "-" "Mozilla/5.0 \"test\" agent"'
    )
    e = parse_line(agent_line)
    assert e["agent"] == 'Mozilla/5.0 "test" agent'

    entries, skipped = parse_stream(
        io.StringIO(referer_line + "\n" + agent_line + "\n")
    )
    assert len(entries) == 2
    assert skipped == 0


def test_parse_dash_size_becomes_zero():
    e = parse_line(
        '203.0.113.21 - - [03/Oct/2026:13:02:11 +0000] "HEAD / HTTP/1.1" '
        '200 - "-" "curl/8.5.0"'
    )
    assert e["size"] == 0


def test_malformed_lines_return_none():
    assert parse_line("this is not a log line at all") is None
    assert parse_line("") is None
    assert parse_line("203.0.113.21 - - [garbage] \"GET / HTTP/1.1\" 200 12") is None


def test_bad_timestamp_is_malformed():
    line = GOOD_LINE.replace("03/Oct/2026:13:02:11 +0000", "not-a-date")
    assert parse_line(line) is None


def test_non_numeric_size_is_malformed():
    # a line that matches the regex but has junk where the byte count goes
    # used to crash with ValueError; now the line is skipped like any other
    line = GOOD_LINE.replace("6210", "abc")
    assert parse_line(line) is None


def test_sample_log_parses_with_skip_count():
    entries, skipped = parse_file(SAMPLE)
    assert skipped == 2  # the two garbage lines
    assert len(entries) > 80
    ips = {e["ip"] for e in entries}
    assert "45.148.10.88" in ips  # the scanner
    assert "203.0.113.21" in ips


def test_parse_stream_reads_from_text_stream():
    import io
    from parser import parse_stream

    stream = io.StringIO(GOOD_LINE + "\nnot a log line\n\n")
    entries, skipped = parse_stream(stream)
    assert len(entries) == 1
    assert entries[0]["ip"] == "203.0.113.21"
    assert skipped == 1  # blank line is ignored, garbage line is skipped


def test_entries_carry_source_line_numbers():
    import io
    from parser import parse_stream

    # garbage on line 1, blank on line 2, good lines on 3 and 4 -- the
    # entries must keep their real line numbers, not 1 and 2
    stream = io.StringIO(
        "not a log line\n\n" + GOOD_LINE + "\n" + GOOD_LINE + "\n"
    )
    entries, skipped = parse_stream(stream)
    assert skipped == 1
    assert [e["line"] for e in entries] == [3, 4]
