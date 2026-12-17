"""Tests for the aggregation / flagging logic, using the sample log."""

import os
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote

from analyze import analyze, render_html, render_text
from parser import parse_file

SAMPLE = os.path.join(os.path.dirname(__file__), "access.log.sample")

entries, _ = parse_file(SAMPLE)
report = analyze(entries, top_n=10)


def test_totals():
    assert report["total_requests"] == len(entries)
    assert report["unique_ips"] == len({e["ip"] for e in entries})
    assert report["unique_ips"] == 10


def test_status_breakdown():
    codes = {r["code"]: r["count"] for r in report["status_codes"]}
    assert codes[200] > 20
    assert codes[404] >= 50  # scanner hammering 404s
    assert codes[500] == 1
    assert codes[301] == 1
    assert sum(codes.values()) == report["total_requests"]


def test_top_ips_finds_scanner_first():
    top = report["top_ips"]
    assert top[0]["ip"] == "45.148.10.88"
    assert top[0]["count"] >= 50
    assert len(top) <= 10


def test_top_n_is_respected():
    small = analyze(entries, top_n=3)
    assert len(small["top_ips"]) == 3
    assert len(small["top_paths"]) == 3


def test_requests_per_hour_sums_to_total():
    assert sum(h["count"] for h in report["requests_per_hour"]) == len(entries)
    hours = [h["hour"] for h in report["requests_per_hour"]]
    assert hours == sorted(hours)


def test_requests_per_hour_keeps_days_separate():
    # Two requests in the same hour on different days must land in two
    # buckets: bucketing on hour-of-day alone merged them into one
    # "13:00" bar with count 2.
    entries = [
        _entry("/a", ip="203.0.113.21"),
        _entry("/b", ip="203.0.113.21"),
    ]
    entries[0]["time"] = datetime(2026, 10, 3, 13, 2, 11, tzinfo=timezone.utc)
    entries[1]["time"] = datetime(2026, 10, 4, 13, 5, 22, tzinfo=timezone.utc)
    hourly = analyze(entries)["requests_per_hour"]
    assert hourly == [
        {"hour": "2026-10-03 13:00 +0000", "count": 1},
        {"hour": "2026-10-04 13:00 +0000", "count": 1},
    ]


def test_requests_per_hour_keeps_dst_fallback_hours_separate():
    # On fall-back day 01:00 happens twice, an hour apart (-0700 then
    # -0800). Bucketing on the formatted wall-clock string merged
    # both into one bar with double count.
    entries = [
        _entry("/a", ip="203.0.113.21"),
        _entry("/b", ip="203.0.113.21"),
    ]
    entries[0]["time"] = datetime(
        2026, 11, 1, 1, 30, tzinfo=timezone(timedelta(hours=-7))
    )
    entries[1]["time"] = datetime(
        2026, 11, 1, 1, 30, tzinfo=timezone(timedelta(hours=-8))
    )
    hourly = analyze(entries)["requests_per_hour"]
    assert hourly == [
        {"hour": "2026-11-01 01:00 -0700", "count": 1},
        {"hour": "2026-11-01 01:00 -0800", "count": 1},
    ]


def test_scanner_flagged():
    scanners = report["scanners"]
    assert len(scanners) == 1
    assert scanners[0]["ip"] == "45.148.10.88"
    assert scanners[0]["requests_404"] >= 50


def test_attack_probes_flagged():
    probes = report["probes"]
    assert len(probes) == 3
    decoded = [unquote(p["path"]).lower() for p in probes]
    assert any("union select" in d for d in decoded)
    assert any("../" in d for d in decoded)
    assert any("<script" in d for d in decoded)


def test_probe_line_numbers_are_source_lines():
    # the sample log's two garbage lines sit before the first probe, so a
    # probe's "line" must be its real line in the file, not its position
    # among parsed entries
    import io
    from parser import parse_stream

    good = (
        '203.0.113.21 - - [03/Oct/2026:13:02:11 +0000] '
        '"GET /%2e%2e/etc/passwd HTTP/1.1" 200 12 "-" "curl/8.5.0"'
    )
    stream = io.StringIO("garbage line\n\n" + good + "\n")
    entries, skipped = parse_stream(stream)
    assert skipped == 1
    probes = analyze(entries)["probes"]
    assert len(probes) == 1
    assert probes[0]["line"] == 3


def test_rare_agents():
    agents = {r["agent"] for r in report["rare_agents"]}
    assert any("sqlmap" in a for a in agents)
    assert any("UptimeRobot" in a for a in agents)
    # the scanner's UA is reused, so it must NOT be rare
    assert not any("masscan" in a for a in agents)


def _burst_entries(ip, seconds, count):
    """Synthetic all-200 entries for one IP at the given second offsets."""
    base = datetime(2026, 10, 3, 13, 0, 0, tzinfo=timezone.utc)
    from datetime import timedelta
    return [
        {"ip": ip, "time": base + timedelta(seconds=s), "status": 200,
         "path": "/", "agent": "curl/8.5.0"}
        for s in seconds for _ in range(count)
    ]


def test_high_rate_ip_flagged_without_404s():
    # 600 successful requests inside one minute: flagged on rate alone.
    entries = _burst_entries("198.51.100.99", [0], 600)
    scanners = analyze(entries)["scanners"]
    assert len(scanners) == 1
    assert scanners[0]["ip"] == "198.51.100.99"
    assert scanners[0]["requests_404"] == 0
    assert scanners[0]["peak_requests_per_min"] == 600


def test_burst_across_minute_boundary_flagged():
    # 300 requests at 13:00:59 and 300 at 13:01:00: a clock-minute
    # bucket count would miss this, the sliding window catches it.
    entries = _burst_entries("198.51.100.98", [59, 60], 300)
    scanners = analyze(entries)["scanners"]
    assert len(scanners) == 1
    assert scanners[0]["peak_requests_per_min"] == 600


def test_just_under_rate_threshold_not_flagged():
    entries = _burst_entries("198.51.100.97", [0], 499)
    assert analyze(entries)["scanners"] == []


def test_rate_only_scanner_message_omits_404_wording():
    # flagged on rate alone: the report must not claim it returned 0 404s
    report = analyze(_burst_entries("198.51.100.99", [0], 600))
    for out in (render_text(report), render_html(report)):
        assert "198.51.100.99" in out
        assert "0 404s" not in out
        assert "burst: 600 requests" in out


def test_text_report_mentions_flags():
    text = render_text(report, skipped=2, top_n=10)
    assert "45.148.10.88" in text
    assert "possible scan" in text
    assert "possible attack probe" in text
    assert "skipped lines  : 2" in text


def test_html_report_has_same_sections():
    html = render_html(report, skipped=2, top_n=10)
    assert "<!DOCTYPE html>" in html
    assert "45.148.10.88" in html
    assert "possible scan" in html
    assert "possible attack probe" in html
    assert "skipped lines: 2" in html
    assert "requests per hour" in html


def test_html_report_escapes_log_content():
    # paths and user agents come straight from the log -- markup in them
    # must be escaped, not rendered as live HTML
    nasty = {
        "total_requests": 1,
        "unique_ips": 1,
        "status_codes": [{"code": 200, "count": 1}],
        "top_ips": [{"ip": "203.0.113.1", "count": 1}],
        "top_paths": [{"path": "/<script>alert(1)</script>", "count": 1}],
        "requests_per_hour": [{"hour": "13:00", "count": 1}],
        "scanners": [],
        "probes": [{
            "line": 1, "ip": "203.0.113.1",
            "path": "/<script>alert(1)</script>", "status": 200,
        }],
        "rare_agents": [{"agent": "<b>evil</b>", "ip": "203.0.113.1"}],
    }
    html = render_html(nasty)
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "&lt;b&gt;evil&lt;/b&gt;" in html
    assert "<script>alert(1)</script>" not in html
    assert "<b>evil</b>" not in html


def _entry(path, ip="1.2.3.4"):
    return {
        "ip": ip,
        "time": datetime(2026, 11, 12, 10, 0, 0, tzinfo=timezone.utc),
        "method": "GET",
        "path": path,
        "status": 200,
        "size": 100,
        "agent": "test-agent",
    }


def test_double_encoded_traversal_flagged_as_probe():
    # %252e decodes once to %2e, only a second pass reveals ../
    entries = [_entry("/%252e%252e%252fetc%252fpasswd")]
    probes = analyze(entries)["probes"]
    assert len(probes) == 1
    assert probes[0]["path"] == "/%252e%252e%252fetc%252fpasswd"


def test_triple_encoded_traversal_flagged_as_probe():
    # %2525252e needs four decode passes to reveal ../ -- the old
    # 3-pass cap stopped at %2e%2e%2f and the probe went unflagged
    entries = [_entry("/%2525252e%2525252e%2525252fetc%2525252fpasswd")]
    probes = analyze(entries)["probes"]
    assert len(probes) == 1
    assert probes[0]["path"] == "/%2525252e%2525252e%2525252fetc%2525252fpasswd"


def test_single_encoded_traversal_still_flagged():
    entries = [_entry("/%2e%2e/%2e%2e/etc/passwd")]
    assert len(analyze(entries)["probes"]) == 1


def test_backslash_traversal_flagged_as_probe():
    # IIS/Windows traversal uses ..\ -- raw or %5c-encoded, it is the
    # same attack as ../ and used to go unflagged
    for path in (r"/static/..\..\windows\win.ini",
                 "/static/..%5c..%5cetc%5cpasswd"):
        assert len(analyze([_entry(path)])["probes"]) == 1


def test_plus_encoded_union_select_flagged_as_probe():
    # '+' means a space in a query string, so '1+UNION+SELECT' is the
    # same injection as '1 UNION SELECT' -- unquote alone leaves the
    # pluses in place and the pattern never matches
    entries = [_entry("/search?q=1+UNION+SELECT+1,2,3--")]
    probes = analyze(entries)["probes"]
    assert len(probes) == 1
    assert probes[0]["path"] == "/search?q=1+UNION+SELECT+1,2,3--"


def test_union_all_select_flagged_as_probe():
    # the ALL variant is the more common sqlmap payload; it used to
    # slip past the bare 'union select' pattern entirely
    entries = [_entry("/search?q=1+UNION+ALL+SELECT+password+FROM+users--")]
    probes = analyze(entries)["probes"]
    assert len(probes) == 1


def test_plain_path_not_flagged():
    entries = [_entry("/about")]
    assert analyze(entries)["probes"] == []
