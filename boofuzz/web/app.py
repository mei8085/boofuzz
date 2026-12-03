import re
import os

import flask
from flask import Flask, abort, redirect, render_template, Response

from .. import exception

MAX_LOG_LINE_LEN = 1500

prefix = os.environ.get("FLASK_APP_PREFIX", "")

app = Flask(__name__, static_url_path=f"{prefix}")
app.session = None  # Initialize your session as needed


def commify(number):
    number = str(number)
    processing = 1
    regex = re.compile(r"^(-?\d+)(\d{3})")
    while processing:
        number, processing = regex.subn(r"\1,\2", number)
    return number


@app.template_filter("raw_text")
def raw_text_filter(value):
    """Render arbitrary monitor/crash content as text for a ``<pre>`` block.

    Crash synopses may arrive as ``str`` (from the result database) or as
    ``bytes`` (from a live monitor); monitor data is always raw bytes. Decode
    leniently so the original content is displayed instead of a Python repr
    or hex dump. Jinja's auto-escaping still applies to the result.
    """
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        if isinstance(value, memoryview):
            value = value.tobytes()
        elif isinstance(value, bytearray):
            value = bytes(value)
        return value.decode("utf-8", errors="replace")
    return str(value)


def _record_data(record):
    """Return the raw bytes payload of a monitor-data record or raw blob."""
    if isinstance(record, dict):
        data = record.get("data", record)
    else:
        data = getattr(record, "data", record)
    if isinstance(data, memoryview):
        return data.tobytes()
    if isinstance(data, bytearray):
        return bytes(data)
    return data


def _monitor_data_records(session, test_case_id):
    """Return the monitor data records for a test case.

    Works with both :class:`~boofuzz.sessions.session.Session` (live run,
    in-memory map) and :class:`~boofuzz.sessions.session_info.SessionInfo`
    (result database reopened with ``boo open``), as well as lightweight
    test doubles that only expose the ``monitor_data`` mapping.
    """
    getter = getattr(session, "get_monitor_data", None)
    if callable(getter):
        return list(getter(test_case_id) or [])

    data_map = getattr(session, "monitor_data", None)
    if not data_map:
        return []

    blobs = data_map.get(test_case_id, []) if hasattr(data_map, "get") else []
    return [{"monitor_name": "", "data": blob} for blob in blobs]


@app.route(f"{prefix}/togglepause")
def pause():
    # Flip our state
    app.session.is_paused = not app.session.is_paused
    return redirect(flask.url_for("index"))


@app.route(f"{prefix}/test-case/<int:crash_id>")
def test_case(crash_id):
    try:
        test_case = app.session.test_case_data(crash_id)
    except exception.BoofuzzNoSuchTestCase:
        test_case = None

    return render_template(
        "test-case.html",
        crash_id=crash_id,
        crashinfo=app.session.monitor_results.get(crash_id, None),
        test_case=test_case,
        monitor_data=_monitor_data_records(app.session, crash_id),
    )


@app.route(f"{prefix}/test-case/<int:crash_id>/monitor-data/<int:data_index>")
def test_case_monitor_data(crash_id, data_index):
    """Serve one monitor-data payload as its original raw bytes.

    This gives large or binary evidence (e.g. PCAP captures) an exact
    download independent of the HTML rendering.
    """
    records = _monitor_data_records(app.session, crash_id)
    if data_index < 0 or data_index >= len(records):
        abort(404)
    data = _record_data(records[data_index])
    if not isinstance(data, (bytes, bytearray, memoryview)):
        data = str(data).encode("utf-8", errors="replace")
    return Response(bytes(data), mimetype="application/octet-stream")


@app.route(f"{prefix}/api/current-test-case")
def current_test_case_update():
    data = {"index": app.session.total_mutant_index, "log_data": _get_log_data(app.session.total_mutant_index)}
    return flask.jsonify(data)


@app.route(f"{prefix}/api/test-case/<int:test_case_index>")
def api_test_case(test_case_index):
    data = {"index": test_case_index, "log_data": _get_log_data(test_case_id=test_case_index)}
    return flask.jsonify(data)


def _get_log_data(test_case_id):
    results = []
    try:
        case = app.session.test_case_data(test_case_id)
    except exception.BoofuzzNoSuchTestCase:
        return None
    if case is not None:
        results.append({"css_class": case.css_class, "log_line": case.html_log_line})
        for step in case.steps:
            line = step.html_log_line
            results.append({"css_class": step.css_class, "log_line": line})
    return results


@app.route(f"{prefix}/api/current-run")
def index_update():
    data = {
        "session_info": {
            "is_paused": app.session.is_paused,
            "current_index": app.session.total_mutant_index,
            "num_mutations": app.session.total_num_mutations,
            "current_index_element": app.session.mutant_index if app.session is not None else None,
            "num_mutations_element": (
                app.session.fuzz_node.get_num_mutations() if app.session.fuzz_node is not None else None
            ),
            "current_element": app.session.fuzz_node.name if app.session.fuzz_node is not None else None,
            "current_test_case_name": app.session.current_test_case_name,
            "crashes": _crash_summary_info(),
            "runtime": app.session.runtime,
            "exec_speed": app.session.exec_speed,
        }
    }

    return flask.jsonify(data)


@app.route(f"{prefix}/")
def index():
    crashes = _crash_summary_info()

    # which node (request) are we currently fuzzing.
    if app.session.fuzz_node is not None and app.session.fuzz_node.name:
        current_name = app.session.fuzz_node.name
    else:
        current_name = "[N/A]"

    # render sweet progress bars.
    if app.session.fuzz_node is not None:
        mutant_index = float(app.session.mutant_index)
        num_mutations = float(app.session.fuzz_node.get_num_mutations())

        try:
            progress_current = min(mutant_index / num_mutations, 1)
        except ZeroDivisionError:
            progress_current = 0
        num_bars = int(progress_current * 50)
        progress_current_bar = "[" + "=" * num_bars + "&nbsp;" * (50 - num_bars) + "]"
        progress_current = "%.3f%%" % (progress_current * 100)
    else:
        progress_current = 0
        progress_current_bar = ""
        mutant_index = 0
        num_mutations = 100  # TODO improve template instead of hard coding fake values

    total_mutant_index = float(app.session.total_mutant_index)
    total_num_mutations = app.session.total_num_mutations
    if total_num_mutations is None:
        progress_total = 0
    else:
        try:
            progress_total = min(total_mutant_index / total_num_mutations, 1)
        except ZeroDivisionError:
            progress_total = 0

    num_bars = int(progress_total * 50)
    progress_total_bar = "[" + "=" * num_bars + "&nbsp;" * (50 - num_bars) + "]"
    progress_total = "%.3f%%" % (progress_total * 100)

    state = {
        "session": app.session,
        "current_mutant_index": commify(int(mutant_index)),
        "current_name": current_name,
        "current_num_mutations": commify(int(num_mutations)),
        "progress_current": progress_current,
        "progress_current_bar": progress_current_bar,
        "progress_total": progress_total,
        "progress_total_bar": progress_total_bar,
        "total_mutant_index": commify(int(total_mutant_index)),
        "total_num_mutations": commify(int(total_num_mutations)) if total_num_mutations is not None else None,
    }

    return render_template("index.html", state=state, crashes=crashes)


def _crash_summary_info():
    crashes = []
    procmon_result_keys = list(app.session.monitor_results)
    procmon_result_keys.sort()
    for key in procmon_result_keys:
        val = app.session.monitor_results[key]
        # Crash synopses are normally strings, but normalize bytes too so the
        # JSON API and the server-rendered table always receive text.
        reasons = [raw_text_filter(reason) for reason in val] if val is not None else val
        status_bytes = "&nbsp;"

        monitor_records = _monitor_data_records(app.session, key)
        if monitor_records:
            total_bytes = sum(len(_record_data(record)) for record in monitor_records)
            status_bytes = commify(total_bytes)

        crash = {"key": key, "reasons": reasons, "status_bytes": status_bytes}
        crashes.append(crash)
    return crashes
