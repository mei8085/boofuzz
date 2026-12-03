"""Tests for unified Linux crash classification and bucketing.

Covers the requirements of the unified crash record:

* signal exits, raw wait statuses and decoded return codes are normalized,
* Sanitizer summaries (ASan/UBSan/TSan style) are parsed and de-duplicated,
* a signal termination and a Sanitizer diagnosis for the same target source
  and root cause land in one bucket,
* clean normal exits are not counted as crashes,
* duplicate summaries and repeated post_send calls do not duplicate records,
* the canonical synopsis (signal + exit status + Sanitizer summary + target
  source) is identical in the monitor crash output and the results database.

The integration tests drive the real ``ProcessMonitorLocal`` /
``DebuggerThreadSimple`` against small Python target processes (no compiler
required) and a real SQLite results database through a ``Session``.
"""

import socket
import sys
import textwrap
import time

import pytest

from boofuzz import blocks
from boofuzz.fuzz_logger_db import FuzzLoggerDbReader
from boofuzz.utils import crash_binning, crash_classification
from boofuzz.utils import debugger_thread_simple as dts_module
from boofuzz.utils.debugger_thread_simple import DebuggerThreadSimple
from boofuzz.utils.process_monitor_local import ProcessMonitorLocal

PYTHON = sys.executable

ASAN_STACK_REPORT = textwrap.dedent("""\
    =================================================================
    ==12345==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7fff00001234
    WRITE of size 1 at 0x7fff00001234 thread T0
        #0 0x5555 in main /tmp/unified_crash/vuln.c:4
    SUMMARY: AddressSanitizer: stack-buffer-overflow /tmp/unified_crash/vuln.c:4 in main
    """)

ASAN_HEAP_REPORT = textwrap.dedent("""\
    ==22222==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000001234
    WRITE of size 4 at 0x602000001234 thread T0
        #0 0x5555 in handle /tmp/unified_crash/tcp_target.c:42
    SUMMARY: AddressSanitizer: heap-buffer-overflow /tmp/unified_crash/tcp_target.c:42 in handle
    """)


# ---------------------------------------------------------------------------
# Pure classification / bucketing unit tests
# ---------------------------------------------------------------------------


class TestExitStatusParsing:
    def test_raw_signal_status_without_core(self):
        info = crash_classification.parse_raw_wait_status(11)  # SIGSEGV, no core bit
        assert info.kind == "signaled"
        assert info.signal == 11
        assert info.signal_name == "SIGSEGV"
        assert info.core_dumped is False
        assert info.is_crash_signal is True

    def test_raw_signal_status_with_core_flag(self):
        # wait(2) encodes SIGSEGV(11) plus the core-dump bit (0x80) => 139.
        info = crash_classification.parse_raw_wait_status(139)
        assert info.kind == "signaled"
        assert info.signal == 11
        assert info.signal_name == "SIGSEGV"
        assert info.core_dumped is True
        assert "core dumped" in info.describe()

    def test_raw_clean_exit_zero(self):
        info = crash_classification.parse_raw_wait_status(0)
        assert info.kind == "exited"
        assert info.exit_code == 0
        assert info.is_clean_exit is True

    def test_raw_exit_code_one_is_shifted(self):
        # exit(1) => wait status (1 << 8) = 256.
        info = crash_classification.parse_raw_wait_status(256)
        assert info.kind == "exited"
        assert info.exit_code == 1
        assert info.is_clean_exit is False

    def test_decoded_negative_returncode_is_signal(self):
        info = crash_classification.parse_decoded_returncode(-11)
        assert info.kind == "signaled"
        assert info.signal == 11
        assert info.signal_name == "SIGSEGV"

    def test_decoded_positive_returncode_is_exit(self):
        info = crash_classification.parse_decoded_returncode(1)
        assert info.kind == "exited"
        assert info.exit_code == 1

    def test_parse_process_exit_prefers_raw_status(self):
        info = crash_classification.parse_process_exit(wait_status=139, returncode=-11)
        assert info.raw_status == 139
        assert info.signal == 11
        assert info.core_dumped is True

    def test_none_status_is_unknown(self):
        info = crash_classification.parse_process_exit()
        assert info.kind == "unknown"
        assert not info.is_clean_exit


class TestSanitizerParsing:
    def test_parses_asan_summary(self):
        report = crash_classification.parse_sanitizer_output(ASAN_STACK_REPORT)
        assert report.has_diagnostics
        finding = report.primary
        assert finding.sanitizer == "AddressSanitizer"
        assert finding.error_type == "stack-buffer-overflow"
        assert finding.location == "/tmp/unified_crash/vuln.c:4 in main"
        assert finding.occurrences == 1
        assert "SUMMARY: AddressSanitizer: stack-buffer-overflow" in finding.summary

    def test_duplicate_summaries_are_merged_with_count(self):
        doubled = ASAN_STACK_REPORT + "\n" + ASAN_STACK_REPORT
        report = crash_classification.parse_sanitizer_output(doubled)
        assert len(report.findings) == 1
        assert report.findings[0].occurrences == 2

    def test_header_only_output_falls_back_to_header(self):
        text = "==9==ERROR: AddressSanitizer: heap-use-after-free on address 0x1 at pc 0x2\n"
        report = crash_classification.parse_sanitizer_output(text)
        assert report.has_diagnostics
        assert report.primary.sanitizer == "AddressSanitizer"
        assert report.primary.error_type == "heap-use-after-free"

    def test_ubsan_runtime_error(self):
        text = "/tmp/x/ub.c:7:3: runtime error: signed integer overflow: 2147483647 + 1\n"
        report = crash_classification.parse_sanitizer_output(text)
        assert report.has_diagnostics
        assert report.primary.sanitizer == "UndefinedBehaviorSanitizer"
        assert "signed integer overflow" in report.primary.error_type

    def test_tsan_summary(self):
        text = "SUMMARY: ThreadSanitizer: data race /tmp/x/race.c:10 in thread_func\n"
        report = crash_classification.parse_sanitizer_output(text)
        assert report.primary.sanitizer == "ThreadSanitizer"
        assert report.primary.error_type == "data race"
        assert "/tmp/x/race.c:10" in report.primary.location

    def test_no_sanitizer_output(self):
        assert not crash_classification.parse_sanitizer_output("just some normal log\n").has_diagnostics
        assert not crash_classification.parse_sanitizer_output(b"", None).has_diagnostics

    def test_bytes_and_str_combined(self):
        report = crash_classification.parse_sanitizer_output(
            b"SUMMARY: AddressSanitizer: double-free /tmp/x/d.c:2\n", "trailing"
        )
        assert report.primary.error_type == "double-free"


class TestUnifiedBucketing:
    def test_clean_exit_is_not_crash(self):
        record = crash_classification.build_crash_record(wait_status=0, target_source=["/bin/true"], test_number=1)
        assert record.is_crash is False
        assert record.root_cause_kind == "normal-exit"
        assert "Classification: NOT A CRASH" in record.synopsis
        assert "clean normal exit with code 0" in record.synopsis

    def test_plain_signal_is_crash_bucketed_by_signal(self):
        record = crash_classification.build_crash_record(
            wait_status=139, target_source=["/tmp/targets/segv"], test_number=2
        )
        assert record.is_crash is True
        assert record.root_cause_kind == "signal"
        assert "SIGSEGV" in record.root_cause
        assert record.bucket_key.endswith("signal:SIGSEGV")
        assert "SIGSEGV (11)" in record.synopsis

    def test_asan_exit_and_asan_abort_share_bucket(self):
        """The same Sanitizer root cause must unify exit-1 and SIGABRT deaths."""
        exit_record = crash_classification.build_crash_record(
            returncode=1,
            stderr=ASAN_STACK_REPORT,
            target_source=["/tmp/targets/asan_bin"],
            test_number=3,
        )
        abort_record = crash_classification.build_crash_record(
            wait_status=134,  # SIGABRT(6) | core bit
            stderr=ASAN_STACK_REPORT,
            target_source=["/tmp/targets/asan_bin"],
            test_number=4,
        )
        assert exit_record.is_crash and abort_record.is_crash
        assert exit_record.root_cause_kind == abort_record.root_cause_kind == "sanitizer"
        assert exit_record.bucket_key == abort_record.bucket_key
        assert exit_record.bucket_id == abort_record.bucket_id

    def test_signal_only_and_sanitizer_of_same_source_are_distinct_evidence(self):
        signal_record = crash_classification.build_crash_record(wait_status=11, target_source=["/tmp/targets/asan_bin"])
        asan_record = crash_classification.build_crash_record(
            returncode=1, stderr=ASAN_STACK_REPORT, target_source=["/tmp/targets/asan_bin"]
        )
        assert signal_record.bucket_key != asan_record.bucket_key

    def test_target_source_scopes_bucket(self):
        first = crash_classification.build_crash_record(
            returncode=1, stderr=ASAN_STACK_REPORT, target_source=["/tmp/targets/a"]
        )
        second = crash_classification.build_crash_record(
            returncode=1, stderr=ASAN_STACK_REPORT, target_source=["/tmp/targets/b"]
        )
        assert first.bucket_key != second.bucket_key
        assert first.target_source == "/tmp/targets/a"
        assert second.target_source == "/tmp/targets/b"

    def test_synopsis_contains_all_unified_fields(self):
        record = crash_classification.build_crash_record(
            wait_status=134,
            stderr=ASAN_HEAP_REPORT,
            target_source=[["/tmp/targets/tcp_server", "9999"]],
            test_number=7,
        )
        synopsis = record.synopsis
        for marker in (
            "BOOFUZZ UNIFIED CRASH RECORD",
            "Bucket key:",
            "Target source: /tmp/targets/tcp_server 9999",
            "Test case: 7",
            "Exit status:",
            "terminated by SIGABRT (6)",
            "Sanitizer summary:",
            "SUMMARY: AddressSanitizer: heap-buffer-overflow /tmp/unified_crash/tcp_target.c:42 in handle",
            "Root cause: AddressSanitizer heap-buffer-overflow",
        ):
            assert marker in synopsis, marker

    def test_registry_groups_and_counts(self):
        registry = crash_classification.CrashBucketRegistry()
        r1 = crash_classification.build_crash_record(
            returncode=1, stderr=ASAN_STACK_REPORT, target_source="asan_bin", test_number=1
        )
        r2 = crash_classification.build_crash_record(
            wait_status=134, stderr=ASAN_STACK_REPORT, target_source="asan_bin", test_number=2
        )
        r3 = crash_classification.build_crash_record(wait_status=11, target_source="segv_bin", test_number=3)
        b1 = registry.add(r1)
        b2 = registry.add(r2)
        registry.add(r3)
        assert b1 is b2
        assert b1.count == 2
        assert len(registry) == 2
        assert b1.bucket_id == r1.bucket_id
        # Each record's canonical synopsis carries the bucket occurrence count
        # as of when that record was grouped (the second record sees count 2).
        assert "occurrences=1" in r1.synopsis
        assert "occurrences=2" in r2.synopsis
        report = registry.render_report()
        assert "2 bucket(s), 3 crash record(s)" in report
        assert "signals=SIGABRT" in b1.render()
        assert "exit_codes=1" in b1.render()
        assert "SUMMARY: AddressSanitizer: stack-buffer-overflow" in b1.render()

    def test_registry_json_roundtrip(self, tmp_path):
        registry = crash_classification.CrashBucketRegistry()
        registry.add(
            crash_classification.build_crash_record(returncode=1, stderr=ASAN_STACK_REPORT, target_source="asan_bin")
        )
        path = str(tmp_path / "buckets.json")
        registry.export_json(path)
        loaded = crash_classification.CrashBucketRegistry().import_json(path)
        assert len(loaded) == 1
        assert loaded.buckets[list(loaded.buckets)[0]].count == 1

    def test_crash_binning_records_unified_crash(self):
        binning = crash_binning.CrashBinning()
        record = crash_classification.build_crash_record(
            returncode=1, stderr=ASAN_STACK_REPORT, target_source="asan_bin", test_number=5
        )
        bucket = binning.record_unified_crash(record)
        assert bucket.count == 1
        assert len(binning.unified_buckets) == 1
        assert record.bucket_key in binning.bins
        mirror = binning.bins[record.bucket_key][0]
        assert mirror.extra == 5
        assert mirror.crash_record is record
        assert "AddressSanitizer" in mirror.exception_module
        assert "Unified crash bucket report" in binning.unified_crash_report()

    def test_target_source_normalization_shapes(self):
        assert crash_classification.normalize_target_source(None) == "unknown-target"
        # A nested argv list is one command with arguments.
        assert crash_classification.normalize_target_source([["/usr/bin/python3", "s.py"]]) == "/usr/bin/python3 s.py"
        assert crash_classification.normalize_target_source([["/bin/target", "--x"]]) == "/bin/target --x"
        # A flat list of strings is a list of separate commands (as spawn iterates).
        assert crash_classification.normalize_target_source(["/usr/bin/python3", "s.py"]) == "/usr/bin/python3 ; s.py"
        assert crash_classification.default_target_source([["/bin/t"]], "proc") == "/bin/t"
        assert crash_classification.default_target_source(None, "myproc") == "myproc"


# ---------------------------------------------------------------------------
# Integration with the real local process monitor
# ---------------------------------------------------------------------------

NORMAL_SCRIPT = """
import sys
print("normal target ok")
sys.exit(0)
"""

SEGV_SCRIPT = """
import os, signal
print("about to segfault", flush=True)
os.kill(os.getpid(), signal.SIGSEGV)
"""

ASAN_EXIT_SCRIPT = """
import sys
report = {report!r}
sys.stderr.write(report)
sys.stderr.write(report)  # duplicate summary on purpose
sys.exit(1)
""".format(report=ASAN_STACK_REPORT)

ASAN_SAME_SCRIPT = """
import os, signal, sys
mode = os.environ.get("CRASH_MODE", "exit")
sys.stderr.write({report!r})
sys.stderr.flush()
if mode == "abort":
    os.kill(os.getpid(), signal.SIGABRT)
sys.exit(1)
""".format(report=ASAN_STACK_REPORT)

LIVE_SLEEP_SCRIPT = "import time; time.sleep(30)"


@pytest.fixture
def fast_timing(monkeypatch):
    """Compress the fixed settle/restart sleeps while keeping real yields."""
    real_sleep = time.sleep

    def paced_sleep(seconds=0, *args, **kwargs):
        try:
            secs = float(seconds)
        except (TypeError, ValueError):
            secs = 0.0
        if secs > 0:
            real_sleep(min(secs, 0.02))

    monkeypatch.setattr("time.sleep", paced_sleep)
    monkeypatch.setattr(dts_module, "POST_SEND_ALIVE_GRACE", 0.2)
    yield


@pytest.fixture(autouse=True)
def _reset_boofuzz_requests():
    blocks.REQUESTS.clear()
    yield
    blocks.REQUESTS.clear()


def _write_script(tmp_path, name, content):
    path = tmp_path / name
    path.write_text(textwrap.dedent(content))
    return str(path)


def _make_monitor(tmp_path, crash_name="crash-bin.txt", level=0):
    return ProcessMonitorLocal(
        crash_filename=str(tmp_path / crash_name),
        debugger_class=DebuggerThreadSimple,
        level=level,
    )


def _start_generation(pm, script, test_number, args=None):
    argv = [PYTHON, script] + list(args or [])
    pm.set_start_commands([argv])
    pm.pre_send(test_number)
    debugger = pm.debugger_thread
    assert debugger._death_ready.wait(20), "debugger did not finish target death"
    return debugger


def _block_count(text):
    return text.count("BOOFUZZ UNIFIED CRASH RECORD")


class TestProcessMonitorIntegration:
    def test_normal_exit_is_not_a_crash(self, tmp_path, fast_timing):
        script = _write_script(tmp_path, "normal.py", NORMAL_SCRIPT)
        pm = _make_monitor(tmp_path)
        debugger = _start_generation(pm, script, 1)

        assert debugger.crash_record.is_crash is False
        assert pm.post_send() is True
        # Repeated post_send is idempotent and stays healthy.
        assert pm.post_send() is True
        assert len(pm.crash_bin.unified_buckets) == 0
        crash_file = tmp_path / "crash-bin.txt"
        assert not crash_file.exists() or _block_count(crash_file.read_text()) == 0

        try:
            pm.stop_target()
        except Exception:
            pass

    def test_signal_crash_records_unified_block_and_is_idempotent(self, tmp_path, fast_timing):
        script = _write_script(tmp_path, "segv.py", SEGV_SCRIPT)
        pm = _make_monitor(tmp_path)
        debugger = _start_generation(pm, script, 2)

        assert debugger.crash_record.is_crash is True
        assert debugger.crash_record.root_cause_kind == "signal"
        assert pm.post_send() is False

        synopsis = pm.get_crash_synopsis()
        assert "BOOFUZZ UNIFIED CRASH RECORD" in synopsis
        assert "SIGSEGV" in synopsis
        assert str(script) in synopsis  # target source

        # The session calls post_send again via get_crash_synopsis; nothing
        # must be appended twice.
        assert pm.post_send() is False
        crash_text = (tmp_path / "crash-bin.txt").read_text()
        assert _block_count(crash_text) == 1
        assert synopsis.strip() in crash_text
        assert len(pm.crash_bin.unified_buckets) == 1

        try:
            pm.stop_target()
        except Exception:
            pass

    def test_asan_exit_with_duplicate_summary_dedupes(self, tmp_path, fast_timing):
        script = _write_script(tmp_path, "asan_exit.py", ASAN_EXIT_SCRIPT)
        pm = _make_monitor(tmp_path)
        debugger = _start_generation(pm, script, 3)

        record = debugger.crash_record
        assert record.is_crash is True
        assert record.root_cause_kind == "sanitizer"
        assert len(record.sanitizer.findings) == 1
        assert record.sanitizer.findings[0].occurrences == 2

        assert pm.post_send() is False
        synopsis = pm.get_crash_synopsis()
        assert "SUMMARY: AddressSanitizer: stack-buffer-overflow /tmp/unified_crash/vuln.c:4 in main" in synopsis
        assert "duplicate summary seen 2 times" in synopsis

        crash_text = (tmp_path / "crash-bin.txt").read_text()
        assert _block_count(crash_text) == 1
        bucket = list(pm.crash_bin.unified_buckets.buckets.values())[0]
        assert bucket.count == 1
        assert bucket.records[0].sanitizer.findings[0].occurrences == 2

        try:
            pm.stop_target()
        except Exception:
            pass

    def test_same_source_exit_and_abort_merge_in_one_bucket(self, tmp_path, fast_timing, monkeypatch):
        script = _write_script(tmp_path, "asan_same.py", ASAN_SAME_SCRIPT)
        pm = _make_monitor(tmp_path)

        monkeypatch.setenv("CRASH_MODE", "exit")
        dbg1 = _start_generation(pm, script, 10)
        assert pm.post_send() is False
        key1 = dbg1.crash_record.bucket_key
        bucket_id1 = dbg1.crash_record.bucket_id

        # Next test case / generation reuses the same target command/source.
        monkeypatch.setenv("CRASH_MODE", "abort")
        dbg2 = _start_generation(pm, script, 11)
        assert pm.post_send() is False
        key2 = dbg2.crash_record.bucket_key
        bucket_id2 = dbg2.crash_record.bucket_id

        assert key1 == key2
        assert bucket_id1 == bucket_id2
        assert len(pm.crash_bin.unified_buckets) == 1
        bucket = list(pm.crash_bin.unified_buckets.buckets.values())[0]
        assert bucket.count == 2
        assert 1 in bucket.exit_codes
        assert 6 in bucket.signals  # SIGABRT from the abort_on_error-style run

        crash_text = (tmp_path / "crash-bin.txt").read_text()
        assert _block_count(crash_text) == 2  # one canonical record per occurrence
        assert bucket_id1 in crash_text

        try:
            pm.stop_target()
        except Exception:
            pass

    def test_deliberate_stop_of_live_target_is_not_recorded_as_crash(self, tmp_path, fast_timing):
        pm = _make_monitor(tmp_path)
        pm.set_start_commands([[PYTHON, "-c", LIVE_SLEEP_SCRIPT]])
        pm.pre_send(20)
        debugger = pm.debugger_thread
        assert debugger.is_active_generation()
        time.sleep(0.2)  # let the long-lived target start

        pm.stop_target()

        assert debugger._stop_requested.is_set()
        assert not debugger.is_alive()
        assert len(pm.crash_bin.unified_buckets) == 0
        crash_file = tmp_path / "crash-bin.txt"
        assert not crash_file.exists() or _block_count(crash_file.read_text()) == 0


# ---------------------------------------------------------------------------
# Session + results database consistency
# ---------------------------------------------------------------------------

TCP_TARGET_SCRIPT = textwrap.dedent("""\
    import os, socket, sys, threading
    port = int(sys.argv[1])
    report = {report!r}
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(8)
    sys.stderr.write("tcp target ready on %d\\n" % port)
    sys.stderr.flush()

    def handle(conn):
        try:
            conn.settimeout(10)
            data = conn.recv(8192)
            if b"CRASHMARK" in data:
                sys.stderr.write(report)
                sys.stderr.flush()
                os._exit(1)
            conn.sendall(b"OK\\n")
        finally:
            conn.close()

    while True:
        client, _ = srv.accept()
        threading.Thread(target=handle, args=(client,), daemon=True).start()
    """.format(report=ASAN_HEAP_REPORT))


def _free_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class TestSessionDatabaseConsistency:
    def test_crash_synopsis_matches_database_and_monitor_output(self, tmp_path, fast_timing, monkeypatch):
        from boofuzz import Session, Target, TCPSocketConnection, s_initialize, s_simple, s_get

        monkeypatch.chdir(tmp_path)
        script = _write_script(tmp_path, "tcp_crash_target.py", TCP_TARGET_SCRIPT)
        port = _free_port()
        db_filename = str(tmp_path / "results.db")

        pm = ProcessMonitorLocal(
            crash_filename=str(tmp_path / "pm-crash.txt"),
            debugger_class=DebuggerThreadSimple,
            level=0,
        )
        pm.set_start_commands([[PYTHON, script, str(port)]])

        s_initialize("unified_crash_req")
        s_simple(b"CRASHMARK\n", fuzz_values=[b"CRASHMARK\n"], name="payload")

        session = Session(
            target=Target(connection=TCPSocketConnection("127.0.0.1", port), monitors=[pm]),
            db_filename=db_filename,
            web_port=None,
            keep_web_open=False,
            sleep_time=0.0,
            fuzz_loggers=[],
        )
        session.connect(s_get("unified_crash_req"))

        try:
            session.fuzz_single_case(1)

            reader = FuzzLoggerDbReader(db_filename)
            failure_map = reader.failure_map
            assert 1 in failure_map
            db_fail_text = "\n".join(failure_map[1])

            for marker in (
                "BOOFUZZ UNIFIED CRASH RECORD",
                "Bucket key:",
                "Target source:",
                "tcp_crash_target.py",
                "Exit status:",
                "Raw wait status: 256",  # exit(1) encoded as (1 << 8)
                "Sanitizer summary:",
                "SUMMARY: AddressSanitizer: heap-buffer-overflow /tmp/unified_crash/tcp_target.c:42 in handle",
            ):
                assert marker in db_fail_text, marker

            # The monitor crash output file (session-assigned name in cwd) holds
            # the same canonical record.
            crash_file = tmp_path / session._crash_filename
            assert crash_file.exists()
            crash_text = crash_file.read_text()
            assert _block_count(crash_text) == 1
            # The complete canonical synopsis is embedded verbatim in the DB
            # fail step and in the monitor crash file.
            synopsis = pm.crash_bin.unified_buckets.records[0].synopsis
            assert synopsis in db_fail_text
            assert synopsis in crash_text

            # Exactly one unified root-cause bucket for the campaign.
            assert len(pm.crash_bin.unified_buckets) == 1
            bucket = list(pm.crash_bin.unified_buckets.buckets.values())[0]
            assert bucket.count == 1
            assert bucket.root_cause_kind == "sanitizer"
        finally:
            try:
                pm.stop_target()
            except Exception:
                pass


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
