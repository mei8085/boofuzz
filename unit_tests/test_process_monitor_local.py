"""Tests for the local process monitor / simple debugger output capture.

These tests exercise the coordination between target output capture and the
process-alive check in DebuggerThreadSimple:

* a target that emits more output than an OS pipe buffer can hold and then
  crashes must still be detected as crashed (no pipe deadlock),
* the complete stdout/stderr output must land in the crash synopsis and in the
  crash bin file so it can be used for crash binning,
* normal exit, non-zero exit and repeated post_send() calls keep their
  historical semantics.
"""

import os
import shlex
import sys
import time

import pytest

from boofuzz.utils.debugger_thread_simple import DebuggerThreadSimple


class FakeProcessMonitor:
    def __init__(self, crash_filename, coredump_dir=None):
        self.crash_filename = crash_filename
        self.coredump_dir = coredump_dir
        self.test_number = 1
        self.last_synopsis = ""

    def log(self, msg="", level=1):
        pass


def _start_debugger(tmpdir, target_command, capture_output=True, coredump_dir=None):
    crash_filename = os.path.join(tmpdir, "crash-bin")
    monitor = FakeProcessMonitor(crash_filename, coredump_dir=coredump_dir)
    debugger = DebuggerThreadSimple(
        start_commands=[shlex.split(target_command)],
        process_monitor=monitor,
        log_level=1,
        capture_output=capture_output,
    )
    debugger.daemon = True
    debugger.start()
    assert debugger.finished_starting.wait(timeout=30)
    return debugger, monitor, crash_filename


def _wait_for_exit(debugger, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline and debugger.is_alive():
        time.sleep(0.1)
    assert not debugger.is_alive(), "debugger thread should have exited with the target"


def test_large_output_then_crash_is_detected(tmp_path):
    """Output larger than the pipe buffer must not hide a subsequent crash."""
    target = (
        '{python} -c "'
        "import sys,signal,os;"
        "sys.stdout.write('A'*200000);sys.stdout.flush();"
        'os.kill(os.getpid(), signal.SIGSEGV)"'
    ).format(python=sys.executable)

    debugger, monitor, crash_filename = _start_debugger(str(tmp_path), target)
    _wait_for_exit(debugger)

    assert debugger.post_send() is False
    assert "Segmentation fault" in monitor.last_synopsis
    # The whole output, exceeding the 64 KiB pipe buffer, is kept as evidence.
    assert "STDOUT:" in monitor.last_synopsis
    assert "A" * 200000 in monitor.last_synopsis
    assert os.path.isfile(crash_filename)
    with open(crash_filename, "r", encoding="utf-8") as rec_file:
        assert "A" * 200000 in rec_file.read()


def test_stderr_output_is_captured(tmp_path):
    target = (
        '{python} -c "'
        "import sys,os,signal;"
        "sys.stderr.write('B'*100000);sys.stderr.flush();"
        'os.kill(os.getpid(), signal.SIGABRT)"'
    ).format(python=sys.executable)

    debugger, monitor, crash_filename = _start_debugger(str(tmp_path), target)
    _wait_for_exit(debugger)

    assert debugger.post_send() is False
    assert "STDERR:" in monitor.last_synopsis
    assert "B" * 100000 in monitor.last_synopsis
    assert os.path.isfile(crash_filename)


def test_repeated_post_send_records_crash_once(tmp_path):
    """The session calls post_send() again via get_crash_synopsis()."""
    target = (
        '{python} -c "'
        "import sys,os,signal;"
        "sys.stdout.write('crash-data');sys.stdout.flush();"
        'os.kill(os.getpid(), signal.SIGSEGV)"'
    ).format(python=sys.executable)

    debugger, monitor, crash_filename = _start_debugger(str(tmp_path), target)
    _wait_for_exit(debugger)

    assert debugger.post_send() is False
    assert debugger.post_send() is False
    assert debugger.post_send() is False

    with open(crash_filename, "r", encoding="utf-8") as rec_file:
        contents = rec_file.read()
    assert contents.count("crash-data") == 1


def test_running_target_reports_alive(tmp_path):
    """A target that stays up keeps being reported as alive."""
    target = '{python} -c "import time; time.sleep(30)"'.format(python=sys.executable)

    debugger, monitor, crash_filename = _start_debugger(str(tmp_path), target)
    try:
        # The thread blocks waiting for the still-running target.
        assert debugger.is_alive()
        assert debugger.post_send() is True
        assert not os.path.isfile(crash_filename)
    finally:
        debugger.stop_target()
        _wait_for_exit(debugger)


def test_normal_zero_exit_reports_dead(tmp_path):
    target = "{python} -c \"import sys; sys.stdout.write('bye'); sys.stdout.flush()\"".format(python=sys.executable)

    debugger, monitor, crash_filename = _start_debugger(str(tmp_path), target)
    _wait_for_exit(debugger)

    assert debugger.post_send() is False
    assert "Exit with code - 0" in monitor.last_synopsis
    assert "bye" in monitor.last_synopsis
    assert os.path.isfile(crash_filename)


def test_nonzero_exit_reports_dead(tmp_path):
    target = "{python} -c \"import sys; sys.stderr.write('boom'); sys.stderr.flush(); sys.exit(7)\"".format(
        python=sys.executable
    )

    debugger, monitor, crash_filename = _start_debugger(str(tmp_path), target)
    _wait_for_exit(debugger)

    assert debugger.post_send() is False
    assert "Exit with code - 7" in monitor.last_synopsis
    assert "STDERR:" in monitor.last_synopsis
    assert "boom" in monitor.last_synopsis


def test_multiple_output_chunks_are_all_captured(tmp_path):
    """Output emitted in several writes over time is fully captured."""
    target = (
        '{python} -c "'
        "import sys,time;"
        "[(sys.stdout.write('X'*10000) or sys.stdout.flush() or time.sleep(0.05)) for _ in range(10)];"
        'sys.exit(1)"'
    ).format(python=sys.executable)

    debugger, monitor, crash_filename = _start_debugger(str(tmp_path), target)
    _wait_for_exit(debugger)

    assert debugger.post_send() is False
    assert "X" * 100000 in monitor.last_synopsis


def test_no_output_capture_keeps_working(tmp_path):
    target = "{python} -c \"import sys; sys.stdout.write('visible'); sys.stdout.flush(); sys.exit(3)\"".format(
        python=sys.executable
    )

    debugger, monitor, crash_filename = _start_debugger(str(tmp_path), target, capture_output=False)
    _wait_for_exit(debugger)

    assert debugger.post_send() is False
    assert "Exit with code - 3" in monitor.last_synopsis
    assert "STDOUT:" not in monitor.last_synopsis
    assert os.path.isfile(crash_filename)


def test_empty_pipes_keep_synopsis_sections(tmp_path):
    """With capture on, silent streams still get their sections (b"" semantics)."""
    target = '{python} -c "import sys; sys.exit(0)"'.format(python=sys.executable)

    debugger, monitor, crash_filename = _start_debugger(str(tmp_path), target)
    _wait_for_exit(debugger)

    assert debugger.post_send() is False
    assert "STDOUT:" in monitor.last_synopsis
    assert "STDERR:" in monitor.last_synopsis
    assert os.path.isfile(crash_filename)


def test_coredump_is_moved_when_configured(tmp_path):
    coredump_dir = os.path.join(str(tmp_path), "cores")
    os.makedirs(coredump_dir)

    target = (
        '{python} -c "' "import os,signal;" "open('core','w').close();" 'os.kill(os.getpid(), signal.SIGSEGV)"'
    ).format(python=sys.executable)

    workdir = os.path.join(str(tmp_path), "work")
    os.makedirs(workdir)
    old_cwd = os.getcwd()
    os.chdir(workdir)
    try:
        debugger, monitor, _ = _start_debugger(workdir, target, coredump_dir=coredump_dir)
        monitor.test_number = 42
        _wait_for_exit(debugger)

        assert debugger.post_send() is False
        dest = os.path.join(coredump_dir, "42")
        assert os.path.isfile(dest)
        assert not os.path.exists(os.path.join(workdir, "core"))
    finally:
        os.chdir(old_cwd)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
