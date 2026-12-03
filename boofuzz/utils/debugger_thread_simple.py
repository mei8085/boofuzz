import os

try:
    import resource  # Linux only

    resource.setrlimit(  # Equivalent to: ulimit -c unlimited
        resource.RLIMIT_CORE, (resource.RLIM_INFINITY, resource.RLIM_INFINITY)
    )
except ImportError:
    pass
import signal
import subprocess
import sys
import threading
import time

import psutil
from io import open

from boofuzz.utils import crash_classification

if not getattr(__builtins__, "WindowsError", None):

    class WindowsError(OSError):
        """Mock WindowsError since Linux Python lacks WindowsError"""

        @property
        def winerror(self):
            return self.errno

        pass


POPEN_COMMUNICATE_TIMEOUT_FOR_ALREADY_DEAD_TASK = 30

#: Maximum number of output bytes retained per stream.  Crash/Sanitizer
#: diagnostics are emitted at the end of the target's life, so a bounded tail
#: is sufficient and avoids unbounded buffering for verbose long-running targets.
MAX_CAPTURED_OUTPUT_BYTES = 1024 * 1024

#: How long post_send() waits for the debugger thread to finish building the
#: unified crash record after the target process has already been reaped.
POST_SEND_FINALIZE_TIMEOUT = 15

#: Short grace period for a target that is still alive when post_send() is
#: called immediately after transmitting a test case (the session does not
#: always read a response before checking monitors).  A payload-induced crash
#: is observed within milliseconds and wakes the wait early; a healthy target
#: simply consumes the grace once per test case.
POST_SEND_ALIVE_GRACE = 1.0


def _enumerate_processes():
    for pid in psutil.pids():
        yield (pid, psutil.Process(pid).name())


def _get_coredump_path():
    """
    This method returns the path to the coredump file if one was created
    """
    if sys.platform == "linux" or sys.platform == "linux2":
        path = "./core"
        if os.path.isfile(path):
            return path

    return None


class _OutputDrain:
    """Continuously drain a subprocess pipe in a daemon thread.

    Draining in the background avoids the classic pipe-buffer deadlock where a
    verbose target blocks writing stderr while the waiter is blocked in
    ``waitpid``.  Only a bounded tail of the output is retained because crash
    diagnostics (including the final Sanitizer SUMMARY line) are written last.
    """

    def __init__(self, pipe, tee=None, max_bytes=MAX_CAPTURED_OUTPUT_BYTES):
        self._pipe = pipe
        self._tee = tee
        self._max_bytes = max_bytes
        self._buffer = bytearray()
        self._lock = threading.Lock()
        self._thread = threading.Thread(target=self._run, name="procmon-output-drain", daemon=True)
        self._thread.start()

    def _run(self):
        try:
            while True:
                try:
                    chunk = self._pipe.read(4096)
                except (OSError, ValueError):
                    break
                if not chunk:
                    break
                if self._tee is not None:
                    try:
                        self._tee.write(chunk)
                        self._tee.flush()
                    except Exception:
                        pass
                with self._lock:
                    self._buffer.extend(chunk)
                    if len(self._buffer) > self._max_bytes:
                        del self._buffer[: len(self._buffer) - self._max_bytes]
        finally:
            try:
                self._pipe.close()
            except OSError:
                pass

    def getvalue(self):
        with self._lock:
            return bytes(self._buffer)

    def join(self, timeout=None):
        self._thread.join(timeout)


class DebuggerThreadSimple(threading.Thread):
    """Simple debugger that gets exit code, stdout/stderr from a target process.

    This class isn't actually ran as a thread, only the start_monitoring
    method is. It can spawn/stop a process, wait for it to exit and report on
    the exit status/code.

    Target deaths are classified into unified :class:`crash_classification.CrashRecord`
    instances that merge the wait status (signal / exit code), Sanitizer
    summaries and the target source into one root-cause bucket.  A clean
    normal exit (code 0, no Sanitizer diagnostic) is reported as healthy rather
    than as a crash.
    """

    def __init__(
        self,
        start_commands,
        process_monitor,
        proc_name=None,
        ignore_pid=None,
        coredump_dir=None,
        log_level=1,
        capture_output=False,
        **kwargs
    ):
        threading.Thread.__init__(self)

        self.proc_name = proc_name
        self.ignore_pid = ignore_pid
        self.start_commands = start_commands
        self.process_monitor = process_monitor
        self.coredump_dir = coredump_dir
        self.capture_output = capture_output
        self.finished_starting = threading.Event()
        # if isinstance(start_commands, basestring):
        #     self.tokens = start_commands.split(' ')
        # else:
        #     self.tokens = start_commands
        self.cmd_args = []
        self.pid = None
        self.exit_status = None
        self.log_level = log_level
        self._process = None

        # Unified crash classification state (one generation per thread).
        self.crash_record = None
        self.raw_wait_status = None
        self.decoded_returncode = None
        self._death_ready = threading.Event()
        self._handled = False
        self._persisted = False
        self._stop_requested = threading.Event()
        self._healthy_result = True
        self._stdout_drain = None
        self._stderr_drain = None
        self._psutil_proc = None
        # Bounded wait for a payload-induced death when post_send() races the
        # target exit; overridable per instance (tests / slow environments).
        self.post_send_alive_grace = kwargs.pop("post_send_alive_grace", POST_SEND_ALIVE_GRACE)

    @property
    def target_source(self):
        """Stable label identifying the target this thread is monitoring."""
        return crash_classification.default_target_source(self.start_commands, self.proc_name)

    def log(self, msg="", level=1):
        """
        If the supplied message falls under the current log level, print the specified message to screen.

        @type  msg: str
        @param msg: Message to log
        """

        if self.log_level >= level:
            print("[%s] %s" % (time.strftime("%I:%M.%S"), msg))

    def _spawn_popen(self, command):
        """Start one target command with pipes drained in the background."""
        # Always use pipes so Sanitizer diagnostics can be parsed; the drain
        # threads prevent pipe-buffer deadlock.  When capture_output is False
        # (the historical default), tee the bytes to the monitor's own streams
        # so target output remains visible on the console as before.
        tee_stdout = None if self.capture_output else getattr(sys.stdout, "buffer", None)
        tee_stderr = None if self.capture_output else getattr(sys.stderr, "buffer", None)
        self._process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self._stdout_drain = _OutputDrain(self._process.stdout, tee=tee_stdout)
        self._stderr_drain = _OutputDrain(self._process.stderr, tee=tee_stderr)

    def spawn_target(self):
        self.log("starting target process")

        for command in self.start_commands:
            self.log("exec start command: {0}".format(command))
            try:
                self._spawn_popen(command)
            except WindowsError as e:
                print(
                    'WindowsError {errno}: "{strerror} while starting "{cmd}"'.format(
                        errno=e.winerror, strerror=e.strerror, cmd=command
                    ),
                    file=sys.stderr,
                )
                return False
            except OSError as e:
                print(
                    'OSError {errno}: "{strerror} while starting "{cmd}"'.format(
                        errno=e.errno, strerror=e.strerror, cmd=command
                    ),
                    file=sys.stderr,
                )
                return False
        if self.proc_name:
            self.log("done. waiting for start command to terminate.")
            os.waitpid(self._process.pid, 0)
            self.log('searching for process by name "{0}"'.format(self.proc_name))
            self.watch()
            self._psutil_proc = psutil.Process(pid=self.pid)
            self.process_monitor.log("found match on pid {}".format(self.pid))
        else:
            self.log("done. target up and running, giving it 5 seconds to settle in.")
            time.sleep(5)
            self.pid = self._process.pid
        self.process_monitor.log("attached to pid: {0}".format(self.pid))
        return True

    def _wait_for_target_exit(self):
        """Block until the monitored target exits and record its status."""
        if self.proc_name:
            gone, _ = psutil.wait_procs([self._psutil_proc])
            if gone:
                self.decoded_returncode = gone[0].returncode
                # Preserve the historical ``exit_status`` attribute (psutil
                # returns a decoded code: negative signal, positive exit code).
                self.exit_status = self.decoded_returncode
        else:
            try:
                _, self.raw_wait_status = os.waitpid(self.pid, 0)
            except ChildProcessError:
                # The child may already have been reaped (e.g. by a helper);
                # fall back to the decoded Popen return code.
                self.raw_wait_status = None
                if self._process is not None:
                    self.decoded_returncode = self._process.poll()
            self.exit_status = self.raw_wait_status

    def _collect_output(self):
        """Join output drain threads and return ``(stdout_bytes, stderr_bytes)``."""
        outdata = None
        errdata = None
        if self._stdout_drain is not None:
            self._stdout_drain.join(timeout=POPEN_COMMUNICATE_TIMEOUT_FOR_ALREADY_DEAD_TASK)
            outdata = self._stdout_drain.getvalue()
        if self._stderr_drain is not None:
            self._stderr_drain.join(timeout=POPEN_COMMUNICATE_TIMEOUT_FOR_ALREADY_DEAD_TASK)
            errdata = self._stderr_drain.getvalue()
        return outdata, errdata

    def _build_record(self, outdata=None, errdata=None):
        return crash_classification.build_crash_record(
            wait_status=self.raw_wait_status,
            returncode=self.decoded_returncode,
            stdout=outdata,
            stderr=errdata,
            target_source=self.target_source,
            test_number=getattr(self.process_monitor, "test_number", None),
        )

    def _build_death_record(self):
        """Wait for target exit, collect output and build the unified record."""
        try:
            self._wait_for_target_exit()
            outdata, errdata = self._collect_output()
            return self._build_record(outdata=outdata, errdata=errdata)
        except Exception as exc:  # pragma: no cover - defensive fallback
            self._safe_log("error while collecting target exit details: {0}".format(exc))
            return self._build_record()

    def _safe_log(self, msg):
        """Log without ever raising (monitor doubles / mocks may be incomplete)."""
        try:
            self.process_monitor.log(msg)
        except Exception:  # pragma: no cover
            pass

    def _publish_record(self, record):
        """Publish the record to ``last_synopsis`` and the unified bucket output.

        Deliberate monitor stops are not published as crashes; clean exits
        clear a possibly stale synopsis from an earlier generation.
        """
        if self._stop_requested.is_set():
            # The target was terminated by the monitor's own stop/restart
            # action (SIGKILL); this is a deliberate shutdown, not a fuzz
            # crash, so do not publish it to the crash bucket / monitor output.
            return
        if not record.is_crash:
            # Clean exit: clear any synopsis left by an earlier generation so
            # get_crash_synopsis() does not return a stale crash report.
            try:
                self.process_monitor.last_synopsis = ""
            except Exception:  # pragma: no cover
                pass
            return
        try:
            self.process_monitor.last_synopsis = record.synopsis
        except Exception:  # pragma: no cover
            pass
        try:
            self._persist_crash_record(record)
        except Exception as exc:  # pragma: no cover - persistence is best effort
            self._safe_log("error persisting crash record: {0}".format(exc))

    def run(self):
        """
        Spawn the target, wait for it to exit and build the unified crash
        record describing signal / exit status / Sanitizer evidence / source.

        Crash records are persisted to the unified bucket registry and the
        monitor crash output as soon as death is classified, so the monitor
        output is durable even if post_send is not called again.
        """
        try:
            self.spawn_target()
        finally:
            self.finished_starting.set()

        record = self._build_death_record()
        self.crash_record = record
        self._publish_record(record)
        self._death_ready.set()

    def watch(self):
        """
        Continuously loop, watching for the target process. This routine "blocks" until the target process is found.
        Update self.pid when found and return.
        """
        self.pid = None
        while not self.pid:
            for pid, name in _enumerate_processes():
                # ignore the optionally specified PID.
                if pid == self.ignore_pid:
                    continue

                if name.lower() == self.proc_name.lower():
                    self.pid = pid
                    break

    def get_exit_status(self):
        return self.exit_status

    def _target_process_running(self):
        """Best-effort liveness check for the monitored PID (zombies count as gone)."""
        if not self.pid:
            return False
        try:
            os.kill(self.pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError:
            return False
        try:
            if psutil.Process(self.pid).status() == psutil.STATUS_ZOMBIE:
                return False
        except (psutil.Error, OSError):
            return False
        return True

    def is_active_generation(self):
        """Whether this thread still owns a live target generation.

        Returns False once the thread has finished or once target death has
        been observed and the unified record has been built (even if the thread
        has not fully exited yet).  Monitors use this to decide whether a new
        target must be started before the next test case.
        """
        if not self.is_alive():
            return False
        if self._death_ready.is_set():
            return False
        return True

    def _await_record(self):
        """Return the finished crash record, or None if the target is still up.

        When the target is still alive at call time, wait a short grace period
        for the death triggered by the just-transmitted test case; the wait
        returns as soon as the waiter thread publishes the record.  When the
        process is already gone, allow a longer finalization window.
        """
        if self.crash_record is not None:
            return self.crash_record

        if not self.is_alive():
            # The waiter thread ended without publishing a record; build one
            # defensively from the status already collected.
            record = self._build_record()
            self.crash_record = record
            try:
                self.process_monitor.last_synopsis = record.synopsis
            except Exception:
                pass
            self._death_ready.set()
            return record

        if self._target_process_running():
            self._death_ready.wait(timeout=self.post_send_alive_grace)
        else:
            self._death_ready.wait(timeout=POST_SEND_FINALIZE_TIMEOUT)

        if self.crash_record is not None:
            return self.crash_record

        if not self.is_alive():
            record = self._build_record()
            self.crash_record = record
            try:
                self.process_monitor.last_synopsis = record.synopsis
            except Exception:
                pass
            self._death_ready.set()
            return record

        # Grace expired with the target still alive: healthy for this check.
        return None

    def _persist_crash_record(self, record):
        """Bucket the record and write the canonical synopsis to monitor output."""
        if self._persisted:
            return
        self._persisted = True
        monitor = self.process_monitor

        # Unified root-cause bucketing in the monitor's crash bin registry.
        try:
            monitor.crash_bin.record_unified_crash(record)
            # registry.add() refreshes bucket occurrence count and re-renders
            # the synopsis on the same record; propagate the identical string
            # to the monitor's last_synopsis so DB and monitor output match.
            monitor.last_synopsis = record.synopsis
        except Exception as exc:  # pragma: no cover - registry is best effort
            self.log("failed to record unified crash bucket: {0}".format(exc))

        # Append the same canonical synopsis to the monitor crash output file.
        try:
            with open(monitor.crash_filename, "a", encoding="utf-8") as rec_file:
                rec_file.write(record.synopsis)
        except (OSError, TypeError, ValueError) as exc:
            self.log(
                msg="failed to append crash record to {0}: {1}".format(monitor.crash_filename, exc),
                level=1,
            )

        if getattr(monitor, "coredump_dir", None) is not None:
            dest = os.path.join(monitor.coredump_dir, str(monitor.test_number))
            src = _get_coredump_path()

            if src is not None:
                self.log("moving core dump %s -> %s" % (src, dest))
                try:
                    os.rename(src, dest)
                except OSError as exc:
                    self.log("failed moving core dump: {0}".format(exc))

        monitor.log(
            "crash bucket {bucket} ({kind}) for test case #{test}: {cause}".format(
                bucket=record.bucket_id,
                kind=record.root_cause_kind,
                test=monitor.test_number,
                cause=record.root_cause,
            )
        )

    def stop_target(self):
        # Mark this generation as deliberately stopped so the waiter does not
        # record the resulting SIGKILL as a fuzz crash.
        self._stop_requested.set()
        try:
            os.kill(self.pid, signal.SIGKILL)
        except ProcessLookupError:
            # The target already exited (e.g. it crashed and was recorded);
            # there is nothing left to kill.
            self.log("target pid {0} already exited; nothing to stop".format(self.pid))
        except OSError as e:
            print(
                'Error while killing process. PID: {0} errno: {1} "{2}"'.format(self.pid, e.errno, os.strerror(e.errno))
            )
            raise e

    def pre_send(self):
        pass

    def post_send(self):
        """
        This routine is called after the fuzzer transmits a test case and returns the status of the target.

        Returns:
            bool: True if the target is still active / exited cleanly (no crash),
                  False if the target died from a signal or a Sanitizer/error
                  condition and a unified crash record was recorded.

        The method is idempotent per debugger generation: repeated calls (the
        session calls ``post_send`` again via ``get_crash_synopsis``) return the
        cached result and never append duplicate records or move core dumps
        twice.
        """
        if self._handled:
            return self._healthy_result

        record = self._await_record()
        if record is None:
            # Target is still running; leave the generation unhandled so a
            # later post_send (after the target dies) can process it.
            return True

        self._handled = True
        if record.is_crash:
            try:
                self._persist_crash_record(record)
            except Exception as exc:  # pragma: no cover - persistence is best effort
                self.log("error persisting crash record: {0}".format(exc))
            self._healthy_result = False
            return False

        self._healthy_result = True
        try:
            self.process_monitor.last_synopsis = ""
        except Exception:  # pragma: no cover
            pass
        self.log(
            "target exited normally without crash evidence ({0}); not counting as crash".format(record.exit.describe())
        )
        return True
