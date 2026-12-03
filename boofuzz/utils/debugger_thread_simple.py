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

if not getattr(__builtins__, "WindowsError", None):

    class WindowsError(OSError):
        """Mock WindowsError since Linux Python lacks WindowsError"""

        @property
        def winerror(self):
            return self.errno

        pass


POPEN_COMMUNICATE_TIMEOUT_FOR_ALREADY_DEAD_TASK = 30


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


class DebuggerThreadSimple(threading.Thread):
    """Simple debugger that gets exit code, stdout/stderr from a target process.

    This class isn't actually ran as a thread, only the start_monitoring
    method is. It can spawn/stop a process, wait for it to exit and report on
    the exit status/code.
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
        # Background threads draining the target's stdout/stderr pipes. They
        # must keep reading for the whole lifetime of the process so a target
        # that produces more output than a pipe can hold never blocks on a
        # full pipe and is therefore never mistaken for an alive, healthy
        # process after it has actually crashed.
        self._output_reader_threads = []
        self._output_chunks = []
        self._error_chunks = []
        # Which captured pipes exist, so empty (b"") output is distinguished
        # from a pipe that was never opened (None), matching communicate().
        self._stdout_captured = False
        self._stderr_captured = False
        # Ensures the crash synopsis of one target run is persisted only once
        # even though post_send() may be called several times in a row.
        self._crash_recorded = False

    @staticmethod
    def _drain_pipe(pipe, chunks):
        """Read everything emitted on pipe until EOF, appending each chunk.

        Runs in a background thread. Reading chunk-by-chunk keeps working for
        targets that emit output multiple times over their lifetime and makes
        the complete output available as crash binning evidence once the
        process exits.
        """
        try:
            while True:
                chunk = pipe.read(4096)
                if not chunk:
                    break
                chunks.append(chunk)
        finally:
            pipe.close()

    def _start_output_readers(self):
        """Spawn daemon threads that continuously drain stdout and stderr."""
        if not self.capture_output or self._process is None:
            return

        if self._process.stdout is not None:
            self._stdout_captured = True
            self._output_reader_threads.append(self._spawn_pipe_reader(self._process.stdout, self._output_chunks))
        if self._process.stderr is not None:
            self._stderr_captured = True
            self._output_reader_threads.append(self._spawn_pipe_reader(self._process.stderr, self._error_chunks))

    def _spawn_pipe_reader(self, stream, chunks):
        reader = threading.Thread(
            target=self._drain_pipe,
            args=(stream, chunks),
            name="boofuzz-target-output-reader",
        )
        reader.daemon = True
        reader.start()
        return reader

    def _collect_captured_output(self):
        """Join the output readers and return (stdout, stderr) as bytes.

        Waits at most POPEN_COMMUNICATE_TIMEOUT_FOR_ALREADY_DEAD_TASK seconds,
        preserving the previous timeout semantics: if a pipe never reaches EOF
        (e.g. an unrelated process inherited the file descriptor), the output
        collected so far is still returned instead of dropping the crash
        evidence.
        """
        if not self.capture_output:
            return None, None

        deadline = time.monotonic() + POPEN_COMMUNICATE_TIMEOUT_FOR_ALREADY_DEAD_TASK
        for reader in self._output_reader_threads:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            reader.join(remaining)

        stuck = [reader for reader in self._output_reader_threads if reader.is_alive()]
        if stuck and self._process is not None:
            self.process_monitor.log(
                msg="Expired waiting for process {0} output pipes to close".format(self._process.pid),
                level=1,
            )

        outdata = b"".join(self._output_chunks) if self._stdout_captured else None
        errdata = b"".join(self._error_chunks) if self._stderr_captured else None
        return outdata, errdata

    def log(self, msg="", level=1):
        """
        If the supplied message falls under the current log level, print the specified message to screen.

        @type  msg: str
        @param msg: Message to log
        """

        if self.log_level >= level:
            print("[%s] %s" % (time.strftime("%I:%M.%S"), msg))

    def spawn_target(self):
        self.log("starting target process")

        for command in self.start_commands:
            self.log("exec start command: {0}".format(command))
            try:
                if self.capture_output:
                    self._process = subprocess.Popen(command, stderr=subprocess.PIPE, stdout=subprocess.PIPE)
                else:
                    self._process = subprocess.Popen(command)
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
            # Drain the pipes right away. Waiting until the process exits to
            # read them deadlocks once the output exceeds the pipe buffer: the
            # target then blocks on write while this thread blocks on waitpid,
            # so a crashed target keeps being reported as alive.
            self._start_output_readers()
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

    def run(self):
        """
        self.exit_status = os.waitpid(self.pid, os.WNOHANG | os.WUNTRACED)
        while self.exit_status == (0, 0):
            self.exit_status = os.waitpid(self.pid, os.WNOHANG | os.WUNTRACED)
        """
        self.spawn_target()

        self.finished_starting.set()
        if self.proc_name:
            gone, _ = psutil.wait_procs([self._psutil_proc])
            self.exit_status = gone[0].returncode
        else:
            exit_info = os.waitpid(self.pid, 0)
            self.exit_status = exit_info[1]  # [0] is the pid

        default_reason = "Process died for unknown reason"
        if self.exit_status is not None:
            if os.WCOREDUMP(self.exit_status):
                reason = "Segmentation fault"
            elif os.WIFSTOPPED(self.exit_status):
                reason = "Stopped with signal " + str(os.WTERMSIG(self.exit_status))
            elif os.WIFSIGNALED(self.exit_status):
                reason = "Terminated with signal " + str(os.WTERMSIG(self.exit_status))
            elif os.WIFEXITED(self.exit_status):
                reason = "Exit with code - " + str(os.WEXITSTATUS(self.exit_status))
            else:
                reason = default_reason
        else:
            reason = default_reason

        outdata, errdata = self._collect_captured_output()

        msg = "[{0}] Crash. Exit code: {1}. Reason - {2}\n".format(
            time.strftime("%I:%M.%S"), self.exit_status if self.exit_status is not None else "<unknown>", reason
        )
        if errdata is not None:
            msg += "STDERR:\n{0}\n".format(errdata.decode("ascii", errors="replace"))
        if outdata is not None:
            msg += "STDOUT:\n{0}\n".format(outdata.decode("ascii", errors="replace"))
        self.process_monitor.last_synopsis = msg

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

    def stop_target(self):
        try:
            os.kill(self.pid, signal.SIGKILL)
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
            bool: True if the target is still active, False otherwise.
        """
        if self.is_alive():
            return True
        else:
            # The session calls post_send() again through get_crash_synopsis();
            # persist the synopsis and coredump only for the first call of this
            # target run so the crash bin keeps one record per crash.
            if not self._crash_recorded:
                with open(self.process_monitor.crash_filename, "a", encoding="utf-8") as rec_file:
                    rec_file.write(self.process_monitor.last_synopsis)

                if self.process_monitor.coredump_dir is not None:
                    dest = os.path.join(self.process_monitor.coredump_dir, str(self.process_monitor.test_number))
                    src = _get_coredump_path()

                    if src is not None:
                        self.log("moving core dump %s -> %s" % (src, dest))
                        os.rename(src, dest)
                self._crash_recorded = True
            return False
