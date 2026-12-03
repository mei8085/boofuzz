"""Unified crash classification and bucketing for Linux local targets.

When a fuzz target dies during a test case the process monitor can observe
several complementary pieces of evidence:

* the raw ``wait(2)`` status (or the decoded exit/return code returned by
  :class:`subprocess.Popen` / psutil), i.e. a termination signal or an exit
  code,
* Sanitizer diagnostics written to stdout/stderr (AddressSanitizer,
  UndefinedBehaviorSanitizer, ThreadSanitizer, MemorySanitizer and
  LeakSanitizer summaries),
* the identity of the target that was started (start command / process name).

The same root cause can present differently depending on how the target was
built or configured: an AddressSanitizer run may exit with status ``1`` (the
default ``exitcode=1``) or terminate with ``SIGABRT`` when
``abort_on_error=1`` is set, while a non-instrumented build may only show a
signal such as ``SIGSEGV``.  This module merges all evidence for one observed
death into a single :class:`CrashRecord` and derives a stable
:attr:`CrashRecord.bucket_key` from the evidence that best explains the root
cause (Sanitizer summary first, then the crash signal, then a non-zero exit
code).  Records sharing a bucket key are the same crash source and are grouped
by :class:`CrashBucketRegistry`.

Compatibility rules implemented here:

* processes without any Sanitizer output are bucketed by their signal / exit
  status,
* clean normal exits (``WIFEXITED`` with code ``0`` and no Sanitizer
  diagnostic) are reported as healthy and are **not** crashes,
* repeated / duplicate Sanitizer summaries are de-duplicated while keeping an
  occurrence count, so a repeated summary never splits a bucket or duplicates
  a record.

The canonical :attr:`CrashRecord.synopsis` is the single string that is handed
to the fuzz logger (and therefore persisted in the results database as a
``fail`` step) as well as to the process monitor output / crash bin file, so
both sinks always describe the same unified crash record.
"""

from __future__ import annotations

import hashlib
import json
import re
import signal
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

# ---------------------------------------------------------------------------
# Signal / exit status handling
# ---------------------------------------------------------------------------

#: Signals that conventionally indicate that the target crashed while handling
#: fuzzed input (as opposed to being deliberately terminated by the monitor).
CRASH_SIGNAL_NUMBERS = frozenset(
    {
        signal.SIGABRT,  # 6  (also SIGIOT; raised by e.g. ASan abort_on_error)
        signal.SIGBUS,  # 7
        signal.SIGFPE,  # 8
        signal.SIGILL,  # 4
        signal.SIGSEGV,  # 11
        signal.SIGSYS,  # 31 on Linux
        signal.SIGTRAP,  # 5  (int3 / __builtin_trap / sanitizer traps)
        signal.SIGXCPU,  # 24
        signal.SIGXFSZ,  # 25
        getattr(signal, "SIGSTKFLT", 16),
    }
)

#: Signals that represent an external / deliberate termination rather than
#: an internal fault.  A death by one of these is still recorded as a crash
#: candidate (the target did not finish normally), but the root-cause label
#: distinguishes it from a hardware fault.
EXTERNAL_SIGNAL_NUMBERS = frozenset(
    {
        signal.SIGHUP,
        signal.SIGINT,
        signal.SIGQUIT,
        signal.SIGTERM,
        signal.SIGKILL,
        signal.SIGPIPE,
    }
)

# Linux signal names for platforms where signal.Signals does not expose every
# number (and as a stable fallback for log rendering).
_FALLBACK_SIGNAL_NAMES = {
    1: "SIGHUP",
    2: "SIGINT",
    3: "SIGQUIT",
    4: "SIGILL",
    5: "SIGTRAP",
    6: "SIGABRT",
    7: "SIGBUS",
    8: "SIGFPE",
    9: "SIGKILL",
    10: "SIGUSR1",
    11: "SIGSEGV",
    12: "SIGUSR2",
    13: "SIGPIPE",
    14: "SIGALRM",
    15: "SIGTERM",
    16: "SIGSTKFLT",
    17: "SIGCHLD",
    18: "SIGCONT",
    19: "SIGSTOP",
    20: "SIGTSTP",
    21: "SIGTTIN",
    22: "SIGTTOU",
    23: "SIGURG",
    24: "SIGXCPU",
    25: "SIGXFSZ",
    26: "SIGVTALRM",
    27: "SIGPROF",
    28: "SIGWINCH",
    29: "SIGIO",
    30: "SIGPWR",
    31: "SIGSYS",
}


def signal_name(signum: Optional[int]) -> Optional[str]:
    """Return the canonical name (e.g. ``"SIGSEGV"``) for a signal number."""
    if signum is None:
        return None
    try:
        return signal.Signals(int(signum)).name
    except (ValueError, AttributeError):
        return _FALLBACK_SIGNAL_NAMES.get(int(signum), "SIG{0}".format(int(signum)))


@dataclass
class ProcessExitInfo:
    """Normalized description of how a target process ended.

    Exactly one of :attr:`exit_code` (normal exit) or :attr:`signal`
    (signal termination / stop) is meaningful.

    Attributes:
        kind: One of ``"exited"``, ``"signaled"``, ``"stopped"``,
            ``"continued"`` or ``"unknown"``.
        raw_status: The raw ``wait(2)`` status integer, when available.
        exit_code: Process exit code (``WEXITSTATUS`` / decoded return code).
        signal: Terminating or stopping signal number (``WTERMSIG``).
        signal_name: Canonical signal name.
        core_dumped: Whether the wait status reports a core dump.
    """

    kind: str = "unknown"
    raw_status: Optional[int] = None
    exit_code: Optional[int] = None
    signal: Optional[int] = None
    signal_name: Optional[str] = None
    core_dumped: bool = False

    @property
    def is_clean_exit(self) -> bool:
        """True for a successful normal exit (``WIFEXITED`` with code 0)."""
        return self.kind == "exited" and self.exit_code == 0

    @property
    def is_crash_signal(self) -> bool:
        return self.kind == "signaled" and self.signal in CRASH_SIGNAL_NUMBERS

    @property
    def is_external_signal(self) -> bool:
        return self.kind == "signaled" and self.signal in EXTERNAL_SIGNAL_NUMBERS

    def describe(self) -> str:
        """Human-readable, unambiguous status description."""
        if self.kind == "exited":
            return "normal exit with code {0}".format(self.exit_code)
        if self.kind == "signaled":
            text = "terminated by {0} ({1})".format(self.signal_name or "signal", self.signal)
            if self.core_dumped:
                text += "; core dumped"
            if self.signal in CRASH_SIGNAL_NUMBERS:
                text += " (crash signal)"
            elif self.signal in EXTERNAL_SIGNAL_NUMBERS:
                text += " (external termination)"
            return text
        if self.kind == "stopped":
            return "stopped by {0} ({1})".format(self.signal_name or "signal", self.signal)
        if self.kind == "continued":
            return "continued"
        if self.raw_status is not None:
            return "unrecognized wait status {0}".format(self.raw_status)
        return "exit status unknown"


def parse_raw_wait_status(status: Optional[int]) -> ProcessExitInfo:
    """Parse a raw ``wait(2)`` status as returned by ``os.waitpid``.

    The encoding is the standard POSIX layout::

        bits 0-6  : termination signal (0 => exited; 0x7f => stopped)
        bit 7     : core-dump flag (when signaled)
        bits 8-15 : exit code (exited) or stop signal (stopped)
    """
    if status is None:
        return ProcessExitInfo()
    try:
        sts = int(status)
    except (TypeError, ValueError):
        return ProcessExitInfo(raw_status=None)

    info = ProcessExitInfo(raw_status=sts)

    # WIFCONTINUED on Linux is 0xffff.
    if sts == 0xFFFF:
        info.kind = "continued"
        return info

    low = sts & 0x7F
    if low == 0x7F:
        info.kind = "stopped"
        info.signal = (sts >> 8) & 0xFF
        info.signal_name = signal_name(info.signal)
        return info

    if low != 0:
        info.kind = "signaled"
        info.signal = low
        info.signal_name = signal_name(low)
        info.core_dumped = bool(sts & 0x80)
        return info

    info.kind = "exited"
    info.exit_code = (sts >> 8) & 0xFF
    return info


def parse_decoded_returncode(returncode: Optional[int]) -> ProcessExitInfo:
    """Parse a decoded return code as returned by ``Popen.returncode`` / psutil.

    Python's :class:`subprocess.Popen` decodes wait statuses to a return code:
    ``None`` while running, a non-negative exit code for normal exits and a
    negative signal number (``-SIGxxx``) for signal termination.  psutil
    exposes the same convention (sometimes as an ``IntEnum`` such as
    ``Negsignal.SIGSEGV``).  The core-dump flag is not preserved by this
    decoding.
    """
    if returncode is None:
        return ProcessExitInfo()
    try:
        rc = int(returncode)
    except (TypeError, ValueError):
        return ProcessExitInfo()

    if rc < 0:
        signum = -rc
        return ProcessExitInfo(
            kind="signaled",
            raw_status=None,
            signal=signum,
            signal_name=signal_name(signum),
            core_dumped=False,
        )
    return ProcessExitInfo(kind="exited", exit_code=rc)


def parse_process_exit(wait_status: Optional[int] = None, returncode: Optional[int] = None) -> ProcessExitInfo:
    """Normalize either a raw wait status or a decoded return code.

    A raw ``wait_status`` takes precedence because it carries the core-dump and
    stopped-state information.  When only a decoded ``returncode`` is
    available (e.g. the psutil proc-name attach path), it is decoded instead.
    """
    if wait_status is not None:
        return parse_raw_wait_status(wait_status)
    if returncode is not None:
        return parse_decoded_returncode(returncode)
    return ProcessExitInfo()


def decode_output(data: Union[bytes, str, None]) -> str:
    """Decode captured process output tolerantly (Sanitizer output is ASCII-ish)."""
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return str(data)


# ---------------------------------------------------------------------------
# Sanitizer diagnostic parsing
# ---------------------------------------------------------------------------

SANITIZER_NAMES = (
    "AddressSanitizer",
    "UndefinedBehaviorSanitizer",
    "ThreadSanitizer",
    "MemorySanitizer",
    "LeakSanitizer",
)

_SANITIZER_ALTERNATION = "|".join(SANITIZER_NAMES)

# Matches the authoritative "SUMMARY: <Sanitizer>: <error type> <location>" line.
_SUMMARY_LINE_RE = re.compile(r"^[ \t]*SUMMARY:[ \t]*(?P<body>.+?)[ \t]*$", re.MULTILINE | re.IGNORECASE)

# Matches header lines such as:
#   ==53830==ERROR: AddressSanitizer: stack-buffer-overflow on address ...
#   ==123==WARNING: ThreadSanitizer: data race (pid=123)
#   file.c:4:10: runtime error: signed integer overflow ...
_SANITIZER_HEADER_RE = re.compile(
    r"(?:==\s*\d+\s*==\s*)?(?:ERROR|WARNING|FATAL):[ \t]*"
    r"(?P<sanitizer>{san})[ \t]*"
    r"(?::[ \t]*(?P<rest>.*?))?[ \t]*$".format(san=_SANITIZER_ALTERNATION),
    re.MULTILINE | re.IGNORECASE,
)

_RUNTIME_ERROR_RE = re.compile(
    r"(?P<location>(?:[^\s:]+):\d+(?::\d+)?):[ \t]*runtime error:[ \t]*(?P<kind>.+?)\s*$",
    re.MULTILINE,
)

_HEX_ADDRESS_RE = re.compile(r"0x[0-9a-fA-F]+")
_PID_MARKER_RE = re.compile(r"==\s*\d+\s*==")
_WHITESPACE_RE = re.compile(r"\s+")


def normalize_text(text: Optional[str]) -> str:
    """Normalize volatile details (PIDs, hex addresses, whitespace) for keys."""
    if not text:
        return ""
    text = _PID_MARKER_RE.sub("==PID==", text)
    text = _HEX_ADDRESS_RE.sub("0xADDR", text)
    text = text.replace("\r", "")
    text = _WHITESPACE_RE.sub(" ", text).strip()
    return text


def normalize_location(location: Optional[str]) -> str:
    """Normalize a Sanitizer source location for bucket fingerprinting."""
    location = normalize_text(location)
    # Strip trailing BuildId / module annotations that vary between builds.
    location = re.sub(r"\s*\(BuildId:[^)]*\)\s*$", "", location)
    return location.strip()


@dataclass
class SanitizerFinding:
    """One de-duplicated Sanitizer diagnostic (usually one SUMMARY line)."""

    sanitizer: str
    error_type: Optional[str] = None
    summary: str = ""
    location: Optional[str] = None
    occurrences: int = 1
    header: Optional[str] = None

    @property
    def fingerprint(self) -> str:
        """Stable root-cause fingerprint for this finding."""
        parts = [self.sanitizer.lower()]
        if self.error_type:
            parts.append(self.error_type)
        if self.location:
            parts.append(normalize_location(self.location))
        return "|".join(parts)


@dataclass
class SanitizerReport:
    """All unique Sanitizer findings parsed from one process output."""

    findings: List[SanitizerFinding] = field(default_factory=list)

    @property
    def has_diagnostics(self) -> bool:
        return len(self.findings) > 0

    @property
    def primary(self) -> Optional[SanitizerFinding]:
        """The finding that best explains the crash (first authoritative one)."""
        return self.findings[0] if self.findings else None

    @property
    def summaries(self) -> List[str]:
        return [f.summary for f in self.findings if f.summary]

    def add(self, finding: SanitizerFinding) -> None:
        """Add a finding, merging duplicates by fingerprint and counting repeats."""
        for existing in self.findings:
            if existing.fingerprint == finding.fingerprint:
                existing.occurrences += max(1, finding.occurrences)
                # Prefer the longer / more informative canonical summary.
                if len(finding.summary) > len(existing.summary):
                    existing.summary = finding.summary
                if not existing.location and finding.location:
                    existing.location = finding.location
                if not existing.error_type and finding.error_type:
                    existing.error_type = finding.error_type
                return
        self.findings.append(finding)


def _split_summary_body(body: str) -> Tuple[str, Optional[str], Optional[str]]:
    """Split a SUMMARY body into ``(sanitizer, error_type, location)``."""
    body = body.strip()
    match = re.match(
        r"^(?P<sanitizer>{san})(?::[ \t]*(?P<rest>.*))?$".format(san=_SANITIZER_ALTERNATION),
        body,
        flags=re.IGNORECASE,
    )
    if not match:
        return "Sanitizer", None, normalize_text(body)

    sanitizer = _canonical_sanitizer_name(match.group("sanitizer"))
    rest = (match.group("rest") or "").strip()
    if not rest:
        return sanitizer, None, None

    # The error type is the leading run of non-location tokens.  A location
    # starts with a path separator / drive letter, contains "file:line", is a
    # parenthesized module offset or "??:0".
    tokens = rest.split(" ")
    location_index = len(tokens)
    for idx, token in enumerate(tokens):
        if _looks_like_location(token):
            location_index = idx
            break
    error_type = " ".join(tokens[:location_index]).strip() or None
    location = " ".join(tokens[location_index:]).strip() or None
    return sanitizer, error_type, normalize_location(location)


def _canonical_sanitizer_name(name: str) -> str:
    lowered = name.lower()
    for canonical in SANITIZER_NAMES:
        if lowered == canonical.lower():
            return canonical
    return name


def _looks_like_location(token: str) -> bool:
    if token in ("??:0", "??"):
        return True
    if token.startswith("(") or token.startswith("/") or token.startswith("."):
        return True
    if re.match(r"^[A-Za-z]:[\\/]", token):  # Windows drive
        return True
    if re.search(r":\d+", token):  # file.c:123 or file.c:123:4
        return True
    if token.startswith("["):  # e.g. [heap], [stack]
        return True
    return False


def parse_sanitizer_output(*outputs: Union[str, bytes, None]) -> SanitizerReport:
    """Parse Sanitizer diagnostics from captured stdout/stderr text.

    Repeated identical summaries are merged into one :class:`SanitizerFinding`
    with an ``occurrences`` count.  Outputs may be passed as bytes or str and
    any number of streams (stderr, stdout) can be combined.
    """
    report = SanitizerReport()
    text = "\n".join(decode_output(o) for o in outputs if o is not None)
    if not text.strip():
        return report

    # 1) Authoritative SUMMARY lines.  These carry the stable root-cause label
    #    and source location and are the preferred bucketing evidence.
    seen_summary_bodies = set()
    for match in _SUMMARY_LINE_RE.finditer(text):
        body = normalize_text(match.group("body"))
        if not body or body in seen_summary_bodies:
            # Count repeated identical SUMMARY lines even if they are exact
            # duplicates of an already processed body.
            if body in seen_summary_bodies:
                _count_duplicate_summary(report, body)
            continue
        seen_summary_bodies.add(body)
        sanitizer, error_type, location = _split_summary_body(body)
        report.add(
            SanitizerFinding(
                sanitizer=sanitizer,
                error_type=error_type,
                summary="SUMMARY: {0}".format(body),
                location=location,
                occurrences=1,
            )
        )

    # 2) ERROR/WARNING header lines provide the error kind when a run was
    #    truncated before its SUMMARY (or for sanitizers without SUMMARY).
    for match in _SANITIZER_HEADER_RE.finditer(text):
        sanitizer = _canonical_sanitizer_name(match.group("sanitizer"))
        rest = normalize_text(match.group("rest") or "")
        # Strip trailing "on address ..." / "(pid=...)" noise from the kind.
        kind = rest
        if kind:
            kind = re.split(r"\s+on address\b|\s+\(pid=", kind)[0].strip()
        header = normalize_text(match.group(0))

        # A SUMMARY line already describes this exact defect; attach the header
        # as supplementary detail instead of creating a second, bucket-splitting
        # finding for the same Sanitizer diagnosis.
        existing = next(
            (
                f
                for f in report.findings
                if f.sanitizer.lower() == sanitizer.lower() and (f.error_type or "").lower() == (kind or "").lower()
            ),
            None,
        )
        if existing is not None:
            if not existing.header:
                existing.header = header
            continue

        candidate = SanitizerFinding(
            sanitizer=sanitizer,
            error_type=kind or None,
            summary=header,
            location=None,
            occurrences=1,
            header=header,
        )
        if not any(f.fingerprint == candidate.fingerprint for f in report.findings):
            report.add(candidate)

    # 3) UBSan "file:line: runtime error: ..." lines when no SUMMARY exists.
    if not report.has_diagnostics:
        for match in _RUNTIME_ERROR_RE.finditer(text):
            kind = normalize_text(match.group("kind"))
            location = normalize_location(match.group("location"))
            report.add(
                SanitizerFinding(
                    sanitizer="UndefinedBehaviorSanitizer",
                    error_type=kind or "undefined-behavior",
                    summary="{0}: runtime error: {1}".format(location, kind),
                    location=location,
                    occurrences=1,
                )
            )

    return report


def _count_duplicate_summary(report: SanitizerReport, body: str) -> None:
    """Increment the occurrence count of a previously seen SUMMARY body."""
    sanitizer, error_type, location = _split_summary_body(body)
    fingerprint = SanitizerFinding(sanitizer=sanitizer, error_type=error_type, location=location).fingerprint
    for finding in report.findings:
        if finding.fingerprint == fingerprint:
            finding.occurrences += 1
            return


# ---------------------------------------------------------------------------
# Target source normalization
# ---------------------------------------------------------------------------

TargetSource = Union[str, Sequence[Any], None]


def normalize_target_source(source: TargetSource) -> str:
    """Render the target identity (command / argv / process name) as a stable string."""
    if source is None:
        return "unknown-target"
    if isinstance(source, (bytes, bytearray)):
        source = decode_output(bytes(source))
    if isinstance(source, str):
        text = source
    elif isinstance(source, (list, tuple)):
        parts: List[str] = []
        for item in source:
            if isinstance(item, (list, tuple)):
                parts.append(" ".join(str(part) for part in item))
            elif isinstance(item, (bytes, bytearray)):
                parts.append(decode_output(bytes(item)))
            else:
                parts.append(str(item))
        text = " ; ".join(parts)
    else:
        text = str(source)
    text = _WHITESPACE_RE.sub(" ", text).strip()
    return text or "unknown-target"


# ---------------------------------------------------------------------------
# Unified crash record
# ---------------------------------------------------------------------------


@dataclass
class CrashRecord:
    """One unified crash record merging status, Sanitizer evidence and source."""

    target_source: str
    exit: ProcessExitInfo
    is_crash: bool
    root_cause_kind: str
    root_cause: str
    bucket_key: str
    bucket_id: str
    synopsis: str
    test_number: Optional[int] = None
    sanitizer: Optional[SanitizerReport] = None
    stdout: str = ""
    stderr: str = ""
    created_at: str = field(default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%S"))
    bucket_occurrences: int = 1

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target_source": self.target_source,
            "test_number": self.test_number,
            "created_at": self.created_at,
            "is_crash": self.is_crash,
            "root_cause_kind": self.root_cause_kind,
            "root_cause": self.root_cause,
            "bucket_key": self.bucket_key,
            "bucket_id": self.bucket_id,
            "bucket_occurrences": self.bucket_occurrences,
            "synopsis": self.synopsis,
            "exit": self.exit.__dict__,
            "sanitizer": (
                {"findings": [f.__dict__ for f in self.sanitizer.findings]} if self.sanitizer is not None else None
            ),
            "stdout": self.stdout,
            "stderr": self.stderr,
        }


def _short_bucket_id(key: str) -> str:
    return hashlib.sha1(key.encode("utf-8")).hexdigest()[:12]


def determine_root_cause(exit_info: ProcessExitInfo, report: Optional[SanitizerReport]) -> Tuple[str, str, str]:
    """Return ``(root_cause_kind, human_root_cause, fingerprint_detail)``.

    Sanitizer evidence takes precedence because it explains *why* the target
    died even when the observable termination is a signal or a plain non-zero
    exit.  Signal deaths are next, then non-zero normal exits.
    """
    primary = report.primary if report is not None else None
    if primary is not None:
        label = primary.error_type or primary.sanitizer.lower()
        location = primary.location or ""
        human = "{0} {1}".format(primary.sanitizer, label)
        if location:
            human += " at {0}".format(location)
        detail = primary.fingerprint
        return "sanitizer", human, detail

    if exit_info.kind == "exited" and exit_info.exit_code == 0:
        return "normal-exit", "clean normal exit with code 0", "normal-exit:0"

    if exit_info.kind == "signaled":
        name = exit_info.signal_name or "signal-{0}".format(exit_info.signal)
        if exit_info.is_crash_signal:
            human = "crash signal {0}".format(name)
        elif exit_info.is_external_signal:
            human = "terminated by external signal {0}".format(name)
        else:
            human = "terminated by signal {0}".format(name)
        if exit_info.core_dumped:
            human += " (core dumped)"
        return "signal", human, "signal:{0}".format(name)

    if exit_info.kind == "exited" and exit_info.exit_code not in (None, 0):
        return (
            "exit",
            "target exited with non-zero code {0}".format(exit_info.exit_code),
            "exit-code:{0}".format(exit_info.exit_code),
        )

    if exit_info.kind == "stopped":
        name = exit_info.signal_name or "signal-{0}".format(exit_info.signal)
        return "stop", "target stopped by {0}".format(name), "stop:{0}".format(name)

    return "unknown", "target death cause unknown", "unknown-death"


def is_crash_death(exit_info: ProcessExitInfo, report: Optional[SanitizerReport]) -> bool:
    """Decide whether an observed target death is a crash that must be recorded.

    Rules:

    * Any Sanitizer diagnostic is definitive crash evidence (Sanitizers report
      memory/UB/race defects even when the process exits with code 1).
    * Any signal termination is abnormal for the monitored target.
    * A normal exit with a non-zero code is treated as a failure (the target
      did not complete successfully).
    * A clean exit (code 0, no diagnostics) is **not** a crash.
    """
    if report is not None and report.has_diagnostics:
        return True
    if exit_info.kind == "signaled":
        return True
    if exit_info.kind == "exited" and exit_info.exit_code not in (None, 0):
        return True
    return False


def compute_bucket_key(
    target_source: TargetSource,
    exit_info: ProcessExitInfo,
    report: Optional[SanitizerReport],
) -> Tuple[str, str, str]:
    """Compute the stable unified bucket key and root-cause description.

    The key is scoped by target source so identical defects in different
    targets never merge, and rooted at the best root-cause evidence so that
    signal-only and Sanitizer-attributed presentations of the same defect land
    in one bucket.
    """
    source = normalize_target_source(target_source)
    kind, root_cause, detail = determine_root_cause(exit_info, report)
    key = "{source}\x1f{kind}\x1f{detail}".format(source=source, kind=kind, detail=detail)
    return key, kind, root_cause


def _truncate_output(text: str, max_bytes: int = 256 * 1024) -> str:
    """Keep the tail of captured output (crash diagnostics are emitted last)."""
    if not text:
        return ""
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text
    return "...[output truncated]...\n" + encoded[-max_bytes:].decode("utf-8", errors="replace")


def render_crash_synopsis(record: CrashRecord) -> str:
    """Render the canonical, human-readable crash record shared by all sinks."""
    lines: List[str] = []
    lines.append("=" * 72)
    lines.append(
        "BOOFUZZ UNIFIED CRASH RECORD  bucket id={0}  occurrences={1}".format(
            record.bucket_id, record.bucket_occurrences
        )
    )
    lines.append("Bucket key: {0}".format(record.bucket_key.replace("\x1f", " | ")))
    lines.append("Target source: {0}".format(record.target_source))
    if record.test_number is not None:
        lines.append("Test case: {0}".format(record.test_number))
    lines.append("Classification: {0}".format("CRASH" if record.is_crash else "NOT A CRASH"))
    lines.append("Root cause: {0}".format(record.root_cause))
    lines.append("Exit status: {0}".format(record.exit.describe()))
    if record.exit.raw_status is not None:
        lines.append("Raw wait status: {0}".format(record.exit.raw_status))

    if record.sanitizer is not None and record.sanitizer.has_diagnostics:
        lines.append("Sanitizer summary:")
        for finding in record.sanitizer.findings:
            repeat = (
                "" if finding.occurrences <= 1 else "  (duplicate summary seen {0} times)".format(finding.occurrences)
            )
            lines.append("  - {0}{1}".format(finding.summary or finding.header or finding.error_type, repeat))

    if record.is_crash:
        if record.stderr:
            lines.append("--- captured stderr (tail) ---")
            lines.append(_truncate_output(record.stderr).rstrip("\n"))
        if record.stdout:
            lines.append("--- captured stdout (tail) ---")
            lines.append(_truncate_output(record.stdout).rstrip("\n"))
        lines.append("=" * 72)
    else:
        lines.append("Target exited normally; no signal or Sanitizer crash evidence.")
        lines.append("=" * 72)
    return "\n".join(lines) + "\n"


def build_crash_record(
    *,
    wait_status: Optional[int] = None,
    returncode: Optional[int] = None,
    exit_info: Optional[ProcessExitInfo] = None,
    stdout: Union[str, bytes, None] = None,
    stderr: Union[str, bytes, None] = None,
    output: Union[str, bytes, None] = None,
    target_source: TargetSource = None,
    test_number: Optional[int] = None,
    capture_output: bool = True,
) -> CrashRecord:
    """Build the unified :class:`CrashRecord` for one observed target death.

    This is the main entry point used by the process monitor debugger.  It
    accepts either a raw ``wait_status`` (``os.waitpid`` result) or a decoded
    ``returncode`` (``Popen.returncode`` / psutil), plus captured stdout and
    stderr (bytes or str).  ``output`` may be used to pass a single combined
    output stream.

    The returned record has :attr:`CrashRecord.synopsis` pre-rendered; the
    caller may update :attr:`CrashRecord.bucket_occurrences` after adding the
    record to a registry and re-render if desired (the registry does this
    automatically via :meth:`CrashBucketRegistry.add`).
    """
    if exit_info is None:
        exit_info = parse_process_exit(wait_status=wait_status, returncode=returncode)

    stdout_text = decode_output(stdout)
    stderr_text = decode_output(stderr)
    combined_extra = decode_output(output)
    if combined_extra:
        # Treat a single combined stream as stderr for Sanitizer parsing (the
        # vast majority of sanitizer diagnostics go to stderr).
        stderr_text = (stderr_text + "\n" + combined_extra) if stderr_text else combined_extra

    report = parse_sanitizer_output(stderr_text, stdout_text) if capture_output else SanitizerReport()
    key, kind, root_cause = compute_bucket_key(target_source, exit_info, report)
    is_crash = is_crash_death(exit_info, report)

    record = CrashRecord(
        target_source=normalize_target_source(target_source),
        test_number=test_number,
        exit=exit_info,
        is_crash=is_crash,
        root_cause_kind=kind,
        root_cause=root_cause,
        bucket_key=key,
        bucket_id=_short_bucket_id(key),
        synopsis="",
        sanitizer=report if report.has_diagnostics else None,
        stdout=stdout_text,
        stderr=stderr_text,
    )
    record.synopsis = render_crash_synopsis(record)
    return record


#: Descriptive alias for callers that think in terms of classification.
classify_process_death = build_crash_record


# ---------------------------------------------------------------------------
# Bucket registry (unified bucketing across test cases / runs)
# ---------------------------------------------------------------------------


class CrashBucket:
    """A group of :class:`CrashRecord` instances sharing one root-cause key."""

    def __init__(self, key: str, record: CrashRecord):
        self.key = key
        self.bucket_id = record.bucket_id
        self.target_source = record.target_source
        self.root_cause_kind = record.root_cause_kind
        self.root_cause = record.root_cause
        self.records: List[CrashRecord] = []
        self.signals: set = set()
        self.exit_codes: set = set()
        self.summaries: Dict[str, int] = {}
        self.first_test_number: Optional[int] = record.test_number
        self.last_test_number: Optional[int] = record.test_number
        self.representative: CrashRecord = record
        self.add(record)

    @property
    def count(self) -> int:
        return len(self.records)

    def add(self, record: CrashRecord) -> None:
        self.records.append(record)
        if record.exit.signal is not None:
            self.signals.add(record.exit.signal)
        if record.exit.exit_code is not None:
            self.exit_codes.add(record.exit.exit_code)
        if record.sanitizer is not None:
            for finding in record.sanitizer.findings:
                if finding.summary:
                    self.summaries[finding.summary] = self.summaries.get(finding.summary, 0) + 1
        if record.test_number is not None:
            if self.first_test_number is None or record.test_number < self.first_test_number:
                self.first_test_number = record.test_number
            if self.last_test_number is None or record.test_number > self.last_test_number:
                self.last_test_number = record.test_number
        # Keep the first (richest) record as representative; prefer one with
        # Sanitizer evidence when the new record has it.
        if self.representative.sanitizer is None and record.sanitizer is not None:
            self.representative = record

    def render(self) -> str:
        """Render a one-bucket overview (used in registry reports / logs)."""
        status_parts = []
        if self.signals:
            status_parts.append("signals=" + ",".join(signal_name(s) or str(s) for s in sorted(self.signals)))
        if self.exit_codes:
            status_parts.append("exit_codes=" + ",".join(str(c) for c in sorted(self.exit_codes)))
        lines = [
            "Bucket {0} [{1}]".format(self.bucket_id, self.root_cause),
            "  key:            {0}".format(self.key.replace("\x1f", " | ")),
            "  target source:  {0}".format(self.target_source),
            "  occurrences:    {0} (test cases {1}..{2})".format(
                self.count, self.first_test_number, self.last_test_number
            ),
            "  status evidence: {0}".format("; ".join(status_parts) or "none"),
        ]
        for summary, count in sorted(self.summaries.items()):
            lines.append("  sanitizer:      {0}{1}".format(summary, "" if count <= 1 else " (x{0})".format(count)))
        return "\n".join(lines)


class CrashBucketRegistry:
    """Collects crash records and groups them by their unified bucket key.

    This is the Linux-side counterpart of :class:`boofuzz.utils.crash_binning.CrashBinning`
    and is intentionally independent of the Windows/PyDbg exception-address
    binning.
    """

    def __init__(self) -> None:
        self.buckets: Dict[str, CrashBucket] = {}
        self.records: List[CrashRecord] = []

    def add(self, record: CrashRecord) -> CrashBucket:
        """Add a record, merging it into the matching bucket. Returns the bucket."""
        self.records.append(record)
        bucket = self.buckets.get(record.bucket_key)
        if bucket is None:
            bucket = CrashBucket(record.bucket_key, record)
            self.buckets[record.bucket_key] = bucket
        else:
            bucket.add(record)
        # Reflect the aggregated occurrence count in the canonical synopsis so
        # the exact string persisted to the DB / monitor file stays consistent
        # with the registry state.
        record.bucket_occurrences = bucket.count
        record.synopsis = render_crash_synopsis(record)
        return bucket

    def get(self, bucket_key: str) -> Optional[CrashBucket]:
        return self.buckets.get(bucket_key)

    def __len__(self) -> int:
        return len(self.buckets)

    def __iter__(self):
        return iter(self.buckets.values())

    def clear(self) -> None:
        self.buckets.clear()
        self.records.clear()

    def render_report(self) -> str:
        """Render a text report of all buckets (one block per root cause)."""
        if not self.buckets:
            return "No unified crash buckets recorded."
        blocks = [bucket.render() for bucket in sorted(self.buckets.values(), key=lambda b: b.bucket_id)]
        header = "Unified crash bucket report: {0} bucket(s), {1} crash record(s)".format(
            len(self.buckets), len(self.records)
        )
        return header + "\n\n" + "\n\n".join(blocks) + "\n"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "buckets": [
                {
                    "key": key,
                    "bucket_id": bucket.bucket_id,
                    "target_source": bucket.target_source,
                    "root_cause_kind": bucket.root_cause_kind,
                    "root_cause": bucket.root_cause,
                    "count": bucket.count,
                    "first_test_number": bucket.first_test_number,
                    "last_test_number": bucket.last_test_number,
                    "signals": sorted(bucket.signals),
                    "exit_codes": sorted(bucket.exit_codes),
                    "summaries": bucket.summaries,
                    "records": [record.to_dict() for record in bucket.records],
                }
                for key, bucket in self.buckets.items()
            ]
        }

    def export_json(self, file_name: str) -> str:
        """Serialize the registry to a JSON file."""
        with open(file_name, "w", encoding="utf-8") as handle:
            json.dump(self.to_dict(), handle, indent=2, sort_keys=True)
        return file_name

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CrashBucketRegistry":
        """Reconstruct a registry from :meth:`to_dict` data (records re-added)."""
        registry = cls()
        for bucket_data in data.get("buckets", []):
            for record_data in bucket_data.get("records", []):
                exit_data = record_data.get("exit") or {}
                exit_info = ProcessExitInfo(
                    **{k: v for k, v in exit_data.items() if k in ProcessExitInfo.__dataclass_fields__}
                )
                sanitizer_data = record_data.get("sanitizer")
                report = None
                if sanitizer_data:
                    report = SanitizerReport()
                    for finding_data in sanitizer_data.get("findings", []):
                        report.add(
                            SanitizerFinding(
                                **{k: v for k, v in finding_data.items() if k in SanitizerFinding.__dataclass_fields__}
                            )
                        )
                record = CrashRecord(
                    target_source=record_data.get("target_source", "unknown-target"),
                    exit=exit_info,
                    is_crash=record_data.get("is_crash", True),
                    root_cause_kind=record_data.get("root_cause_kind", "unknown"),
                    root_cause=record_data.get("root_cause", ""),
                    bucket_key=record_data.get("bucket_key", ""),
                    bucket_id=record_data.get("bucket_id", ""),
                    synopsis=record_data.get("synopsis", ""),
                    test_number=record_data.get("test_number"),
                    sanitizer=report,
                    stdout=record_data.get("stdout", ""),
                    stderr=record_data.get("stderr", ""),
                    created_at=record_data.get("created_at", ""),
                    bucket_occurrences=record_data.get("bucket_occurrences", 1),
                )
                registry.add(record)
        return registry

    def import_json(self, file_name: str) -> "CrashBucketRegistry":
        with open(file_name, "r", encoding="utf-8") as handle:
            loaded = self.from_dict(json.load(handle))
        self.buckets = loaded.buckets
        self.records = loaded.records
        return self


def default_target_source(start_commands: Any = None, proc_name: Optional[str] = None) -> str:
    """Derive the canonical target source label from monitor configuration."""
    if start_commands:
        source = normalize_target_source(start_commands)
        if source != "unknown-target":
            return source
    if proc_name:
        return normalize_target_source(proc_name)
    return "unknown-target"


# Re-exported for convenience when callers import the classification surface
# from the legacy crash-binning module.
__all__ = [
    "CRASH_SIGNAL_NUMBERS",
    "EXTERNAL_SIGNAL_NUMBERS",
    "SANITIZER_NAMES",
    "CrashBucket",
    "CrashBucketRegistry",
    "CrashRecord",
    "ProcessExitInfo",
    "SanitizerFinding",
    "SanitizerReport",
    "build_crash_record",
    "classify_process_death",
    "compute_bucket_key",
    "decode_output",
    "default_target_source",
    "determine_root_cause",
    "is_crash_death",
    "normalize_location",
    "normalize_target_source",
    "normalize_text",
    "parse_decoded_returncode",
    "parse_process_exit",
    "parse_raw_wait_status",
    "parse_sanitizer_output",
    "render_crash_synopsis",
    "signal_name",
]
