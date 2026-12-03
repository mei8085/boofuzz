import collections
import datetime
import sqlite3
import sys

from . import data_monitor_data, data_test_case, data_test_step, exception, helpers, ifuzz_logger_backend

# fixup for buffer in python 3
if sys.version_info.major > 2:
    buffer = memoryview


# Schema for the additional diagnostic data returned by monitors via
# BaseMonitor.retrieve_data(). Unlike the ``steps`` table, monitor data is
# stored as a full, untruncated BLOB (it may be a large PCAP or log dump).
MONITOR_DATA_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS monitor_data (
    test_case_index integer,
    monitor_name text,
    data blob,
    timestamp TEXT
)
"""


def hex_to_hexstr(input_bytes):
    """
    Render input_bytes as ASCII-encoded hex bytes, followed by a best effort
    utf-8 rendering.

    :param input_bytes: Arbitrary bytes.

    :return: Printable string.
    """
    return helpers.hex_str(input_bytes)


DEFAULT_HEX_TO_STR = hex_to_hexstr


def coerce_monitor_data_bytes(data):
    """Normalize monitor payloads to ``bytes`` for BLOB storage."""
    if isinstance(data, bytes):
        return data
    if isinstance(data, bytearray):
        return bytes(data)
    if isinstance(data, memoryview):
        return data.tobytes()
    if isinstance(data, str):
        return data.encode("utf-8", errors="replace")
    # The monitor interface promises a serializable bytestring; fall back to
    # a deterministic UTF-8 rendering for anything else.
    return str(data).encode("utf-8", errors="replace")


# Backwards-compatible private alias.
_coerce_monitor_data_bytes = coerce_monitor_data_bytes


def _blob_to_bytes(data):
    """Convert a SQLite BLOB value to plain ``bytes``."""
    if isinstance(data, memoryview):
        return data.tobytes()
    return data


def get_time_stamp():
    s = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None).isoformat()
    return s


class FuzzLoggerDb(ifuzz_logger_backend.IFuzzLoggerBackend):
    """
    Log fuzz data in a sqlite database file.
    Using an existing database requires more graceful exits to prevent case number duplication.
    """

    def __init__(self, db_filename, num_log_cases=0):
        # Check if a db exists before the connect leaves an "empty" file behind.
        db_already_exist = helpers.path_exists(db_filename)
        self._database_connection = sqlite3.connect(db_filename, check_same_thread=False)
        self._db_cursor = self._database_connection.cursor()

        if not db_already_exist:
            self._db_cursor.execute("""CREATE TABLE cases (name text, number integer, timestamp TEXT)""")
            self._db_cursor.execute(
                """CREATE TABLE steps (test_case_index integer, type text, description text, data blob,
                                    timestamp TEXT, is_truncated BOOLEAN)"""
            )

        # The monitor_data table was introduced after the cases/steps schema.
        # CREATE TABLE IF NOT EXISTS both creates it for new databases and
        # migrates databases written by older boofuzz versions that lack it.
        self._db_cursor.execute(MONITOR_DATA_TABLE_SQL)
        self._database_connection.commit()

        self._current_test_case_index = 0

        self._queue = collections.deque([])  # Queue that holds last n test cases before committing
        self._queue_max_len = num_log_cases
        self._fail_detected = False
        self._log_first_case = True
        self._data_truncate_length = 512

    def get_test_case_data(self, index):
        c = self._database_connection.cursor()
        try:
            test_case_row = next(c.execute("""SELECT * FROM cases WHERE number=?""", [index]))
        except StopIteration:
            return None
        rows = c.execute("""SELECT * FROM steps WHERE test_case_index=?""", [index])
        steps = []
        for row in rows:
            data = row[3]
            # Little hack since BLOB becomes type buffer in py2 and bytes in py3
            # At the end, data will be equivalent types: bytes in py3 and str in py2
            try:
                if isinstance(data, buffer):
                    data = str(data)
            except NameError as e:
                if "buffer" in str(e):  # buffer type does not exist in py3
                    pass
                else:
                    raise
            steps.append(
                data_test_step.DataTestStep(
                    type=row[1], description=row[2], data=data, timestamp=row[4], truncated=row[5]
                )
            )
        return data_test_case.DataTestCase(
            name=test_case_row[0], index=test_case_row[1], timestamp=test_case_row[2], steps=steps
        )

    def open_test_case(self, test_case_id, name, index, *args, **kwargs):
        self._queue.append(["INSERT INTO cases VALUES(?, ?, ?);\n", name, index, helpers.get_time_stamp()])
        self._current_test_case_index = index

    def open_test_step(self, description):
        self._queue.append(
            [
                "INSERT INTO steps VALUES(?, ?, ?, ?, ?, ?);\n",
                self._current_test_case_index,
                "step",
                description,
                b"",
                helpers.get_time_stamp(),
                False,
            ]
        )

    def log_check(self, description):
        self._queue.append(
            [
                "INSERT INTO steps VALUES(?, ?, ?, ?, ?, ?);\n",
                self._current_test_case_index,
                "check",
                description,
                b"",
                helpers.get_time_stamp(),
                False,
            ]
        )

    def log_error(self, description):
        self._queue.append(
            [
                "INSERT INTO steps VALUES(?, ?, ?, ?, ?, ?);\n",
                self._current_test_case_index,
                "error",
                description,
                b"",
                helpers.get_time_stamp(),
                False,
            ]
        )
        self._fail_detected = True
        self._write_log()

    def log_recv(self, data):
        self._queue.append(
            [
                "INSERT INTO steps VALUES(?, ?, ?, ?, ?, ?);\n",
                self._current_test_case_index,
                "receive",
                "",
                buffer(data),
                helpers.get_time_stamp(),
                False,
            ]
        )

    def log_send(self, data):
        self._queue.append(
            [
                "INSERT INTO steps VALUES(?, ?, ?, ?, ?, ?);\n",
                self._current_test_case_index,
                "send",
                "",
                buffer(data),
                helpers.get_time_stamp(),
                False,
            ]
        )

    def log_info(self, description):
        self._queue.append(
            [
                "INSERT INTO steps VALUES(?, ?, ?, ?, ?, ?);\n",
                self._current_test_case_index,
                "info",
                description,
                b"",
                helpers.get_time_stamp(),
                False,
            ]
        )

    def log_fail(self, description=""):
        self._queue.append(
            [
                "INSERT INTO steps VALUES(?, ?, ?, ?, ?, ?);\n",
                self._current_test_case_index,
                "fail",
                description,
                b"",
                helpers.get_time_stamp(),
                False,
            ]
        )
        self._fail_detected = True

    def log_pass(self, description=""):
        self._queue.append(
            [
                "INSERT INTO steps VALUES(?, ?, ?, ?, ?, ?);\n",
                self._current_test_case_index,
                "pass",
                description,
                b"",
                helpers.get_time_stamp(),
                False,
            ]
        )

    def close_test_case(self):
        self._write_log(force=False)

    def close_test(self):
        self._write_log(force=True)

    def log_monitor_data(self, test_case_index, monitor_name=None, data=None):
        """Persist raw additional diagnostic data captured by a monitor.

        The data is stored verbatim in the ``monitor_data`` table without the
        truncation applied to send/receive log steps, so large payloads (e.g.
        full PCAP captures) round-trip completely. The row is committed
        immediately so the evidence is durable even if the fuzz run is
        interrupted.

        Supports both ``log_monitor_data(index, monitor_name, data)`` and the
        shorter ``log_monitor_data(index, data)`` form.

        Args:
            test_case_index (int): Index of the test case the data belongs to.
            monitor_name (str): Name/representation of the producing monitor.
            data (bytes | str | bytes-like): Raw captured content. Strings are
                encoded as UTF-8.
        """
        if data is None:
            # Shorthand call: log_monitor_data(test_case_index, data).
            data = monitor_name
            monitor_name = ""

        if data is None:
            return

        data = coerce_monitor_data_bytes(data)

        self._db_cursor.execute(
            """INSERT INTO monitor_data (test_case_index, monitor_name, data, timestamp)
               VALUES (?, ?, ?, ?)""",
            [test_case_index, monitor_name, buffer(data), helpers.get_time_stamp()],
        )
        self._database_connection.commit()

    def _write_log(self, force=False):
        if len(self._queue) > 0:
            if self._queue_max_len > 0:
                while (
                    self._current_test_case_index - next(x for x in self._queue[0] if isinstance(x, int))
                ) >= self._queue_max_len:
                    self._queue.popleft()
            else:
                force = True

            if force or self._fail_detected or self._log_first_case:
                for query in self._queue:
                    # abbreviate long entries first
                    if not self._fail_detected:
                        self._truncate_send_recv(query)
                    self._db_cursor.execute(query[0], query[1:])
                self._queue.clear()
                self._database_connection.commit()
                self._log_first_case = False
                self._fail_detected = False

    def _truncate_send_recv(self, query):
        if query[2] in ["send", "recv"] and len(query[4]) > self._data_truncate_length:
            query[6] = True
            query[4] = buffer(query[4][: self._data_truncate_length])


class FuzzLoggerDbReader:
    """Read fuzz data saved using FuzzLoggerDb

    Args:
        db_filename (str): Name of database file to read.
    """

    def __init__(self, db_filename):
        self._database_connection = sqlite3.connect(db_filename, check_same_thread=False)
        self._db_cursor = self._database_connection.cursor()

    def get_test_case_data(self, index):
        c = self._db_cursor
        try:
            test_case_row = next(c.execute("""SELECT * FROM cases WHERE number=?""", [index]))
        except StopIteration:
            raise exception.BoofuzzNoSuchTestCase()

        rows = c.execute("""SELECT * FROM steps WHERE test_case_index=?""", [index])
        steps = []
        for row in rows:
            data = row[3]
            # Little hack since BLOB becomes type buffer in py2 and bytes in py3
            # At the end, data will be equivalent types: bytes in py3 and str in py2
            try:
                if isinstance(data, buffer):
                    data = str(data)
            except NameError as e:
                if "buffer" in str(e):  # buffer type does not exist in py3
                    pass
                else:
                    raise
            steps.append(
                data_test_step.DataTestStep(
                    type=row[1], description=row[2], data=data, timestamp=row[4], truncated=row[5]
                )
            )
        return data_test_case.DataTestCase(
            name=test_case_row[0], index=test_case_row[1], timestamp=test_case_row[2], steps=steps
        )

    def query(self, query, params=None):
        if params is None:
            params = []
        c = self._db_cursor
        return c.execute(query, params)

    @property
    def failure_map(self):
        c = self._db_cursor
        failure_steps = c.execute('''SELECT * FROM steps WHERE type="fail"''')

        failure_map = collections.defaultdict(list)
        for step in failure_steps:
            failure_map[step[0]].append(step[2])
        return failure_map

    def _has_monitor_data_table(self):
        """Return True if the database contains the monitor_data table.

        Databases created by older boofuzz versions only have the cases and
        steps tables, so callers use this to stay compatible with existing
        result libraries.
        """
        row = self._db_cursor.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='monitor_data'"
        ).fetchone()
        return row is not None

    def get_monitor_data(self, index):
        """Return the monitor data records saved for one test case.

        Records are returned in capture/insertion order as
        :class:`~boofuzz.data_monitor_data.DataMonitorData` objects with the
        raw BLOB content intact (no truncation). Returns an empty list when
        the test case has no monitor data or the database predates the
        monitor_data table.

        Args:
            index (int): Test case index.

        Returns:
            list of data_monitor_data.DataMonitorData
        """
        if not self._has_monitor_data_table():
            return []

        rows = self._db_cursor.execute(
            """SELECT test_case_index, monitor_name, data, timestamp
               FROM monitor_data WHERE test_case_index=? ORDER BY rowid""",
            [index],
        )
        records = []
        for row in rows:
            records.append(
                data_monitor_data.DataMonitorData(
                    test_case_index=row[0],
                    monitor_name=row[1] if row[1] is not None else "",
                    data=_blob_to_bytes(row[2]),
                    timestamp=row[3],
                )
            )
        return records

    @property
    def monitor_data_map(self):
        """Map test case index to the list of raw monitor data blobs.

        Shape matches :attr:`boofuzz.sessions.session.Session.monitor_data`
        (``{int: [bytes, ...]}``), so the live web interface and reopened
        result databases can be handled uniformly. Older databases without a
        monitor_data table yield an empty mapping.
        """
        monitor_data = collections.defaultdict(list)
        if not self._has_monitor_data_table():
            return dict(monitor_data)

        rows = self._db_cursor.execute("SELECT test_case_index, data FROM monitor_data ORDER BY rowid")
        for row in rows:
            monitor_data[row[0]].append(_blob_to_bytes(row[1]))
        return dict(monitor_data)

    @property
    def monitor_data(self):
        """Alias for :attr:`monitor_data_map`, mirroring :attr:`failure_map`."""
        return self.monitor_data_map
