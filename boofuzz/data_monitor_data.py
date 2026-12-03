import attr


@attr.s
class DataMonitorData:
    """Additional diagnostic data captured by a monitor for one test case.

    A monitor returns this kind of evidence through
    :meth:`boofuzz.monitors.BaseMonitor.retrieve_data` (for example a raw PCAP
    capture or a monitor log dump). The content is kept verbatim and is shown
    as-is on the crash/test-case details page.

    Attributes:
        test_case_index (int): Numeric index of the test case the data belongs to.
        monitor_name (str): Human-readable name of the monitor that produced it.
        data (bytes): Raw captured content.
        timestamp (str): Time at which the data was recorded, as stored in the
            result database.
    """

    test_case_index = attr.ib(default=None)
    monitor_name = attr.ib(default="")
    data = attr.ib(default=b"")
    timestamp = attr.ib(default=None)
