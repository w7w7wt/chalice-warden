"""Parses incoming nginx log lines in slice format."""

import re
from datetime import datetime

from chalice_warden.models import AccessEvent

ACCESS_LINE_REGEX = re.compile(
    r"""(?x)
    ^
    (?P<ip>\S+)\s+                                             # requester's IP address
    \S+\s+                                                     # placeholder (-)
    (?P<reuser>\S+)\s+                                         # HTTP username
    \[(?P<timestamp>[^\]]+)\]\s+                               # [06/Nov/2026:23:36:05 +0000]
    "(?P<request>
        (?P<method>[A-Z]+)\ (?P<path>\S+)\ (?P<protocol>HTTP/\d(?:\.\d)?)   # request
        | [^"]* # else keep unchanged
    )"\s+
    (?P<status>\d{3})\s+                                       # HTTP status code
    (?P<bytesize>\d+)                                          # size in bytes
    (?:\s+"(?P<referrer>[^"]*)")?                              # referrer URL
    (?:\s+"(?P<agent>[^"]*)")?                                 # user agent
    $
    """
)


def convert_empty(field: str | None) -> str | None:
    """Converts an empty field/placeholder (-) to None."""
    if field == "-" or field is None:
        return None
    return field


def parse_line(line: str) -> AccessEvent | None:
    """Parse an access log line into an AccessEvent; else return None."""

    line = line.rstrip("\r\n")

    match = ACCESS_LINE_REGEX.match(line)
    if match is None:
        return None

    try:
        tstamp = datetime.strptime(match["timestamp"], "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None

    return AccessEvent(
        ip=match["ip"],
        reuser=convert_empty(match["reuser"]),
        timestamp=tstamp,
        request=match["request"],
        method=match["method"],
        path=match["path"],
        protocol=match["protocol"],
        status=int(match["status"]),
        bytesize=int(match["bytesize"]),
        referrer=convert_empty(match["referrer"]),
        agent=convert_empty(match["agent"]),
    )
