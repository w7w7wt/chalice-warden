"""Classes for access, error, etc. logs"""

from dataclasses import dataclass
from datetime import datetime


## event slices
@dataclass(frozen=True, slots=True)
class AccessEvent:
    ip: str  # visitor ip address
    reuser: str | None  # http auth username; typically None
    timestamp: datetime  #  request time
    request: str  # raw request
    method: str | None  # http method
    path: str | None  # url path
    protocol: str | None  # request protocol
    status: int  # http status codes
    bytesize: int  # response size
    referrer: str | None  # where the user came from
    agent: str | None  # browser (or tool)
