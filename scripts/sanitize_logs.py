"""
GENERATED:

Sanitizes logs so they're safe for committing

* Public IPv4 addresses become documentation addresses (RFC 5737:
  192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). Private ones (172.18.x.x,
  192.168.x.x, ...) are kept, since they are internal and useful for testing.
* Public IPv6 addresses become 2001:db8::N (RFC 3849).
* The same real address always gets the same fake one, across every input
  file, so per-IP patterns (brute force, scanning) survive sanitizing.
* Each --domain becomes example.com (subdomains are kept: www.example.com).
* Long token-like strings (32+ letters, digits, - or _) become <redacted>.

Always read the output before committing it. This catches the common cases,
not every possible piece of personal data.

Example Usage:
    uv run python scripts/sanitize_logs.py --domain cryomancer-compendium.com --last 200 \\
    -o tests/fixtures ~/logdata/access.log ~/logdata/error.log
"""

import argparse
import ipaddress
import re
from collections import deque
from collections.abc import Iterator
from pathlib import Path

## REGEXES (regices?)
IPV4REGEX = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
IPV6REGEX = re.compile(r"(?<![0-9A-Fa-f:])[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:]*")
KEYREGEX = re.compile(r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{32,}(?![A-Za-z0-9_-])")
EMAILREGEX = re.compile(
    r"(?<![A-Za-z0-9._+-])"  # NOT in the middle of a word
    r"([A-Za-z0-9._+-]+)"  # Name portion (jane.doe or johnDoe)
    r"(@|%40)"  # url after the @
    r"([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})"  # Domain name
)
# "Chrome/147.0.0.0" is a version number, since domains addresses are prefixed with //.
VERSIONREGEX = re.compile(r"[A-Za-z][\w.-]*/$")

DOCNETWORKS = ("203.0.113", "198.51.100", "192.0.2")


def _fake_ipv4_pool() -> Iterator[str]:
    for prefix in DOCNETWORKS:
        for host in range(1, 255):
            yield f"{prefix}.{host}"  ## "yield" to save local state


class Sanitizer:
    """Replaces personal data in log lines, with a consistent mapping."""

    def __init__(self, domains: list[str]) -> None:
        self._v4_pool = _fake_ipv4_pool()
        self._v4_map: dict[str, str] = {}
        self._v6_map: dict[str, str] = {}
        self._email_map: dict[str, str] = {}
        self._domain_res = [
            re.compile(re.escape(domain), re.IGNORECASE)
            for domain in sorted(domains, key=len, reverse=True)
        ]

    ## IPV4
    def _replace_v4(self, match: re.Match[str]) -> str:  ## matches the IPv4 regex
        text = match.group(0)
        if VERSIONREGEX.search(match.string[: match.start()]):
            return text
        try:
            address = ipaddress.IPv4Address(text)
        except ValueError:
            return text
        if not address.is_global:
            return text
        if text not in self._v4_map:
            try:
                self._v4_map[text] = next(self._v4_pool)
            except StopIteration:
                raise SystemExit("Over 762 unique public addresses; use the --last flag") from None
        return self._v4_map[text]

    ## IPV6
    def _replace_v6(self, match: re.Match[str]) -> str:
        text = match.group(0)
        try:
            address = ipaddress.IPv6Address(text)
        except ValueError:
            return text
        if not address.is_global:
            return text
        if text not in self._v6_map:
            self._v6_map[text] = f"2001:db8::{len(self._v6_map) + 1:x}"
        return self._v6_map[text]

    ## EMAIL
    def _replace_email(self, match: re.Match[str]) -> str:
        address = f"{match.group(1)}@{match.group(3)}".lower()
        if address not in self._email_map:
            self._email_map[address] = f"user{len(self._email_map) + 1}"
        return f"{self._email_map[address]}{match.group(2)}example.com"

    def line(self, text: str) -> str:
        text = EMAILREGEX.sub(self._replace_email, text)
        text = IPV6REGEX.sub(self._replace_v6, text)
        text = IPV4REGEX.sub(self._replace_v4, text)
        for domain_re in self._domain_res:
            text = domain_re.sub("example.com", text)
        return KEYREGEX.sub("<redacted>", text)


def read_lines(path: Path, last: int | None) -> list[str]:
    with path.open(encoding="utf-8", errors="replace") as handle:
        if last is None:
            return handle.readlines()
        return list(deque(handle, maxlen=last))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("files", nargs="+", type=Path, help="log files to sanitize")
    parser.add_argument("-o", "--output-dir", type=Path, required=True, help="write directory")
    parser.add_argument(
        "--domain",
        action="append",
        default=[],
        help="domain to sanitize",
    )
    parser.add_argument("--last", type=int, help="only keep the last n lines of each file")
    args = parser.parse_args()

    sanitizer = Sanitizer(args.domain)
    args.output_dir.mkdir(parents=True, exist_ok=True)

    for source in args.files:
        lines = read_lines(source, args.last)
        target = args.output_dir / source.name
        if target.resolve() == source.resolve():
            raise SystemExit(f"Refused overwrite of the input file: {source}")
        target.write_text("".join(sanitizer.line(line) for line in lines), encoding="utf-8")
        print(f"{source} -> {target} ({len(lines)} lines)")


if __name__ == "__main__":
    main()
