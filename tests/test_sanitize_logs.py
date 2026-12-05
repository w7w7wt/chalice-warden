import importlib.util
from pathlib import Path
from types import ModuleType


def _load_script() -> ModuleType:
    path = Path(__file__).parent.parent / "scripts" / "sanitize_logs.py"
    spec = importlib.util.spec_from_file_location("sanitize_logs", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sanitize_logs = _load_script()


def test_emails_are_replaced_consistently() -> None:
    sanitizer = sanitize_logs.Sanitizer([])
    line = "GET /reset?email=Jane.Doe%40gmail.com then jane.doe@gmail.com and johnDoe@mail.co.uk"
    assert sanitizer.line(line) == (
        "GET /reset?email=user1%40example.com then user1@example.com and user2@example.com"
    )


def test_public_ips_are_replaced_consistently_and_private_ips_kept() -> None:
    sanitizer = sanitize_logs.Sanitizer([])
    first = sanitizer.line("8.8.8.8 - - and 172.18.0.3 and 8.8.8.8 again")
    assert first == "203.0.113.1 - - and 172.18.0.3 and 203.0.113.1 again"
    assert sanitizer.line("1.1.1.1 then 8.8.8.8") == "203.0.113.2 then 203.0.113.1"


def test_timestamps_are_not_mistaken_for_ipv6() -> None:
    sanitizer = sanitize_logs.Sanitizer([])
    line = "[06/Nov/2026:23:34:32 +0000] 2026/11/04 09:25:04"
    assert sanitizer.line(line) == line


def test_browser_versions_are_not_mistaken_for_ips() -> None:
    sanitizer = sanitize_logs.Sanitizer([])
    agent = "Chrome/147.0.0.0 Safari/537.36"
    assert sanitizer.line(agent) == agent
    assert sanitizer.line("http://8.8.8.8/x") == "http://203.0.113.1/x"


def test_public_ipv6_is_replaced() -> None:
    sanitizer = sanitize_logs.Sanitizer([])
    assert sanitizer.line("2606:4700:4700::1111 -") == "2001:db8::1 -"


def test_domain_and_subdomains_become_example_com() -> None:
    sanitizer = sanitize_logs.Sanitizer(["my-site.org"])
    line = '"https://www.My-Site.org/login" host: "my-site.org"'
    assert sanitizer.line(line) == '"https://www.example.com/login" host: "example.com"'


def test_long_tokens_are_redacted() -> None:
    sanitizer = sanitize_logs.Sanitizer([])
    token = "a" * 40
    assert sanitizer.line(f"GET /password/reset/{token} HTTP/1.1") == (
        "GET /password/reset/<redacted> HTTP/1.1"
    )
