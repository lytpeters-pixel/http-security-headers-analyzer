import argparse
from dataclasses import asdict
from http.client import HTTPConnection, HTTPException
import json
from pathlib import Path
from urllib.parse import urlsplit

from .policy import analyze, read_capture

CAPTURE_LIMIT = 262_144


def fetch_local(url):
    if any(ord(char) <= 32 or ord(char) == 127 for char in url):
        raise ValueError("encode whitespace and control characters in the URL")
    parsed = urlsplit(url)
    port = parsed.port
    if (
        parsed.scheme != "http" or parsed.hostname != "127.0.0.1"
        or parsed.username is not None or parsed.query or parsed.fragment
        or not 1 <= (80 if port is None else port) <= 65_535
    ):
        raise ValueError("use http://127.0.0.1 with an optional port and path")
    path = parsed.path or "/"
    if path.startswith("//"):
        raise ValueError("use an origin-relative path")
    connection = HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        connection.request("GET", path, headers={"Accept": "text/html", "Connection": "close"})
        with connection.getresponse() as response:
            return response.status, response.getheaders()
    finally:
        connection.close()


def load_capture(path):
    with path.open("rb") as capture:
        data = capture.read(CAPTURE_LIMIT + 1)
    if len(data) > CAPTURE_LIMIT:
        raise ValueError("capture exceeds 256 KiB")
    return read_capture(data.decode("iso-8859-1"))


def main(argv=None):
    parser = argparse.ArgumentParser(description="Evaluate browser security response headers.")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--file", type=Path, help="one saved response header section")
    source.add_argument("--url", help="one authorized HTTP URL on 127.0.0.1")
    parser.add_argument("--scheme", choices=["http", "https"], help="transport for a saved response")
    parser.add_argument("--json", action="store_true", help="emit structured JSON")
    args = parser.parse_args(argv)
    if (args.file and not args.scheme) or (args.url and args.scheme):
        parser.error("provide --scheme for --file only")
    try:
        if args.url:
            status, fields = fetch_local(args.url)
        else:
            status, fields = None, load_capture(args.file)
    except (OSError, ValueError, HTTPException) as exc:
        parser.exit(2, f"Error: {exc}\n")
    checks = analyze(fields, args.scheme == "https")
    if args.json:
        print(json.dumps({"source": "loopback" if args.url else "capture", "http_status": status,
                          "checks": [asdict(check) for check in checks]}, indent=2))
    else:
        if status is not None:
            print(f"HTTP {status}")
        for check in checks:
            print(f"{check.status.upper():14} {check.name}: {check.observation}")
            if check.recommendation:
                print(f"{'':16}{check.recommendation}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
