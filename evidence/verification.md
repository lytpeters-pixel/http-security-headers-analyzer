# Local verification

AI-assisted run on December 9, 2026 with Python 3.9.6 on macOS. Peter Olaitan's independent reproduction is pending.

`python3 -m unittest discover -s tests -v` completed with 9 passing tests when loopback socket access was available. The earlier sandboxed run passed 8 tests and skipped the loopback integration test because socket binding was denied. The loopback run observed HTTP 200 for both lab responses and 302 for the redirect. The analyzer did not request the redirect destination.

| Offline capture | Pass | Review | Missing | Inapplicable |
| --- | ---: | ---: | ---: | ---: |
| Baseline HTTP | 0 | 0 | 5 | 1 |
| Hardened HTTP | 3 | 2 | 0 | 1 |
| Synthetic HTTPS header capture | 1 | 0 | 5 | 0 |

The HTTPS capture exercises the HSTS rule without performing a TLS handshake.
