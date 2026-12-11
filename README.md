# HTTP Security Headers Analyzer

A Python CLI that compares one HTTP response with a browser-header baseline and explains the configuration decisions that still need manual review. The lab supplies an intentionally minimal response and a response with several hardening controls enabled.

## Install and run

Use Python 3.9 or newer. From the repository root, run the package directly. It has no third-party dependencies.

```sh
python3 -m headers_analyzer --file lab/baseline.headers --scheme http
python3 -m headers_analyzer --file lab/hardened.headers --scheme http --json
python3 -m headers_analyzer --file lab/https-example.headers --scheme https
python3 -m unittest discover -s tests -v
```

Use one authorized capture with the response status line (optional) and original header lines. Specify the transport with `--scheme`. The parser stops at the first blank line, so separate intermediate responses before analysis. The CLI exits with 0 when the assessment completes and 2 on input or transport errors. Read the individual check statuses to interpret the result.

For the controlled live exercise, run `python3 -m lab.server` in one terminal and use a second terminal for the following commands.

```sh
python3 -m headers_analyzer --url http://127.0.0.1:8765/baseline
python3 -m headers_analyzer --url http://127.0.0.1:8765/hardened
python3 -m headers_analyzer --url http://127.0.0.1:8765/redirect
```

Live mode accepts a single IPv4 loopback HTTP URL and issues one GET. It returns the first response, including 3xx statuses, without following redirects or reading the body. Use saved evidence for HTTPS. Stop the lab with Ctrl+C.

## Methodology and remediation

| Control | What the tool evaluates | Remediation to validate |
| --- | --- | --- |
| Content-Security-Policy | Presence of an enforcing header. Report-only is excluded. | Start with the resources the app needs, then verify that the enforced policy preserves intended behavior. |
| Framing policy | A narrow CSP `frame-ancestors` baseline, with X-Frame-Options as a fallback when no enforced directive is found. | Set an explicit embedding policy and validate intended frames in a browser. |
| HSTS | A single HTTPS header with one numeric `max-age` of at least one year. | Verify HTTPS coverage before committing to a long lifetime. Review subdomain readiness separately. |
| X-Content-Type-Options | Single `nosniff` value. | Set correct media types and add `nosniff`. |
| Referrer-Policy | Single value from a privacy-oriented baseline. | Select a policy based on what cross-origin destinations need to receive. |
| Permissions-Policy | Presence of a nonempty value. | Review camera, microphone, geolocation and other feature allowances for the app and embedded content. |

`headers_analyzer/policy.py` holds the parsing and rules. `headers_analyzer/__main__.py` handles capture or connection input and serialization. `lab/server.py` serves the controlled responses.

## Evidence and limitations

See [Local verification](evidence/verification.md) and the captured CLI output for the [baseline](evidence/baseline.json), [hardened response](evidence/hardened.json) and [HTTPS fixture](evidence/https-example.json).

The hardening rules apply to the sampled response and its intended browser context. CSP and feature policy require application-specific interpretation. The parser does not implement browser policy grammar, and a restrictive match does not establish how every browser enforces the full policy. A missing header on an HTML response warrants context review before assigning severity. Repeat collection across representative routes, error responses, and delivery paths when assessing a deployment.

## Interview preparation

- Trace a response from acquisition through case-insensitive grouping, rule evaluation and JSON output. Explain why duplicates are preserved.
- Explain why HSTS on HTTP is marked inapplicable and why report-only CSP does not enforce framing restrictions.
- Compare the baseline and hardened lab routes. Describe the evidence you would collect in a real browser and how that would affect severity.

## Provenance

AI-assisted implementation, documentation, and local test execution for Peter Olaitan's portfolio. Peter's independent reproduction and review are pending.

## References

- [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)
- [MDN on HSTS](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security)
- [MDN on CSP frame-ancestors](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/frame-ancestors)

## Upgrade verification

The upgrade keeps the original JSON shape and adds a self-contained, escaped HTML view. CSP reporting distinguishes report-only evidence from an enforcing policy and calls out broad script settings for review. Browser enforcement still requires browser evidence.

```sh
python3 -m headers_analyzer --file lab/hardened.headers --scheme http --format html > header-review.html
```

```mermaid
flowchart LR
    A[Saved response or loopback GET] --> B[Case-insensitive header parser] --> C[Policy checks] --> D[Text JSON or HTML report]
```

[Current test transcript](evidence/test-run.txt)
