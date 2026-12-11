"""Evaluate a small, explicit browser-header baseline."""

from collections import defaultdict
from dataclasses import dataclass
import re
from typing import Iterable

HEADER_NAME = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+\Z")
REFERRER_POLICIES = {
    "no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin",
}
HSTS_MAX_AGE = 31_536_000


@dataclass(frozen=True)
class Check:
    name: str
    status: str
    observation: str
    recommendation: str = ""


def read_capture(text: str):
    """Accept a single header section with optional HTTP status line."""

    fields = []
    lines = text.split("\n")
    if lines and re.fullmatch(r"HTTP/\d(?:\.\d)? [1-5][0-9]{2}(?: [^\r\n]*)?\r?", lines[0]):
        lines = lines[1:]
    for line in lines:
        line = line.removesuffix("\r")
        if not line:
            break
        name, separator, value = line.partition(":")
        if not separator or not HEADER_NAME.fullmatch(name):
            raise ValueError("capture contains an invalid header line")
        if any((ord(char) < 32 and char != "\t") or ord(char) == 127 for char in value):
            raise ValueError("capture contains an invalid header value")
        fields.append((name, value.strip(" \t")))
    return fields


def check_value(name, values, accepted, remediation):
    if not values:
        return Check(name, "missing", "Header absent.", remediation)
    if len(values) == 1 and values[0].lower() in accepted:
        return Check(name, "pass", "Value meets the baseline.")
    return Check(name, "review", "Value or multiplicity needs review.", remediation)


def check_hsts(values, https):
    name = "Strict-Transport-Security"
    remediation = "Set an appropriate max-age on HTTPS after validating HTTPS across the deployment."
    if not https:
        return Check(name, "not_applicable", "HSTS is evaluated on HTTPS responses.")
    if not values:
        return Check(name, "missing", "Header absent.", remediation)
    if len(values) == 1:
        ages = []
        for part in values[0].split(";"):
            key, separator, value = part.strip().partition("=")
            if key.strip().lower() == "max-age":
                ages.append(value.strip() if separator else "")
        if len(ages) == 1 and re.fullmatch(r"[0-9]{1,18}", ages[0]):
            if int(ages[0]) >= HSTS_MAX_AGE:
                return Check(name, "pass", "max-age meets this project's one-year baseline.")
    return Check(name, "review", "max-age or header multiplicity needs review.", remediation)


def frame_ancestors(policies):
    for field in policies:
        for policy in field.split(","):
            for directive in policy.split(";"):
                tokens = directive.lower().split()
                if tokens and tokens[0] == "frame-ancestors":
                    yield tokens[1:]
                    break


def check_framing(policies, legacy_values):
    name = "Framing policy"
    remediation = "Set CSP frame-ancestors to the approved embedding policy."
    ancestors = list(frame_ancestors(policies))
    if ancestors:
        if ["'none'"] in ancestors or ["'self'"] in ancestors:
            return Check(name, "pass", "Found an enforced restrictive frame-ancestors directive.")
        return Check(name, "review", "Validate the allowed frame ancestors.", remediation)
    return check_value(name, legacy_values, {"deny", "sameorigin"}, remediation)


def check_presence(name, values, remediation):
    if not any(values):
        return Check(name, "missing", "No nonempty header value observed.", remediation)
    return Check(name, "review", "Header observed. Review its policy for this application.", remediation)


def check_csp(values, report_only):
    name = "Content-Security-Policy"
    remedy = "Deploy an enforcing policy and verify required script and resource sources."
    if not any(values):
        observation = "Only report-only policy observed." if any(report_only) else "No nonempty header value observed."
        return Check(name, "missing", observation, remedy)
    executable_directives = {"script-src", "script-src-elem", "script-src-attr", "default-src"}
    relevant = []
    for field in values:
        for policy in field.split(","):
            for directive in policy.split(";"):
                tokens = directive.lower().split()
                if tokens and tokens[0] in executable_directives:
                    relevant.extend(tokens[1:])
    if "'unsafe-eval'" in relevant or "'unsafe-inline'" in relevant or "*" in relevant:
        return Check(name, "review", "A broad script source or execution keyword needs context review.", remedy)
    return Check(name, "review", "Header observed. Review its policy for this application.", remedy)


def analyze(fields: Iterable, https: bool):
    values = defaultdict(list)
    for name, value in fields:
        values[name.lower()].append(value.strip())

    csp = values["content-security-policy"]
    return [
        check_csp(csp, values["content-security-policy-report-only"]),
        check_framing(csp, values["x-frame-options"]),
        check_hsts(values["strict-transport-security"], https),
        check_value("X-Content-Type-Options", values["x-content-type-options"], {"nosniff"},
                    "Send nosniff and verify MIME types."),
        check_value("Referrer-Policy", values["referrer-policy"], REFERRER_POLICIES,
                    "Choose a referrer policy that minimizes cross-origin URL disclosure."),
        check_presence("Permissions-Policy", values["permissions-policy"],
                       "Review which browser features this page and its frames require."),
    ]
