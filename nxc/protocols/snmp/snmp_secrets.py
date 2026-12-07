"""Self-contained secret triage and OID labelling for the SNMP protocol.

Deliberately dependency-free (no scansecret-core / external rule packs): a small,
high-precision set of linear-time regexes run over individual SNMP values so that
credentials, keys and tokens exposed over SNMP (classic community-string config
dumps, NET-SNMP EXTEND command output, printer/IoT config blobs) get surfaced
during a walk/enumeration.

Every pattern is written to be ReDoS-safe: no nested/overlapping unbounded
quantifiers, bounded repetition where user/agent-controlled input is matched, and
the scanned text is hard-capped in length before any regex runs, so a hostile
agent returning a huge or pathological OCTET STRING can't exhaust CPU or memory.
"""
import re

# Hard cap on how much text from a single SNMP value is ever scanned. SNMP values
# are small by nature; anything past this is almost certainly a binary blob or a
# hostile/oversized payload, and scanning it would only add cost.
MAX_SCAN_LEN = 8192


class SecretMatch:
    __slots__ = ("masked", "name", "rule", "severity")

    def __init__(self, name, severity, masked, rule):
        self.name = name
        self.severity = severity
        self.masked = masked
        self.rule = rule


def _mask(value):
    """Mask a secret for display: keep at most the first and last 2 chars.

    Never echoes a full secret into logs/DB; a short value is fully masked.
    """
    value = value.strip()
    if len(value) <= 6:
        return "*" * len(value)
    return f"{value[:2]}{'*' * (len(value) - 4)}{value[-2:]}"


# (rule_id, human name, severity, compiled pattern, group index of the secret).
# Patterns are anchored on a keyword or a fixed, unambiguous prefix so precision
# stays high; the captured secret group uses a bounded length to stay linear.
_RULES = [
    (
        "private-key",
        "Private key material",
        "high",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
        0,
    ),
    (
        "aws-access-key",
        "AWS access key ID",
        "high",
        re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
        0,
    ),
    (
        "cred-assignment",
        "Credential assignment",
        "high",
        # keyword = / : value, value bounded to 3..80 non-space chars
        re.compile(
            r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|apikey|auth[_-]?token|access[_-]?token|private[_-]?key)\b\s*[:=]\s*(\S{3,80})"
        ),
        1,
    ),
    (
        "snmp-community",
        "SNMP community string in config",
        "high",
        re.compile(r"(?i)\b(?:rocommunity|rwcommunity|community)\b\s+(\S{1,64})"),
        1,
    ),
    (
        "connection-string",
        "Connection string with credentials",
        "high",
        # scheme://user:pass@host  -- password group bounded
        re.compile(r"(?i)[a-z][a-z0-9+.\-]{1,20}://[^\s:/@]{1,64}:([^\s:/@]{1,64})@"),
        1,
    ),
]

# Values that commonly match cred-assignment but are not secrets (placeholders).
_PLACEHOLDERS = frozenset({
    "password", "passwd", "none", "null", "changeme", "example", "xxxxxx",
    "x", "<password>", "yourpassword", "redacted", "******",
})


def scan_value(text):
    """Scan one textual SNMP value and return a list of SecretMatch.

    Never raises: any value that can't be treated as text yields no matches.
    """
    if not text:
        return []
    try:
        text = str(text)
    except Exception:
        return []

    # Length-cap before any regex runs (ReDoS / resource-exhaustion guard).
    if len(text) > MAX_SCAN_LEN:
        text = text[:MAX_SCAN_LEN]

    matches = []
    for rule_id, name, severity, pattern, group in _RULES:
        m = pattern.search(text)
        if not m:
            continue
        secret = m.group(group)
        if group != 0 and secret.strip().lower() in _PLACEHOLDERS:
            continue
        matches.append(SecretMatch(name, severity, _mask(secret), rule_id))
    return matches


# --------------------------------------------------------------------------- #
# Well-known OID labelling / sensitivity triage (display + finding context).
# --------------------------------------------------------------------------- #

# Prefix -> (short label, is_sensitive). Longest-prefix match wins.
_OID_LABELS = [
    ("1.3.6.1.2.1.1.1", ("sysDescr", False)),
    ("1.3.6.1.2.1.1.3", ("sysUpTime", False)),
    ("1.3.6.1.2.1.1.4", ("sysContact", False)),
    ("1.3.6.1.2.1.1.5", ("sysName", False)),
    ("1.3.6.1.2.1.1.6", ("sysLocation", False)),
    ("1.3.6.1.2.1.2.2.1.2", ("ifDescr", False)),
    ("1.3.6.1.2.1.2.2.1.6", ("ifPhysAddress", False)),
    ("1.3.6.1.2.1.4.20.1", ("ipAddrTable", False)),
    ("1.3.6.1.2.1.4.22.1", ("ipNetToMedia (ARP)", False)),
    ("1.3.6.1.2.1.25.4.2.1", ("hrSWRun (process)", False)),
    ("1.3.6.1.2.1.25.6.3.1", ("hrSWInstalled", False)),
    ("1.3.6.1.4.1.77.1.2.25", ("lanmgr users", True)),
    ("1.3.6.1.4.1.8072.1.3.2", ("NET-SNMP-EXTEND", True)),
    ("1.3.6.1.4.1.2021.8.1", ("UCD exec", True)),
]


def oid_label(oid):
    """Best-effort short label for a numeric OID, or '' if unknown. Never raises."""
    oid = str(oid).lstrip(".")
    best = ""
    best_len = -1
    for prefix, (label, _sensitive) in _OID_LABELS:
        if (oid == prefix or oid.startswith(prefix + ".")) and len(prefix) > best_len:
            best = label
            best_len = len(prefix)
    return best


def oid_is_sensitive(oid):
    """True when the OID subtree is known to expose exec/RCE or account data."""
    oid = str(oid).lstrip(".")
    return any(
        (oid == prefix or oid.startswith(prefix + ".")) and sensitive
        for prefix, (_label, sensitive) in _OID_LABELS
    )
