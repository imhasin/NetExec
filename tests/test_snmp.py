"""Unit tests for the SNMP protocol module (nxc/protocols/snmp.py) and its helpers.

These cover the pure, offline-testable pieces: credential builders, the USM
response state machine, secret triage, OID labelling, and - most importantly -
the walk's hardening guards (subtree containment, non-increasing-OID loop guard,
end-of-MIB handling and the row-count cap) against hostile/buggy agents.
"""
import asyncio
from importlib.util import module_from_spec, spec_from_file_location
from os.path import dirname, join

import pytest


@pytest.fixture(scope="module")
def snmp_module():
    path = join(dirname(dirname(__file__)), "nxc", "protocols", "snmp.py")
    spec = spec_from_file_location("protocol", path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def secrets_module():
    path = join(dirname(dirname(__file__)), "nxc", "protocols", "snmp", "snmp_secrets.py")
    spec = spec_from_file_location("snmp_secrets", path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --- credential builders --------------------------------------------------


def test_build_community_version_mapping(snmp_module):
    v1 = snmp_module.build_community("public", "1")
    v2c = snmp_module.build_community("public", "2c")
    assert str(v1.communityName) == "public"
    assert v1.message_processing_model == 0   # SNMPv1
    assert v2c.message_processing_model == 1  # SNMPv2c


def test_build_usm_security_levels(snmp_module):
    noauth = snmp_module.build_usm("bob")
    assert noauth.securityName == "bob"
    assert noauth.authentication_protocol == snmp_module.usmNoAuthProtocol
    assert noauth.privacy_protocol == snmp_module.usmNoPrivProtocol

    authnopriv = snmp_module.build_usm("bob", "authpass123", auth_proto="SHA")
    assert authnopriv.authentication_protocol == snmp_module.usmHMACSHAAuthProtocol
    assert authnopriv.privacy_protocol == snmp_module.usmNoPrivProtocol

    authpriv = snmp_module.build_usm("bob", "authpass123", "privpass123", "SHA", "AES")
    assert authpriv.privacy_protocol == snmp_module.usmAesCfb128Protocol


def test_build_usm_unknown_protocols_fall_back(snmp_module):
    # Unknown protocol names must not raise; they fall back to SHA/AES.
    usm = snmp_module.build_usm("bob", "authpass123", "privpass123", "BOGUS", "ALSO-BOGUS")
    assert usm.authentication_protocol == snmp_module.usmHMACSHAAuthProtocol
    assert usm.privacy_protocol == snmp_module.usmAesCfb128Protocol


# --- USM response classifier ----------------------------------------------


@pytest.mark.parametrize(
    ("err", "val", "expected"),
    [
        (None, "something", "success"),
        (None, None, "empty_response"),
        ("Unknown USM user", None, "unknown_user"),
        ("wrongDigest", None, "wrong_auth"),
        ("WrongDigest at SNMP engine", None, "wrong_auth"),
        ("unsupportedSecurityLevel", None, "unsupported_seclevel"),
        ("authorizationError", None, "need_more_security"),
        ("Request timed out", None, "timeout"),
        ("Ciphering services not available", None, "no_priv_crypto"),
        ("some other failure", None, "other:some other failure"),
    ],
)
def test_classify_usm(snmp_module, err, val, expected):
    assert snmp_module.classify_usm(err, val) == expected


# --- secret triage ---------------------------------------------------------


def test_scan_value_detects_credential_assignment(secrets_module):
    matches = secrets_module.scan_value("host password=Sup3rS3cret!")
    assert any(m.rule == "cred-assignment" for m in matches)
    # the full secret is never echoed back
    assert all("Sup3rS3cret!" not in m.masked for m in matches)


def test_scan_value_detects_private_key_and_aws(secrets_module):
    assert any(m.rule == "private-key" for m in secrets_module.scan_value("-----BEGIN RSA PRIVATE KEY-----"))
    assert any(m.rule == "aws-access-key" for m in secrets_module.scan_value("AKIAIOSFODNN7EXAMPLE"))


def test_scan_value_detects_snmp_community(secrets_module):
    assert any(m.rule == "snmp-community" for m in secrets_module.scan_value("rwcommunity s3cr3tCommunity 10.0.0.0/8"))


def test_scan_value_ignores_placeholders(secrets_module):
    # A placeholder value should not be reported as a real secret.
    assert secrets_module.scan_value("password=changeme") == []
    assert secrets_module.scan_value("password: none") == []


def test_scan_value_handles_empty_and_non_string(secrets_module):
    assert secrets_module.scan_value("") == []
    assert secrets_module.scan_value(None) == []
    assert secrets_module.scan_value(12345) == []


def test_scan_value_length_capped(secrets_module):
    # A huge value must not blow up: it is truncated before scanning. A secret
    # placed past the cap is simply not scanned (bounded work), one before it is.
    big = ("A" * (secrets_module.MAX_SCAN_LEN + 10000)) + " password=LateSecret9"
    # should return quickly and not raise
    assert secrets_module.scan_value(big) == []
    small = "password=EarlySecret9 " + ("A" * (secrets_module.MAX_SCAN_LEN + 10000))
    assert any(m.rule == "cred-assignment" for m in secrets_module.scan_value(small))


# --- OID labelling ---------------------------------------------------------


def test_oid_label_longest_prefix(secrets_module):
    assert secrets_module.oid_label("1.3.6.1.2.1.1.5.0") == "sysName"
    assert secrets_module.oid_label("1.3.6.1.4.1.8072.1.3.2.1.2.1") == "NET-SNMP-EXTEND"
    assert secrets_module.oid_label("9.9.9.9") == ""


def test_oid_is_sensitive(secrets_module):
    assert secrets_module.oid_is_sensitive("1.3.6.1.4.1.8072.1.3.2.3.1.1.5")  # EXTEND output
    assert secrets_module.oid_is_sensitive("1.3.6.1.4.1.77.1.2.25.1.1.0")     # lanmgr users
    assert not secrets_module.oid_is_sensitive("1.3.6.1.2.1.1.1.0")           # sysDescr


# --- walk hardening (hostile/buggy agent) ----------------------------------


class _FakeOID:
    def __init__(self, text):
        self.text = text

    def __str__(self):
        return self.text


class _FakeVal:
    def __init__(self, text):
        self.text = text

    def prettyPrint(self):
        return self.text


class EndOfMibView:
    """Named to match the real pysnmp end-of-MIB marker the walk guard checks for."""


def _patch_transport(snmp_module, monkeypatch, rounds):
    """Patch the low-level pysnmp surface so _walk runs against scripted rounds.

    `rounds` is a list of var_bind lists; each call to next_cmd/bulk_cmd pops one.
    """
    monkeypatch.setattr(snmp_module, "SnmpEngine", lambda: object())
    monkeypatch.setattr(snmp_module, "ContextData", lambda: object())
    monkeypatch.setattr(snmp_module, "ObjectIdentity", lambda oid: oid)
    monkeypatch.setattr(snmp_module, "ObjectType", lambda oid: oid)

    class _FakeTransport:
        @staticmethod
        async def create(*_a, **_k):
            return object()

    monkeypatch.setattr(snmp_module, "UdpTransportTarget", _FakeTransport)

    state = {"i": 0}

    async def fake_next(*_a, **_k):
        await asyncio.sleep(0)
        i = state["i"]
        state["i"] += 1
        if i < len(rounds):
            return None, 0, 0, rounds[i]
        return None, 0, 0, []

    monkeypatch.setattr(snmp_module, "next_cmd", fake_next)
    monkeypatch.setattr(snmp_module, "bulk_cmd", lambda *a, **k: fake_next(*a, **k))


def test_walk_stops_outside_subtree(snmp_module, monkeypatch):
    rounds = [
        [(_FakeOID("1.3.6.1.2.1.1.1.0"), _FakeVal("in"))],
        [(_FakeOID("1.3.6.1.2.1.2.1.0"), _FakeVal("out"))],  # left the 1.3.6.1.2.1.1 subtree
    ]
    _patch_transport(snmp_module, monkeypatch, rounds)
    rows, err = asyncio.run(snmp_module._walk("h", 161, object(), "1.3.6.1.2.1.1", 1, 0, 5000, False))
    assert err is None
    assert [o for o, _ in rows] == ["1.3.6.1.2.1.1.1.0"]


def test_walk_stops_on_non_increasing_oid(snmp_module, monkeypatch):
    # A buggy/hostile agent repeating the same OID must not loop forever.
    rounds = [
        [(_FakeOID("1.3.6.1.2.1.1.1.0"), _FakeVal("a"))],
        [(_FakeOID("1.3.6.1.2.1.1.1.0"), _FakeVal("a-again"))],  # not strictly increasing
    ]
    _patch_transport(snmp_module, monkeypatch, rounds)
    rows, err = asyncio.run(snmp_module._walk("h", 161, object(), "1.3.6.1.2.1.1", 1, 0, 5000, False))
    assert err is None
    assert len(rows) == 1


def test_walk_stops_on_end_of_mib(snmp_module, monkeypatch):
    rounds = [
        [(_FakeOID("1.3.6.1.2.1.1.1.0"), _FakeVal("a"))],
        [(_FakeOID("1.3.6.1.2.1.1.2.0"), EndOfMibView())],
    ]
    _patch_transport(snmp_module, monkeypatch, rounds)
    rows, err = asyncio.run(snmp_module._walk("h", 161, object(), "1.3.6.1.2.1.1", 1, 0, 5000, False))
    assert err is None
    assert len(rows) == 1


def test_walk_respects_max_rows(snmp_module, monkeypatch):
    # Each round returns one strictly-increasing in-subtree row; cap at 3.
    rounds = [[(_FakeOID(f"1.3.6.1.2.1.1.1.{i}"), _FakeVal(str(i)))] for i in range(100)]
    _patch_transport(snmp_module, monkeypatch, rounds)
    rows, err = asyncio.run(snmp_module._walk("h", 161, object(), "1.3.6.1.2.1.1", 1, 0, 3, False))
    assert err is None
    assert len(rows) == 3
