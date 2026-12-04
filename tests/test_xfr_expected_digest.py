# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

"""Tests for ZONEMD expected-digest verification in zone transfers."""

import asyncio
import inspect
import threading
import time

import pytest

import dns.asyncbackend
import dns.asyncquery
import dns.message
import dns.name
import dns.query
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rdtypes.ANY.ZONEMD
import dns.versioned
import dns.zone
import dns.xfr
import dns.zonetypes

from tests.test_xfr import (
    UDPXFRNanoNameserver,
    XFRNanoNameserver,
    _nanonameserver_available,
)


BASE = """@ 3600 IN SOA foo bar 1 2 3 4 5
@ 3600 IN NS ns1
@ 3600 IN NS ns2
bar.foo 300 IN MX 0 blaz.foo
ns1 3600 IN A 10.0.0.1
ns2 3600 IN A 10.0.0.2
"""

AXFR = """id 1
opcode QUERY
rcode NOERROR
flags AA
;QUESTION
example. IN AXFR
;ANSWER
@ 3600 IN SOA foo bar 1 2 3 4 5
@ 3600 IN NS ns1
@ 3600 IN NS ns2
bar.foo 300 IN MX 0 blaz.foo
ns1 3600 IN A 10.0.0.1
ns2 3600 IN A 10.0.0.2
@ 3600 IN SOA foo bar 1 2 3 4 5
"""

AXFR_TWO_PARTS_1 = """id 1
opcode QUERY
rcode NOERROR
flags AA
;QUESTION
example. IN AXFR
;ANSWER
@ 3600 IN SOA foo bar 1 2 3 4 5
@ 3600 IN NS ns1
@ 3600 IN NS ns2
"""

AXFR_TWO_PARTS_2 = """id 1
opcode QUERY
rcode NOERROR
flags AA
;ANSWER
bar.foo 300 IN MX 0 blaz.foo
ns1 3600 IN A 10.0.0.1
ns2 3600 IN A 10.0.0.2
@ 3600 IN SOA foo bar 1 2 3 4 5
"""

IXFR_DELTA = """id 1
opcode QUERY
rcode NOERROR
flags AA
;QUESTION
example. IN IXFR
;ANSWER
@ 3600 IN SOA foo bar 4 2 3 4 5
@ 3600 IN SOA foo bar 1 2 3 4 5
bar.foo 300 IN MX 0 blaz.foo
ns2 3600 IN A 10.0.0.2
@ 3600 IN SOA foo bar 2 2 3 4 5
ns2 3600 IN A 10.0.0.4
@ 3600 IN SOA foo bar 2 2 3 4 5
@ 3600 IN SOA foo bar 3 2 3 4 5
ns3 3600 IN A 10.0.0.3
@ 3600 IN SOA foo bar 3 2 3 4 5
@ 3600 IN NS ns2
@ 3600 IN SOA foo bar 4 2 3 4 5
@ 3600 IN SOA foo bar 4 2 3 4 5
"""

IXFR_EXPECTED = """@ 3600 IN SOA foo bar 4 2 3 4 5
@ 3600 IN NS ns1
ns1 3600 IN A 10.0.0.1
ns2 3600 IN A 10.0.0.4
ns3 3600 IN A 10.0.0.3
"""

IXFR_UP_TO_DATE_SERIAL_4 = """id 1
opcode QUERY
rcode NOERROR
flags AA
;QUESTION
example. IN IXFR
;ANSWER
@ 3600 IN SOA foo bar 4 2 3 4 5
"""

IXFR_AXFR_STYLE = """id 1
opcode QUERY
rcode NOERROR
flags AA
;QUESTION
example. IN IXFR
;ANSWER
@ 3600 IN SOA foo bar 1 2 3 4 5
@ 3600 IN NS ns1
@ 3600 IN NS ns2
bar.foo 300 IN MX 0 blaz.foo
ns1 3600 IN A 10.0.0.1
ns2 3600 IN A 10.0.0.2
@ 3600 IN SOA foo bar 1 2 3 4 5
"""

NEW_ZONE = """@ 3600 IN SOA foo bar 2 2 3 4 5
@ 3600 IN NS ns1
@ 3600 IN NS ns2
@ 3600 IN A 192.0.2.1
"""

NEW_AXFR = """id 1
opcode QUERY
rcode NOERROR
flags AA
;QUESTION
example. IN AXFR
;ANSWER
@ 3600 IN SOA foo bar 2 2 3 4 5
@ 3600 IN NS ns1
@ 3600 IN NS ns2
@ 3600 IN A 192.0.2.1
@ 3600 IN SOA foo bar 2 2 3 4 5
"""


def zone_from_text(text, factory=dns.versioned.Zone, **kw):
    return dns.zone.from_text(text, "example.", zone_factory=factory, **kw)


def digest_of(text, algorithm=dns.zonetypes.DigestHashAlgorithm.SHA384, **kw):
    zone = dns.zone.from_text(text, "example.", **kw)
    return zone, zone.compute_digest(algorithm)


def message(text, zone):
    return dns.message.from_text(
        text, origin=zone.origin, one_rr_per_rrset=True
    )


def bad_digest_like(digest, digest_bytes=None, serial=None):
    return dns.rdtypes.ANY.ZONEMD.ZONEMD(
        digest.rdclass,
        digest.rdtype,
        digest.serial if serial is None else serial,
        digest.scheme,
        digest.hash_algorithm,
        digest.digest if digest_bytes is None else digest_bytes,
    )


# ---------------------------------------------------------------------------
# Interface surface and argument validation
# ---------------------------------------------------------------------------


def test_three_interfaces_accept_expected_digest():
    assert "expected_digest" in inspect.signature(dns.xfr.Inbound.__init__).parameters
    assert "expected_digest" in inspect.signature(dns.query.inbound_xfr).parameters
    assert (
        "expected_digest"
        in inspect.signature(dns.asyncquery.inbound_xfr).parameters
    )


def test_none_digest_keeps_legacy_behavior_on_plain_zone():
    zone = dns.zone.Zone("example.")
    inbound = dns.xfr.Inbound(zone, dns.rdatatype.AXFR)
    assert inbound.expected_digest is None
    m = message(AXFR, dns.versioned.Zone("example."))
    with inbound:
        assert inbound.process_message(m) is True
    assert zone == dns.zone.from_text(BASE, "example.")


def test_inbound_validation_rejects_non_versioned_target():
    _, digest = digest_of(BASE)
    with pytest.raises(ValueError):
        dns.xfr.Inbound(dns.zone.Zone("example."), dns.rdatatype.AXFR,
                        expected_digest=digest)


def test_inbound_validation_rejects_non_zonemd_rdata():
    zone = dns.versioned.Zone("example.")
    a = dns.rdata.from_text("IN", "A", "1.2.3.4")
    with pytest.raises(ValueError):
        dns.xfr.Inbound(zone, dns.rdatatype.AXFR, expected_digest=a)


def test_inbound_validation_rejects_class_mismatch():
    zone = dns.versioned.Zone("example.")
    _, digest = digest_of(BASE)
    ch_digest = dns.rdata.from_text(
        "CH",
        "ZONEMD",
        f"{digest.serial} 1 1 {digest.digest.hex()}",
    )
    assert ch_digest.rdclass == dns.rdataclass.CH
    with pytest.raises(ValueError):
        dns.xfr.Inbound(zone, dns.rdatatype.AXFR, expected_digest=ch_digest)


def test_inbound_validation_bad_scheme_and_algorithm():
    zone = dns.versioned.Zone("example.")
    _, d = digest_of(BASE)
    scheme2 = dns.rdtypes.ANY.ZONEMD.ZONEMD(
        d.rdclass, d.rdtype, d.serial, 2, 1, d.digest
    )
    with pytest.raises(ValueError):
        dns.xfr.Inbound(zone, dns.rdatatype.AXFR, expected_digest=scheme2)
    alg3 = dns.rdtypes.ANY.ZONEMD.ZONEMD(
        d.rdclass, d.rdtype, d.serial, 1, 3, b"x" * 48
    )
    with pytest.raises(ValueError):
        dns.xfr.Inbound(zone, dns.rdatatype.AXFR, expected_digest=alg3)
    alg240 = dns.rdata.from_text(
        "IN", "ZONEMD", f"{d.serial} 1 240 abcd"
    )
    with pytest.raises(ValueError):
        dns.xfr.Inbound(zone, dns.rdatatype.AXFR, expected_digest=alg240)
    # Both supported algorithms are accepted.
    for alg in (
        dns.zonetypes.DigestHashAlgorithm.SHA384,
        dns.zonetypes.DigestHashAlgorithm.SHA512,
    ):
        _, digest = digest_of(BASE, algorithm=alg)
        dns.xfr.Inbound(zone, dns.rdatatype.AXFR, expected_digest=digest)


def test_query_entry_points_validate_before_network():
    _, d = digest_of(BASE)
    zone = dns.versioned.Zone("example.")
    with pytest.raises(ValueError):
        dns.query.inbound_xfr(
            "127.0.0.1", zone, port=1, expected_digest="not-a-zonemd"
        )
    plain = dns.zone.Zone("example.")
    with pytest.raises(ValueError):
        dns.query.inbound_xfr(
            "127.0.0.1", plain, port=1, expected_digest=d
        )

    async def run_async():
        with pytest.raises(ValueError):
            await dns.asyncquery.inbound_xfr(
                "127.0.0.1", zone, port=1, expected_digest=42
            )
        with pytest.raises(ValueError):
            await dns.asyncquery.inbound_xfr(
                "127.0.0.1", plain, port=1, expected_digest=d
            )

    asyncio.run(run_async())


# ---------------------------------------------------------------------------
# AXFR verification
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "algorithm",
    [
        dns.zonetypes.DigestHashAlgorithm.SHA384,
        dns.zonetypes.DigestHashAlgorithm.SHA512,
    ],
)
def test_axfr_verified_single_message(algorithm):
    expected_zone, digest = digest_of(BASE, algorithm=algorithm)
    zone = dns.versioned.Zone("example.")
    m = message(AXFR, zone)
    with dns.xfr.Inbound(
        zone, dns.rdatatype.AXFR, expected_digest=digest
    ) as inbound:
        assert inbound.process_message(m) is True
    assert zone == expected_zone


def test_axfr_verified_two_messages():
    expected_zone, digest = digest_of(BASE)
    zone = dns.versioned.Zone("example.")
    m1 = message(AXFR_TWO_PARTS_1, zone)
    m2 = message(AXFR_TWO_PARTS_2, zone)
    with dns.xfr.Inbound(
        zone, dns.rdatatype.AXFR, expected_digest=digest
    ) as inbound:
        assert inbound.process_message(m1) is False
        assert inbound.process_message(m2) is True
    assert zone == expected_zone


def test_axfr_verified_with_embedded_zonemd():
    _, digest = digest_of(BASE)
    zonemd_text = digest.to_text()
    transfer_text = (
        "id 1\nopcode QUERY\nrcode NOERROR\nflags AA\n"
        ";QUESTION\nexample. IN AXFR\n;ANSWER\n"
        "@ 3600 IN SOA foo bar 1 2 3 4 5\n"
        "@ 3600 IN NS ns1\n"
        "@ 3600 IN NS ns2\n"
        "bar.foo 300 IN MX 0 blaz.foo\n"
        "ns1 3600 IN A 10.0.0.1\n"
        "ns2 3600 IN A 10.0.0.2\n"
        f"@ 3600 IN ZONEMD {zonemd_text}\n"
        "@ 3600 IN SOA foo bar 1 2 3 4 5\n"
    )
    expected_text = BASE + f"@ 3600 IN ZONEMD {zonemd_text}\n"
    expected_zone = dns.zone.from_text(expected_text, "example.")
    zone = dns.versioned.Zone("example.")
    m = message(transfer_text, zone)
    with dns.xfr.Inbound(
        zone, dns.rdatatype.AXFR, expected_digest=digest
    ) as inbound:
        assert inbound.process_message(m) is True
    assert zone == expected_zone
    assert zone.get_rdataset(dns.name.empty, dns.rdatatype.ZONEMD) is not None
    # The externally supplied digest is what matched; recomputing over the
    # published zone with the caller's algorithm agrees.
    assert zone._compute_digest(digest.hash_algorithm, digest.scheme) == digest.digest


def test_axfr_verified_relativize_false():
    text = (
        "example. 3600 IN SOA foo.example. bar.example. 7 2 3 4 5\n"
        "example. 3600 IN NS ns1.example.\n"
        "ns1.example. 3600 IN A 10.0.0.1\n"
    )
    expected_zone = dns.zone.from_text(text, "example.", relativize=False)
    digest = expected_zone.compute_digest(
        dns.zonetypes.DigestHashAlgorithm.SHA384
    )
    transfer = (
        "id 1\nopcode QUERY\nrcode NOERROR\nflags AA\n"
        ";QUESTION\nexample. IN AXFR\n;ANSWER\n"
        "example. 3600 IN SOA foo.example. bar.example. 7 2 3 4 5\n"
        "example. 3600 IN NS ns1.example.\n"
        "ns1.example. 3600 IN A 10.0.0.1\n"
        "example. 3600 IN SOA foo.example. bar.example. 7 2 3 4 5\n"
    )
    zone = dns.versioned.Zone("example.", relativize=False)
    m = dns.message.from_text(transfer, origin=None, one_rr_per_rrset=True)
    with dns.xfr.Inbound(
        zone, dns.rdatatype.AXFR, expected_digest=digest
    ) as inbound:
        assert inbound.process_message(m) is True
    assert zone == expected_zone


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: bad_digest_like(d, digest_bytes=b"\x00" * len(d.digest)),
        lambda d: bad_digest_like(d, serial=d.serial + 1),
    ],
)
def test_axfr_digest_mismatch_publishes_nothing(mutate):
    _, digest = digest_of(BASE)
    bad = mutate(digest)
    zone = dns.versioned.Zone("example.")
    m = message(AXFR, zone)
    with pytest.raises(dns.zone.DigestVerificationFailure):
        with dns.xfr.Inbound(
            zone, dns.rdatatype.AXFR, expected_digest=bad
        ) as inbound:
            inbound.process_message(m)
    # Only the initial empty version exists and no apex data is visible.
    assert len(zone._versions) == 1
    with zone.reader() as reader:
        assert reader.get(dns.name.empty, dns.rdatatype.SOA) is None
        assert reader.get(dns.name.empty, dns.rdatatype.NS) is None


# ---------------------------------------------------------------------------
# IXFR verification
# ---------------------------------------------------------------------------


def test_ixfr_delta_verified():
    zone = zone_from_text(BASE)
    expected_zone, digest = digest_of(IXFR_EXPECTED)
    assert digest.serial == 4
    m = message(IXFR_DELTA, zone)
    with dns.xfr.Inbound(
        zone, dns.rdatatype.IXFR, serial=1, expected_digest=digest
    ) as inbound:
        assert inbound.process_message(m) is True
    assert zone == expected_zone
    assert zone.get_soa().serial == 4


def test_ixfr_delta_verified_many_messages():
    zone = zone_from_text(BASE)
    expected_zone, digest = digest_of(IXFR_EXPECTED)
    first = """id 1
opcode QUERY
rcode NOERROR
flags AA
;QUESTION
example. IN IXFR
;ANSWER
@ 3600 IN SOA foo bar 4 2 3 4 5
"""
    header = """id 1
opcode QUERY
rcode NOERROR
flags AA
;ANSWER
"""
    body = [
        "@ 3600 IN SOA foo bar 1 2 3 4 5",
        "bar.foo 300 IN MX 0 blaz.foo",
        "ns2 3600 IN A 10.0.0.2",
        "@ 3600 IN SOA foo bar 2 2 3 4 5",
        "ns2 3600 IN A 10.0.0.4",
        "@ 3600 IN SOA foo bar 2 2 3 4 5",
        "@ 3600 IN SOA foo bar 3 2 3 4 5",
        "ns3 3600 IN A 10.0.0.3",
        "@ 3600 IN SOA foo bar 3 2 3 4 5",
        "@ 3600 IN NS ns2",
        "@ 3600 IN SOA foo bar 4 2 3 4 5",
        "@ 3600 IN SOA foo bar 4 2 3 4 5",
    ]
    texts = [first] + [header + line for line in body]
    with dns.xfr.Inbound(
        zone, dns.rdatatype.IXFR, serial=1, expected_digest=digest
    ) as inbound:
        done = False
        for text in texts:
            assert not done
            done = inbound.process_message(message(text, zone))
        assert done is True
    assert zone == expected_zone


def test_ixfr_delta_bad_digest_leaves_base_version():
    zone = zone_from_text(BASE)
    expected_base = dns.zone.from_text(BASE, "example.")
    _, digest = digest_of(IXFR_EXPECTED)
    bad = bad_digest_like(digest, digest_bytes=b"\xff" * 48)
    m = message(IXFR_DELTA, zone)
    with pytest.raises(dns.zone.DigestVerificationFailure):
        with dns.xfr.Inbound(
            zone, dns.rdatatype.IXFR, serial=1, expected_digest=bad
        ) as inbound:
            inbound.process_message(m)
    assert zone.get_soa().serial == 1
    assert zone == expected_base


def test_ixfr_up_to_date_verifies_whole_zone_and_keeps_version():
    zone = zone_from_text(IXFR_EXPECTED)
    expected_zone = dns.zone.from_text(IXFR_EXPECTED, "example.")
    _, digest = digest_of(IXFR_EXPECTED)
    version_count = len(zone._versions)
    m = message(IXFR_UP_TO_DATE_SERIAL_4, zone)
    with zone.reader() as old_reader:
        assert old_reader.get(dns.name.empty, dns.rdatatype.SOA)[0].serial == 4
        with dns.xfr.Inbound(
            zone, dns.rdatatype.IXFR, serial=4, expected_digest=digest
        ) as inbound:
            assert inbound.process_message(m) is True
        # The open reader keeps its original view.
        assert old_reader.get(dns.name.empty, dns.rdatatype.SOA)[0].serial == 4
    # No new version was published and the zone content is unchanged.
    assert len(zone._versions) == version_count
    assert zone == expected_zone
    with zone.reader() as new_reader:
        assert new_reader.get(dns.name.empty, dns.rdatatype.SOA)[0].serial == 4


def test_ixfr_up_to_date_baseline_serial_mismatch_rejected():
    zone = zone_from_text(IXFR_EXPECTED)  # committed serial 4
    _, digest = digest_of(IXFR_EXPECTED)
    up_to_date_serial_1 = """id 1
opcode QUERY
rcode NOERROR
flags AA
;QUESTION
example. IN IXFR
;ANSWER
@ 3600 IN SOA foo bar 1 2 3 4 5
"""
    m = message(up_to_date_serial_1, zone)
    with pytest.raises(dns.zone.DigestVerificationFailure):
        with dns.xfr.Inbound(
            zone, dns.rdatatype.IXFR, serial=1, expected_digest=digest
        ) as inbound:
            inbound.process_message(m)
    assert zone.get_soa().serial == 4


def test_ixfr_returned_as_full_axfr_is_verified():
    zone = zone_from_text(BASE)
    expected_zone, digest = digest_of(BASE)
    m = message(IXFR_AXFR_STYLE, zone)
    with dns.xfr.Inbound(
        zone,
        dns.rdatatype.IXFR,
        serial=0xFFFFFFFF,
        expected_digest=digest,
    ) as inbound:
        assert inbound.process_message(m) is True
    assert zone == expected_zone


# ---------------------------------------------------------------------------
# Version visibility and conflict handling
# ---------------------------------------------------------------------------


def test_successful_publish_atomically_switches_readers():
    zone = zone_from_text(BASE)  # serial 1
    expected_zone, digest = digest_of(NEW_ZONE)  # serial 2
    with zone.reader() as old_reader:
        assert old_reader.get(dns.name.empty, dns.rdatatype.SOA)[0].serial == 1
        m = message(NEW_AXFR, zone)
        with dns.xfr.Inbound(
            zone, dns.rdatatype.AXFR, expected_digest=digest
        ) as inbound:
            assert inbound.process_message(m) is True
        # A reader opened before publication keeps the old version.
        assert old_reader.get(dns.name.empty, dns.rdatatype.SOA)[0].serial == 1
        assert old_reader.get(dns.name.empty, dns.rdatatype.A) is None
    # A freshly opened reader sees only the complete published version.
    with zone.reader() as new_reader:
        assert new_reader.get(dns.name.empty, dns.rdatatype.SOA)[0].serial == 2
        a = new_reader.get(dns.name.empty, dns.rdatatype.A)
        assert a is not None and a[0].address == "192.0.2.1"
    assert zone == expected_zone


def _wait_for_waiters(zone, count=1, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if len(zone._write_waiters) >= count:
            return
        time.sleep(0.01)
    raise AssertionError("timed out waiting for a competing writer to queue")


def test_competing_commit_after_baseline_is_rejected():
    zone = zone_from_text(BASE)
    _, digest = digest_of(BASE)
    first = """id 1
opcode QUERY
rcode NOERROR
flags AA
;QUESTION
example. IN IXFR
;ANSWER
@ 3600 IN SOA foo bar 1 2 3 4 5
"""
    second = """id 1
opcode QUERY
rcode NOERROR
flags AA
;QUESTION
example. IN IXFR
;ANSWER
@ 3600 IN NS ns1
@ 3600 IN NS ns2
bar.foo 300 IN MX 0 blaz.foo
ns1 3600 IN A 10.0.0.1
ns2 3600 IN A 10.0.0.2
@ 3600 IN SOA foo bar 1 2 3 4 5
"""
    m1 = message(first, zone)
    m2 = message(second, zone)
    competitor_done = threading.Event()

    def competitor():
        with zone.writer() as txn:
            txn.replace(
                "@",
                3600,
                dns.rdata.from_text(
                    "IN", "SOA", "foo bar 9 2 3 4 5"
                ),
            )
            txn.add(
                "@", 3600, dns.rdata.from_text("IN", "TXT", "conflicting")
            )
        competitor_done.set()

    with dns.xfr.Inbound(
        zone,
        dns.rdatatype.IXFR,
        serial=0xFFFFFFFF,
        expected_digest=digest,
    ) as inbound:
        assert inbound.process_message(m1) is False
        thread = threading.Thread(target=competitor)
        thread.start()
        # The competitor queues behind the transfer's open writer; the
        # IXFR-to-AXFR fallback below briefly releases and re-acquires the
        # write lock, letting the competitor publish first.
        _wait_for_waiters(zone)
        with pytest.raises(dns.zone.DigestVerificationFailure):
            inbound.process_message(m2)
        thread.join(timeout=5)
        assert not thread.is_alive()
    assert competitor_done.is_set()
    # The competitor's version is the published one; the transfer's staged
    # zone was rolled back and never published.
    assert zone.get_soa().serial == 9
    assert zone.get_rdataset(dns.name.empty, dns.rdatatype.TXT) is not None


# ---------------------------------------------------------------------------
# End-to-end through dns.query / dns.asyncquery
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not _nanonameserver_available, reason="requires nanonameserver/trio"
)
def test_sync_inbound_xfr_axfr_with_digest():
    _, digest = digest_of(BASE)
    with XFRNanoNameserver() as ns:
        zone = dns.versioned.Zone("example")
        dns.query.inbound_xfr(
            ns.tcp_address[0],
            zone,
            port=ns.tcp_address[1],
            expected_digest=digest,
        )
        assert zone == dns.zone.from_text(BASE, "example.")


@pytest.mark.skipif(
    not _nanonameserver_available, reason="requires nanonameserver/trio"
)
def test_sync_inbound_xfr_ixfr_delta_with_digest():
    _, digest = digest_of(IXFR_EXPECTED)
    with XFRNanoNameserver() as ns:
        zone = zone_from_text(BASE)
        query, serial = dns.xfr.make_query(zone)
        assert serial == 1
        dns.query.inbound_xfr(
            ns.tcp_address[0],
            zone,
            query=query,
            port=ns.tcp_address[1],
            expected_digest=digest,
        )
        assert zone == dns.zone.from_text(IXFR_EXPECTED, "example.")


@pytest.mark.skipif(
    not _nanonameserver_available, reason="requires nanonameserver/trio"
)
def test_sync_inbound_xfr_bad_digest_raises_and_keeps_zone():
    _, digest = digest_of(IXFR_EXPECTED)
    bad = bad_digest_like(digest, digest_bytes=b"\x00" * 48)
    with XFRNanoNameserver() as ns:
        zone = zone_from_text(BASE)
        query, _ = dns.xfr.make_query(zone)
        with pytest.raises(dns.zone.DigestVerificationFailure):
            dns.query.inbound_xfr(
                ns.tcp_address[0],
                zone,
                query=query,
                port=ns.tcp_address[1],
                expected_digest=bad,
            )
        assert zone.get_soa().serial == 1
        assert zone == dns.zone.from_text(BASE, "example.")


@pytest.mark.skipif(
    not _nanonameserver_available, reason="requires nanonameserver/trio"
)
def test_sync_udp_retry_reuses_same_digest(monkeypatch):
    _, base_digest = digest_of(BASE)
    _, final_digest = digest_of(IXFR_EXPECTED)
    constructed = []
    real_inbound = dns.xfr.Inbound

    class RecordingInbound(real_inbound):
        def __init__(self, *args, **kwargs):
            constructed.append(kwargs.get("expected_digest"))
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(dns.xfr, "Inbound", RecordingInbound)
    with UDPXFRNanoNameserver() as ns:
        zone = dns.versioned.Zone("example")
        # First transfer: empty zone forces AXFR over TCP.
        dns.query.inbound_xfr(
            ns.tcp_address[0],
            zone,
            port=ns.tcp_address[1],
            udp_mode=dns.query.UDPMode.TRY_FIRST,
            expected_digest=base_digest,
        )
        assert zone.get_soa().serial == 1
        # Second transfer: IXFR starts on UDP, gets the truncation-style
        # single-SOA reply and retries over TCP.  The same digest object
        # must be used for both Inbound constructions.
        constructed.clear()
        dns.query.inbound_xfr(
            ns.tcp_address[0],
            zone,
            port=ns.tcp_address[1],
            udp_mode=dns.query.UDPMode.TRY_FIRST,
            expected_digest=final_digest,
        )
        assert len(constructed) == 2
        assert constructed[0] is final_digest
        assert constructed[1] is final_digest
        assert zone == dns.zone.from_text(IXFR_EXPECTED, "example.")


@pytest.mark.skipif(
    not _nanonameserver_available, reason="requires nanonameserver/trio"
)
def test_sync_udp_retry_verifies_digest_on_tcp_attempt():
    _, final_digest = digest_of(IXFR_EXPECTED)
    bad = bad_digest_like(final_digest, digest_bytes=b"\x00" * 48)
    with UDPXFRNanoNameserver() as ns:
        zone = zone_from_text(BASE)
        with pytest.raises(dns.zone.DigestVerificationFailure):
            dns.query.inbound_xfr(
                ns.tcp_address[0],
                zone,
                port=ns.tcp_address[1],
                udp_mode=dns.query.UDPMode.TRY_FIRST,
                expected_digest=bad,
            )
        assert zone.get_soa().serial == 1


async def _async_ixfr_check(backend_name):
    backend = dns.asyncbackend.get_backend(backend_name)
    _, digest = digest_of(IXFR_EXPECTED)
    with XFRNanoNameserver() as ns:
        zone = zone_from_text(BASE)
        query, _ = dns.xfr.make_query(zone)
        await dns.asyncquery.inbound_xfr(
            ns.tcp_address[0],
            zone,
            query=query,
            port=ns.tcp_address[1],
            expected_digest=digest,
            backend=backend,
        )
        assert zone == dns.zone.from_text(IXFR_EXPECTED, "example.")


def test_asyncio_inbound_xfr_with_digest():
    asyncio.run(_async_ixfr_check("asyncio"))


async def _async_udp_retry_check(backend_name):
    backend = dns.asyncbackend.get_backend(backend_name)
    _, base_digest = digest_of(BASE)
    _, final_digest = digest_of(IXFR_EXPECTED)
    with UDPXFRNanoNameserver() as ns:
        zone = dns.versioned.Zone("example")
        await dns.asyncquery.inbound_xfr(
            ns.tcp_address[0],
            zone,
            port=ns.tcp_address[1],
            udp_mode=dns.query.UDPMode.TRY_FIRST,
            expected_digest=base_digest,
            backend=backend,
        )
        assert zone.get_soa().serial == 1
        await dns.asyncquery.inbound_xfr(
            ns.tcp_address[0],
            zone,
            port=ns.tcp_address[1],
            udp_mode=dns.query.UDPMode.TRY_FIRST,
            expected_digest=final_digest,
            backend=backend,
        )
        assert zone == dns.zone.from_text(IXFR_EXPECTED, "example.")


def test_asyncio_udp_retry_with_digest():
    asyncio.run(_async_udp_retry_check("asyncio"))


@pytest.mark.skipif(
    not _nanonameserver_available, reason="requires nanonameserver/trio"
)
def test_asyncio_udp_retry_bad_digest_fails_on_tcp_attempt():
    _, final_digest = digest_of(IXFR_EXPECTED)
    bad = bad_digest_like(final_digest, digest_bytes=b"\x00" * 48)

    async def run():
        backend = dns.asyncbackend.get_backend("asyncio")
        with UDPXFRNanoNameserver() as ns:
            zone = zone_from_text(BASE)
            with pytest.raises(dns.zone.DigestVerificationFailure):
                await dns.asyncquery.inbound_xfr(
                    ns.tcp_address[0],
                    zone,
                    port=ns.tcp_address[1],
                    udp_mode=dns.query.UDPMode.TRY_FIRST,
                    expected_digest=bad,
                    backend=backend,
                )
            assert zone.get_soa().serial == 1

    asyncio.run(run())


try:
    import trio

    @pytest.mark.skipif(
        not _nanonameserver_available, reason="requires nanonameserver/trio"
    )
    def test_trio_inbound_xfr_with_digest():
        trio.run(_async_ixfr_check, "trio")

    @pytest.mark.skipif(
        not _nanonameserver_available, reason="requires nanonameserver/trio"
    )
    def test_trio_udp_retry_with_digest():
        trio.run(_async_udp_retry_check, "trio")

except ImportError:  # pragma: no cover
    pass
