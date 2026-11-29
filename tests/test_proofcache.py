# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

"""Tests for the verified NSEC negative-proof cache and Resolver integration."""

import copy
from types import SimpleNamespace

import pytest

import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import dns.rrset
import dns.zone
from dns.proofcache import NegativeProofCache

from .keys import test_dnskeys
from . import test_dnssec as dnssec_fixtures

pytestmark = pytest.mark.skipif(
    not dns.dnssec._have_pyca, reason="python cryptography is required for DNSSEC tests"
)

NOW = 1_760_000_000
ZONE = dns.name.from_text("example.")
QNAME = dns.name.from_text("empty.example.")
ED25519_KEY = test_dnskeys[4]


class MutableClock:
    def __init__(self, now: float = NOW) -> None:
        self.now = float(now)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture(scope="module")
def private_key():
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    return load_pem_private_key(ED25519_KEY.private_pem.encode(), password=None)


@pytest.fixture(scope="module")
def dnskey_rdata():
    return dns.rdata.from_text(
        dns.rdataclass.IN, dns.rdatatype.DNSKEY, ED25519_KEY.dnskey
    )


@pytest.fixture
def dnskey_rrset(dnskey_rdata):
    return dns.rrset.from_rdata(ZONE, 3600, dnskey_rdata)


def make_cache(dnskey_rrset, clock=None):
    return NegativeProofCache({ZONE: dnskey_rrset}, clock=clock or MutableClock())


def sign_rrset(
    rrset, private_key, dnskey_rdata, expiration, inception=NOW - 3600, signer=ZONE
):
    rrsig = dns.dnssec.sign(
        rrset,
        private_key,
        signer,
        dnskey_rdata,
        inception=inception,
        expiration=expiration,
    )
    return dns.rrset.from_rdata(rrset.name, rrset.ttl, rrsig)


def zone_to_message(zone):
    message = dns.message.QueryMessage()
    message.flags = dns.flags.QR | dns.flags.AA
    for name, rdataset in zone.iterate_rdatasets():
        message.authority.append(
            dns.rrset.from_rdata(name, rdataset.ttl, *list(rdataset))
        )
    return message


@pytest.fixture(scope="module")
def signed_fixture_message(private_key, dnskey_rdata):
    # Reuse tests/test_dnssec.py's delegation-bearing zone and sign it with a
    # key from tests/keys.py.  The two added names exercise wildcard absence
    # and presence.
    zone_text = dnssec_fixtures.test_zone_sans_nsec + """
alias.example. 300 IN CNAME target.example.
anchored.wildtest.example. 300 IN A 192.0.2.7
*.wild.example. 300 IN A 192.0.2.6
"""
    zone = dns.zone.from_text(zone_text, "example.", relativize=False)
    dns.dnssec.sign_zone(
        zone,
        keys=[(private_key, dnskey_rdata)],
        inception=NOW - 3600,
        expiration=NOW + 86_400,
    )
    return zone_to_message(zone)


@pytest.fixture
def fixture_cache(signed_fixture_message, dnskey_rrset):
    clock = MutableClock()
    cache = make_cache(dnskey_rrset, clock)
    report = cache.import_response(signed_fixture_message)
    assert report.accepted_soa == 1
    assert report.accepted_nsec >= 5
    return SimpleNamespace(cache=cache, clock=clock, report=report)


def positive_response_for(request):
    q = request.question[0]
    query = dns.message.make_query(q.name, q.rdtype, q.rdclass)
    response = dns.message.make_response(query)
    if q.rdtype == dns.rdatatype.AAAA:
        rdata_text = "2001:db8::1"
    else:
        rdata_text = "192.0.2.10"
    rdata = dns.rdata.from_text(q.rdclass, q.rdtype, rdata_text)
    response.answer.append(dns.rrset.from_rdata(q.name, 60, rdata))
    response.index = None
    return response


def install_udp_mock(monkeypatch, responder=positive_response_for):
    state = SimpleNamespace(calls=0)

    def fake_udp(request, *args, **kwargs):
        state.calls += 1
        return responder(request)

    monkeypatch.setattr(dns.query, "udp", fake_udp)
    return state


# ---------------------------------------------------------------------------
# Requirements 2-4: verification, NODATA, NXDOMAIN, ENT and delegation.
# ---------------------------------------------------------------------------


def test_existing_test_dnssec_rsa_fixture_still_validates():
    # Directly exercise the pre-signed regional vectors in test_dnssec.py.
    dns.dnssec.validate(
        dnssec_fixtures.abs_soa,
        dnssec_fixtures.abs_soa_rrsig,
        dnssec_fixtures.abs_keys,
        None,
        dnssec_fixtures.when,
    )


def test_fixture_nodata_type_and_cname_rules(fixture_cache):
    cache = fixture_cache.cache

    decision = cache.lookup("ns1.example.", dns.rdatatype.AAAA)
    assert decision is not None
    assert decision.kind == "nodata"

    assert cache.lookup("ns1.example.", dns.rdatatype.A) is None
    assert cache.last_result == "miss:type-or-alias-exists"

    assert cache.lookup("alias.example.", dns.rdatatype.A) is None
    assert cache.last_result == "miss:type-or-alias-exists"


def test_fixture_empty_nonterminal_is_not_nxdomain(fixture_cache):
    cache = fixture_cache.cache
    # foo.example. is an ancestor of bar.foo.example. in the fixture.
    assert cache.lookup("foo.example.", dns.rdatatype.A) is None
    assert cache.last_result == "miss:empty-nonterminal"


def test_fixture_nxdomain_proves_name_and_wildcard_absence(fixture_cache):
    cache = fixture_cache.cache
    decision = cache.lookup("missing.example.", dns.rdatatype.A)
    assert decision is not None
    assert decision.kind == "nxdomain"
    assert decision.closest_encloser == ZONE
    assert decision.next_closer == dns.name.from_text("missing.example.")
    assert decision.wildcard == dns.name.from_text("*.example.")
    assert all(proof for proof in decision.nsecs)

    deep = cache.lookup("nope.anchored.wildtest.example.", dns.rdatatype.A)
    assert deep is not None
    assert deep.kind == "nxdomain"
    assert deep.closest_encloser == dns.name.from_text("anchored.wildtest.example.")
    assert deep.wildcard == dns.name.from_text("*.anchored.wildtest.example.")


def test_fixture_existing_wildcard_blocks_nxdomain(fixture_cache):
    cache = fixture_cache.cache
    assert cache.lookup("something.wild.example.", dns.rdatatype.A) is None
    assert cache.last_result == "miss:wildcard-exists"


def test_parent_proof_does_not_cross_delegation(fixture_cache):
    cache = fixture_cache.cache
    # The tests/test_dnssec.py zone contains sub.example. as a delegation.
    assert cache.lookup("deep.sub.example.", dns.rdatatype.A) is None
    assert cache.last_result == "miss:delegation"
    assert cache.lookup("a.b.sub.example.", dns.rdatatype.A) is None
    assert cache.last_result == "miss:delegation"
    # The parent bitmap also must not answer for data at the cut itself.
    assert cache.lookup("sub.example.", dns.rdatatype.A) is None
    assert cache.last_result == "miss:delegation"


def test_tampered_nsec_and_ad_only_are_not_trusted(
    signed_fixture_message, dnskey_rrset
):
    clock = MutableClock()

    tampered = copy.deepcopy(signed_fixture_message)
    for rrset in tampered.authority:
        if rrset.rdtype == dns.rdatatype.NSEC:
            rrset.ttl += 1
            break
    cache = make_cache(dnskey_rrset, clock)
    with pytest.raises(dns.dnssec.ValidationFailure):
        cache.import_response(tampered)
    assert len(cache) == 0

    ad_only = dns.message.QueryMessage()
    ad_only.flags = dns.flags.QR | dns.flags.AA | dns.flags.AD
    ad_only.find_rrset(
        ad_only.authority, ZONE, dns.rdataclass.IN, dns.rdatatype.SOA, create=True
    ).add(
        dns.rdata.from_text(
            dns.rdataclass.IN,
            dns.rdatatype.SOA,
            "ns1.example. admin.example. 1 7200 3600 1209600 300",
        )
    )
    ad_only.find_rrset(
        ad_only.authority,
        dns.name.from_text("missing.example."),
        dns.rdataclass.IN,
        dns.rdatatype.NSEC,
        create=True,
    ).add(
        dns.rdata.from_text(
            dns.rdataclass.IN,
            dns.rdatatype.NSEC,
            "z.example. NSEC RRSIG",
        )
    )
    ad_cache = make_cache(dnskey_rrset, clock)
    with pytest.raises(dns.dnssec.ValidationFailure):
        ad_cache.import_response(ad_only)
    assert len(ad_cache) == 0


def test_wrong_fixed_key_does_not_validate(signed_fixture_message):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private = Ed25519PrivateKey.generate()
    wrong_key = dns.dnssec.make_dnskey(
        public_key=private.public_key(),
        algorithm=dns.dnssec.Algorithm.ED25519,
        flags=256,
    )
    cache = NegativeProofCache({ZONE: dns.rrset.from_rdata(ZONE, 3600, wrong_key)})
    with pytest.raises(dns.dnssec.ValidationFailure):
        cache.import_response(signed_fixture_message)
    assert len(cache) == 0


# ---------------------------------------------------------------------------
# Requirement 5: independent TTL, SOA minimum and RRSIG expiration boundaries.
# ---------------------------------------------------------------------------


def make_nodata_bundle(
    private_key,
    dnskey_rdata,
    *,
    nsec_ttl=300,
    soa_ttl=300,
    minimum=300,
    nsec_sig_expiration=NOW + 300,
    soa_sig_expiration=NOW + 300,
):
    clock = MutableClock()
    key_rrset = dns.rrset.from_rdata(ZONE, 3600, dnskey_rdata)
    cache = NegativeProofCache({ZONE: key_rrset}, clock=clock)

    soa = dns.rrset.from_text(
        ZONE,
        soa_ttl,
        dns.rdataclass.IN,
        dns.rdatatype.SOA,
        "ns1.example. admin.example. 1 7200 3600 1209600 " + str(minimum),
    )
    nsec = dns.rrset.from_text(
        QNAME,
        nsec_ttl,
        dns.rdataclass.IN,
        dns.rdatatype.NSEC,
        "z.example. RRSIG NSEC",
    )
    soa_sig = sign_rrset(soa, private_key, dnskey_rdata, expiration=soa_sig_expiration)
    nsec_sig = sign_rrset(
        nsec, private_key, dnskey_rdata, expiration=nsec_sig_expiration
    )

    query = dns.message.make_query(QNAME, dns.rdatatype.AAAA)
    message = dns.message.make_response(query)
    message.flags |= dns.flags.AA | dns.flags.AD
    message.authority.extend([soa, soa_sig, nsec, nsec_sig])

    report = cache.import_response(message)
    expected_expiry = min(
        NOW + nsec_ttl,
        NOW + min(soa_ttl, minimum),
        nsec_sig_expiration,
        soa_sig_expiration,
    )
    assert report.expires_at == expected_expiry
    return SimpleNamespace(
        cache=cache,
        clock=clock,
        message=message,
        expiry=expected_expiry,
    )


@pytest.mark.parametrize(
    "kwargs,boundary",
    [
        ({"nsec_ttl": 7}, NOW + 7),
        ({"minimum": 5}, NOW + 5),
        ({"soa_ttl": 3, "minimum": 300}, NOW + 3),
        ({"nsec_sig_expiration": NOW + 11}, NOW + 11),
        ({"soa_sig_expiration": NOW + 13}, NOW + 13),
    ],
)
def test_proof_lifetime_boundaries(private_key, dnskey_rdata, kwargs, boundary):
    bundle = make_nodata_bundle(private_key, dnskey_rdata, **kwargs)
    cache, clock = bundle.cache, bundle.clock

    clock.now = boundary - 1
    decision = cache.lookup(QNAME, dns.rdatatype.AAAA)
    assert decision is not None
    assert decision.expires_at == boundary
    assert decision.ttl_at(clock()) == 1

    clock.now = boundary
    assert cache.lookup(QNAME, dns.rdatatype.AAAA) is None


# ---------------------------------------------------------------------------
# Requirement 6: Answer/message TTL linkage and old answer cache.
# ---------------------------------------------------------------------------


def test_answer_chaining_and_old_cache_cannot_extend_life(private_key, dnskey_rdata):
    bundle = make_nodata_bundle(private_key, dnskey_rdata, nsec_ttl=7, minimum=300)
    cache, clock = bundle.cache, bundle.clock

    answer = cache.answer(QNAME, dns.rdatatype.AAAA)
    assert answer is not None
    assert answer.chaining_result.minimum_ttl == 7
    assert answer.response.resolve_chaining().minimum_ttl == 7
    assert answer.expiration == NOW + 7
    assert answer.is_expired() is False

    old_cache = dns.resolver.Cache()
    key = (QNAME, dns.rdatatype.AAAA, dns.rdataclass.IN)
    old_cache.put(key, answer)
    assert old_cache.get(key) is answer

    clock.advance(6)
    assert old_cache.get(key) is answer
    clock.advance(1)
    assert old_cache.get(key) is None

    # The explicit received-message import/binding path has the same bound.
    clock.now = NOW
    bound = cache.bind_imported_response(bundle.message)
    assert bound.chaining_result.minimum_ttl == 7
    assert bound.response.resolve_chaining().minimum_ttl == 7
    assert bound.expiration == NOW + 7
    another_cache = dns.resolver.LRUCache(max_size=4)
    another_cache.put(key, bound)
    clock.advance(7)
    assert another_cache.get(key) is None


# ---------------------------------------------------------------------------
# Requirement 8: Resolver integration, serialization and fallback.
# ---------------------------------------------------------------------------


def test_resolver_uses_proof_without_dns_query(
    monkeypatch, fixture_cache, signed_fixture_message
):
    udp = install_udp_mock(monkeypatch)
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = ["127.0.0.1"]
    resolver.proof_cache = fixture_cache.cache

    with pytest.raises(dns.resolver.NXDOMAIN) as exc_info:
        resolver.resolve("missing.example.", dns.rdatatype.A)
    assert udp.calls == 0
    nx_response = exc_info.value.response(dns.name.from_text("missing.example."))
    wire = nx_response.to_wire()
    parsed = dns.message.from_wire(wire)
    assert parsed.rcode() == dns.rcode.NXDOMAIN
    assert parsed.question[0].name == dns.name.from_text("missing.example.")
    # Re-serialization of the parsed message must also work.
    dns.message.from_wire(parsed.to_wire())

    with pytest.raises(dns.resolver.NoAnswer) as no_answer:
        resolver.resolve("ns1.example.", dns.rdatatype.AAAA)
    assert udp.calls == 0
    no_answer.value.response().to_wire()

    answer = resolver.resolve(
        "ns1.example.", dns.rdatatype.AAAA, raise_on_no_answer=False
    )
    assert answer is not None
    assert answer.rrset is None
    assert udp.calls == 0
    answer.response.to_wire()


def test_resolver_falls_back_for_missing_disabled_expired_and_nsec3(
    monkeypatch, private_key, dnskey_rdata
):
    udp = install_udp_mock(monkeypatch)

    # Missing proof.
    clock = MutableClock()
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = ["127.0.0.1"]
    resolver.proof_cache = NegativeProofCache(clock=clock)
    answer = resolver.resolve("ordinary.example.", dns.rdatatype.A)
    assert answer[0].address == "192.0.2.10"
    assert udp.calls == 1

    # Disabled preserves old behavior even if a cache object exists elsewhere.
    resolver.proof_cache = None
    resolver.resolve("ordinary2.example.", dns.rdatatype.A)
    assert udp.calls == 2

    # Expired proof goes upstream.
    bundle = make_nodata_bundle(private_key, dnskey_rdata, nsec_ttl=3)
    resolver.proof_cache = bundle.cache
    resolver.resolve(QNAME, dns.rdatatype.AAAA, raise_on_no_answer=False)
    assert udp.calls == 2
    bundle.clock.advance(3)
    answer = resolver.resolve(QNAME, dns.rdatatype.AAAA)
    assert answer[0].address == "2001:db8::1"
    assert udp.calls == 3

    # NSEC3 is deliberately unsupported in v1 and therefore falls back.
    nsec3_message = dns.message.QueryMessage()
    nsec3_rrset = dns.rrset.from_text(
        "hash.example.",
        300,
        dns.rdataclass.IN,
        dns.rdatatype.NSEC3,
        "1 1 12 aabbccdd 2t7b4g4vsa5smi47k61mv5bv1a22bojr A",
    )
    nsec3_message.authority.append(nsec3_rrset)
    nsec3_cache = NegativeProofCache(clock=MutableClock())
    report = nsec3_cache.import_response(nsec3_message)
    assert report.ignored_nsec3 == 1
    resolver.proof_cache = nsec3_cache
    resolver.resolve("nsec3-name.example.", dns.rdatatype.A)
    assert udp.calls == 4


def test_resolver_falls_back_when_bitmap_evidence_is_insufficient(
    monkeypatch, fixture_cache
):
    udp = install_udp_mock(monkeypatch)
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = ["127.0.0.1"]
    resolver.proof_cache = fixture_cache.cache

    answer = resolver.resolve("alias.example.", dns.rdatatype.A)
    assert answer is not None
    assert udp.calls == 1

    resolver.resolve("foo.example.", dns.rdatatype.A)
    assert udp.calls == 2


def test_resolver_caps_original_signed_response_and_old_cache_life(
    monkeypatch, private_key, dnskey_rdata
):
    bundle = make_nodata_bundle(private_key, dnskey_rdata, nsec_ttl=7, minimum=300)
    fresh_cache = NegativeProofCache(
        {ZONE: dns.rrset.from_rdata(ZONE, 3600, dnskey_rdata)},
        clock=bundle.clock,
    )
    udp = install_udp_mock(monkeypatch, lambda request: bundle.message)
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = ["127.0.0.1"]
    resolver.proof_cache = fresh_cache
    resolver.cache = dns.resolver.Cache()

    answer = resolver.resolve(QNAME, dns.rdatatype.AAAA, raise_on_no_answer=False)
    assert udp.calls == 1
    assert answer is not None
    assert answer.proof_expiration == bundle.expiry
    assert answer.chaining_result.minimum_ttl == 7
    assert answer.response.resolve_chaining().minimum_ttl == 7
    assert len(fresh_cache) == 1  # One NSEC proof; SOA is metadata.

    key = (QNAME, dns.rdatatype.AAAA, dns.rdataclass.IN)
    assert resolver.cache.get(key) is answer
    bundle.clock.advance(7)
    assert resolver.cache.get(key) is None


def test_import_wire_interface(private_key, dnskey_rdata):
    bundle = make_nodata_bundle(private_key, dnskey_rdata)
    wire = bundle.message.to_wire()
    parsed = dns.message.from_wire(wire)
    cache = NegativeProofCache(
        {ZONE: dns.rrset.from_rdata(ZONE, 3600, dnskey_rdata)},
        clock=MutableClock(),
    )
    report = cache.import_wire(wire)
    assert report.accepted_nsec == 1
    assert report.accepted_soa == 1
    assert cache.lookup(QNAME, dns.rdatatype.AAAA) is not None
    assert parsed.to_wire()


# ---------------------------------------------------------------------------
# Requirement 7: 10k proofs and sublinear indexed retrieval.
# ---------------------------------------------------------------------------


def test_ten_thousand_nsec_lookup_does_not_scan_all(private_key, dnskey_rdata):
    clock = MutableClock(NOW)
    key_rrset = dns.rrset.from_rdata(ZONE, 3600, dnskey_rdata)
    cache = NegativeProofCache({ZONE: key_rrset}, clock=clock)

    message = dns.message.QueryMessage()
    message.flags = dns.flags.QR | dns.flags.AA
    soa = dns.rrset.from_text(
        ZONE,
        3600,
        dns.rdataclass.IN,
        dns.rdatatype.SOA,
        "ns1.example. admin.example. 1 7200 3600 1209600 3600",
    )
    message.authority.append(soa)
    message.authority.append(
        sign_rrset(soa, private_key, dnskey_rdata, expiration=NOW + 10 * 86_400)
    )

    apex_nsec = dns.rrset.from_text(
        ZONE,
        3600,
        dns.rdataclass.IN,
        dns.rdatatype.NSEC,
        "host00000.example. NS SOA NSEC RRSIG DNSKEY",
    )
    message.authority.extend(
        [
            apex_nsec,
            sign_rrset(apex_nsec, private_key, dnskey_rdata, NOW + 10 * 86_400),
        ]
    )

    count = 10_000
    for i in range(count):
        owner = f"host{i:05d}.example."
        next_owner = f"host{i + 1:05d}.example." if i + 1 < count else "example."
        nsec = dns.rrset.from_text(
            owner,
            3600,
            dns.rdataclass.IN,
            dns.rdatatype.NSEC,
            f"{next_owner} A NSEC RRSIG",
        )
        message.authority.extend(
            [
                nsec,
                sign_rrset(nsec, private_key, dnskey_rdata, NOW + 10 * 86_400),
            ]
        )

    report = cache.import_response(message)
    assert report.accepted_nsec == count + 1
    assert len(cache) == count + 1

    qname = dns.name.from_text("host05000zzz.example.")
    before = cache.access_count
    decision = cache.lookup(qname, dns.rdatatype.A)
    accessed = cache.access_count - before

    assert decision is not None
    assert decision.kind == "nxdomain"
    # Three predecessor searches; each is O(log N), not an O(N) traversal.
    assert 0 < cache.last_index_probes < 80
    assert cache.last_records_examined <= 6
    assert cache.last_ancestor_checks <= 4
    assert 0 < accessed < 100
    assert cache.last_access_count == accessed

    # Expiration cleanup uses the lifetime heap and then compacts owner index.
    removed = cache.cleanup_expired(NOW + 11 * 86_400)
    assert removed == count + 1
    assert len(cache) == 0


# ---------------------------------------------------------------------------
# Zone version switching: SOA serial arithmetic (RFC 1982), atomic switch,
# stale replay rejection, and the plain-cache switch point.
# ---------------------------------------------------------------------------

MISSING = dns.name.from_text("missing.example.")
OTHER = dns.name.from_text("other.example.")
SIBLING = dns.name.from_text("sibling.test.")

# v1: the only real names below the apex are a.example.; missing.example. is
# provably absent.
V1_CHAIN = [
    ("example.", "a.example.", "SOA NS NSEC RRSIG DNSKEY"),
    ("a.example.", "example.", "A NSEC RRSIG"),
]
# v2: missing.example. now exists and owns an A record; other names are still
# absent.
V2_CHAIN = [
    ("example.", "missing.example.", "SOA NS NSEC RRSIG DNSKEY"),
    ("missing.example.", "example.", "A NSEC RRSIG"),
]
SIBLING_CHAIN = [
    ("sibling.test.", "a.sibling.test.", "SOA NS NSEC RRSIG DNSKEY"),
    ("a.sibling.test.", "sibling.test.", "A NSEC RRSIG"),
]


def versioned_zone_rrsets(
    private_key,
    dnskey_rdata,
    zone,
    serial,
    chain,
    *,
    soa_ttl=300,
    minimum=300,
    nsec_ttl=300,
    sig_expiration=NOW + 86_400,
):
    zone_text = zone.to_text()
    soa = dns.rrset.from_text(
        zone,
        soa_ttl,
        dns.rdataclass.IN,
        dns.rdatatype.SOA,
        f"ns1.{zone_text} admin.{zone_text} {serial} 7200 3600 1209600 {minimum}",
    )
    rrsets = [
        soa,
        sign_rrset(
            soa, private_key, dnskey_rdata, expiration=sig_expiration, signer=zone
        ),
    ]
    for owner, next_name, types in chain:
        nsec = dns.rrset.from_text(
            owner,
            nsec_ttl,
            dns.rdataclass.IN,
            dns.rdatatype.NSEC,
            f"{next_name} {types}",
        )
        rrsets.append(nsec)
        rrsets.append(
            sign_rrset(
                nsec, private_key, dnskey_rdata, expiration=sig_expiration, signer=zone
            )
        )
    return rrsets


def make_versioned_message(
    private_key,
    dnskey_rdata,
    serial,
    chain=V1_CHAIN,
    *,
    zone=ZONE,
    question_name=MISSING,
    extra=(),
    **kwargs,
):
    """A signed authority message carrying one SOA+NSEC chain per zone spec."""

    message = dns.message.make_response(
        dns.message.make_query(question_name, dns.rdatatype.A)
    )
    message.flags |= dns.flags.AA | dns.flags.AD
    for zone_spec, serial_spec, chain_spec in [(zone, serial, chain), *extra]:
        message.authority.extend(
            versioned_zone_rrsets(
                private_key, dnskey_rdata, zone_spec, serial_spec, chain_spec, **kwargs
            )
        )
    return message


def make_version_cache(dnskey_rrset, clock=None, zones=(ZONE,)):
    keys = {zone: dnskey_rrset for zone in zones}
    return NegativeProofCache(keys, clock=clock or MutableClock())


def test_serial_relation_rfc1982_boundaries():
    relation = dns.proofcache._serial_relation
    assert relation(5, None) == "first"
    assert relation(5, 5) == "same"
    assert relation(6, 5) == "new"
    assert relation(4, 5) == "old"
    # Exactly half the modulus away is incomparable in both directions.
    assert relation(5 + 2**31, 5) == "incomparable"
    assert relation((5 - 2**31) % 2**32, 5) == "incomparable"
    # Wraparound: 0 follows 2**32 - 1, and 2**32 - 1 precedes 0.
    assert relation(0, 2**32 - 1) == "new"
    assert relation(2**32 - 1, 0) == "old"
    # Just past the half-modulus boundary is old, just before it is new.
    assert relation(5 + 2**31 - 1, 5) == "new"
    assert relation(5 + 2**31 + 1, 5) == "old"


def test_first_validated_soa_establishes_zone_version(
    private_key, dnskey_rdata, dnskey_rrset
):
    cache = make_version_cache(dnskey_rrset)
    assert cache.zone_serial(ZONE) is None
    assert cache.current_versions() == {}

    report = cache.import_response(make_versioned_message(private_key, dnskey_rdata, 1))
    assert report.accepted_soa == 1
    assert report.accepted_nsec == 2
    assert report.switched == set()  # establishment is not a switch
    assert report.versions[ZONE] != 0
    assert cache.zone_serial(ZONE) == 1
    assert cache.current_versions() == {ZONE: report.versions[ZONE]}

    decision = cache.lookup(MISSING, dns.rdatatype.A)
    assert decision is not None
    assert decision.kind == "nxdomain"
    assert decision.versions == {ZONE: report.versions[ZONE]}


def test_newer_serial_switches_only_after_full_validation(
    private_key, dnskey_rdata, dnskey_rrset
):
    cache = make_version_cache(dnskey_rrset)
    v1_report = cache.import_response(
        make_versioned_message(private_key, dnskey_rdata, 1)
    )

    # A tampered new-version message must not switch anything: the whole
    # import validates first, and only then may the zone change version.
    tampered = copy.deepcopy(
        make_versioned_message(private_key, dnskey_rdata, 2, V2_CHAIN)
    )
    for rrset in tampered.authority:
        if rrset.rdtype == dns.rdatatype.NSEC:
            rrset.ttl += 1
            break
    with pytest.raises(dns.dnssec.ValidationFailure):
        cache.import_response(tampered)
    assert cache.zone_serial(ZONE) == 1
    assert cache.current_versions() == {ZONE: v1_report.versions[ZONE]}
    assert cache.lookup(MISSING, dns.rdatatype.A) is not None  # v1 evidence intact

    # A fully valid newer version switches atomically.
    v2_report = cache.import_response(
        make_versioned_message(private_key, dnskey_rdata, 2, V2_CHAIN)
    )
    assert v2_report.switched == {ZONE}
    assert v2_report.versions[ZONE] != v1_report.versions[ZONE]
    assert cache.zone_serial(ZONE) == 2
    assert cache.current_versions() == {ZONE: v2_report.versions[ZONE]}

    # Old-version evidence no longer influences any judgment: v1 proved
    # missing.example. absent, but v2 has it as an existing name.
    assert cache.lookup(MISSING, dns.rdatatype.A) is None
    assert cache.last_result == "miss:type-or-alias-exists"
    # The new version's own evidence answers instead.
    decision = cache.lookup(OTHER, dns.rdatatype.A)
    assert decision is not None
    assert decision.kind == "nxdomain"
    assert decision.versions == {ZONE: v2_report.versions[ZONE]}


def test_same_serial_supplements_evidence(private_key, dnskey_rdata, dnskey_rrset):
    cache = make_version_cache(dnskey_rrset)
    v1_report = cache.import_response(
        make_versioned_message(private_key, dnskey_rdata, 3)
    )
    assert len(cache) == 2

    # Same serial, additional NSEC owner: supplements, does not switch.
    supplement = make_versioned_message(
        private_key,
        dnskey_rdata,
        3,
        [("b.example.", "example.", "A NSEC RRSIG")],
    )
    report = cache.import_response(supplement)
    assert report.accepted_soa == 1
    assert report.accepted_nsec == 1
    assert report.switched == set()
    assert report.versions[ZONE] == v1_report.versions[ZONE]
    assert cache.zone_serial(ZONE) == 3
    assert len(cache) == 3
    # Evidence from both imports of the same version is usable.
    assert cache.lookup(MISSING, dns.rdatatype.A) is not None
    assert cache.lookup("gap.example.", dns.rdatatype.A) is not None


def test_older_and_incomparable_serials_do_not_update_evidence_or_expiry(
    private_key, dnskey_rdata, dnskey_rrset
):
    clock = MutableClock()
    cache = make_version_cache(dnskey_rrset, clock)
    cache.import_response(make_versioned_message(private_key, dnskey_rdata, 10))
    before = cache.lookup(MISSING, dns.rdatatype.A)
    assert before is not None
    original_expiry = before.expires_at
    original_version = cache.current_versions()[ZONE]

    clock.advance(30)
    # An older serial with far-future signatures is validated but skipped.
    old_report = cache.import_response(
        make_versioned_message(
            private_key, dnskey_rdata, 9, sig_expiration=NOW + 10 * 86_400
        )
    )
    assert old_report.accepted_soa == 0
    assert old_report.accepted_nsec == 0
    assert old_report.ignored_stale == 3  # one SOA + two NSEC
    assert old_report.stale == {ZONE}
    assert old_report.expires_at is None
    assert cache.zone_serial(ZONE) == 10
    assert cache.current_versions()[ZONE] == original_version
    after = cache.lookup(MISSING, dns.rdatatype.A)
    assert after is not None
    assert after.expires_at == original_expiry  # expiry not extended

    # Exactly 2**31 away is incomparable and also cannot update the zone.
    incomparable = cache.import_response(
        make_versioned_message(private_key, dnskey_rdata, 10 + 2**31)
    )
    assert incomparable.ignored_stale == 3
    assert incomparable.stale == {ZONE}
    assert cache.zone_serial(ZONE) == 10
    assert cache.lookup(MISSING, dns.rdatatype.A).expires_at == original_expiry


def test_serial_wraparound_sequence(private_key, dnskey_rdata, dnskey_rrset):
    cache = make_version_cache(dnskey_rrset)
    # 2**32-2 -> 2**32-1 -> 0 -> 1 are each one step newer (mod 2**32).
    report = cache.import_response(
        make_versioned_message(private_key, dnskey_rdata, 2**32 - 2)
    )
    assert report.switched == set()  # first version is established
    for serial in (2**32 - 1, 0, 1):
        report = cache.import_response(
            make_versioned_message(private_key, dnskey_rdata, serial)
        )
        assert report.switched == {ZONE}
        assert cache.zone_serial(ZONE) == serial

    # Across the wrap, 2**32-1 is now an old replay and is ignored.
    replay = cache.import_response(
        make_versioned_message(private_key, dnskey_rdata, 2**32 - 1)
    )
    assert replay.ignored_stale == 3
    assert cache.zone_serial(ZONE) == 1

    # The current serial itself is the same version: supplements, no switch.
    same = cache.import_response(make_versioned_message(private_key, dnskey_rdata, 1))
    assert same.switched == set()
    assert same.accepted_soa == 1


def test_confirmed_serial_survives_evidence_expiry(
    private_key, dnskey_rdata, dnskey_rrset
):
    clock = MutableClock()
    cache = make_version_cache(dnskey_rrset, clock)
    cache.import_response(
        make_versioned_message(
            private_key, dnskey_rdata, 5, soa_ttl=3, minimum=3, nsec_ttl=3
        )
    )
    assert cache.lookup(MISSING, dns.rdatatype.A) is not None

    clock.advance(5)
    assert cache.lookup(MISSING, dns.rdatatype.A) is None  # evidence expired
    assert cache.zone_serial(ZONE) == 5  # serial still confirmed

    # A stale replay cannot roll the zone back even with no live evidence.
    replay = cache.import_response(make_versioned_message(private_key, dnskey_rdata, 4))
    assert replay.ignored_stale == 3
    assert cache.zone_serial(ZONE) == 5
    assert cache.lookup(MISSING, dns.rdatatype.A) is None

    # A newer serial still switches after expiry.
    report = cache.import_response(
        make_versioned_message(private_key, dnskey_rdata, 6, V2_CHAIN)
    )
    assert report.switched == {ZONE}
    assert cache.zone_serial(ZONE) == 6
    assert cache.lookup(OTHER, dns.rdatatype.A) is not None


def test_out_of_order_imports_keep_newest_version(
    private_key, dnskey_rdata, dnskey_rrset
):
    cache = make_version_cache(dnskey_rrset)
    # The newer version arrives first.
    cache.import_response(
        make_versioned_message(private_key, dnskey_rdata, 2, V2_CHAIN)
    )
    # The older version arrives late (e.g. from a lagging authoritative).
    late = cache.import_response(make_versioned_message(private_key, dnskey_rdata, 1))
    assert late.ignored_stale == 3
    assert late.stale == {ZONE}
    assert cache.zone_serial(ZONE) == 2
    # Only v2 evidence is visible.
    assert cache.lookup(MISSING, dns.rdatatype.A) is None
    assert cache.last_result == "miss:type-or-alias-exists"
    assert cache.lookup(OTHER, dns.rdatatype.A) is not None


def test_nsec_without_same_message_soa_is_not_synthesized(
    private_key, dnskey_rdata, dnskey_rrset
):
    clock = MutableClock()
    cache = make_version_cache(dnskey_rrset, clock)

    # A lone NSEC (valid signature, no SOA in the message) is ignored.
    nsec = dns.rrset.from_text(
        "lone.example.",
        300,
        dns.rdataclass.IN,
        dns.rdatatype.NSEC,
        "z.example. A NSEC RRSIG",
    )
    message = dns.message.QueryMessage()
    message.flags = dns.flags.QR | dns.flags.AA
    message.authority.append(nsec)
    message.authority.append(
        sign_rrset(nsec, private_key, dnskey_rdata, expiration=NOW + 300)
    )
    report = cache.import_response(message)
    assert report.ignored_no_soa == 1
    assert report.accepted_nsec == 0
    assert len(cache) == 0

    # Even with a confirmed SOA stored from an earlier import, an NSEC from
    # an SOA-less message has no determinable version and is not imported.
    cache.import_response(make_versioned_message(private_key, dnskey_rdata, 1))
    report = cache.import_response(message)
    assert report.ignored_no_soa == 1
    assert len(cache) == 2  # only the v1 chain owners
    # The chain's interval proof answers; the unimported lone NSEC does not.
    decision = cache.lookup("lone.example.", dns.rdatatype.A)
    assert decision is not None
    assert decision.kind == "nxdomain"


def test_switch_clears_delegation_and_ancestor_state(
    private_key, dnskey_rdata, dnskey_rrset
):
    cache = make_version_cache(dnskey_rrset)
    # v1 has a zone cut at sub.example. and an empty non-terminal at
    # foo.example. (ancestor of the NSEC owner bar.foo.example.).
    v1_chain = [
        ("example.", "bar.foo.example.", "SOA NS NSEC RRSIG DNSKEY"),
        ("bar.foo.example.", "sub.example.", "MX NSEC RRSIG"),
        ("sub.example.", "example.", "NS DS NSEC RRSIG"),
    ]
    cache.import_response(
        make_versioned_message(private_key, dnskey_rdata, 1, v1_chain)
    )
    assert cache.lookup("deep.sub.example.", dns.rdatatype.A) is None
    assert cache.last_result == "miss:delegation"
    assert cache.lookup("foo.example.", dns.rdatatype.A) is None
    assert cache.last_result == "miss:empty-nonterminal"

    # v2 removes the cut and the ENT; the old delegation and closest-
    # encloser state must not influence the new version's judgments.
    v2_chain = [
        ("example.", "sub.example.", "SOA NS NSEC RRSIG DNSKEY"),
        ("sub.example.", "example.", "A NSEC RRSIG"),
    ]
    report = cache.import_response(
        make_versioned_message(private_key, dnskey_rdata, 2, v2_chain)
    )
    assert report.switched == {ZONE}
    deep = cache.lookup("deep.sub.example.", dns.rdatatype.A)
    assert deep is not None
    assert deep.kind == "nxdomain"
    foo = cache.lookup("foo.example.", dns.rdatatype.A)
    assert foo is not None
    assert foo.kind == "nxdomain"


def test_mixed_message_switches_only_the_newer_zone(
    private_key, dnskey_rdata, dnskey_rrset
):
    cache = make_version_cache(dnskey_rrset, zones=(ZONE, SIBLING))
    cache.import_response(make_versioned_message(private_key, dnskey_rdata, 10))
    cache.import_response(
        make_versioned_message(
            private_key, dnskey_rdata, 7, SIBLING_CHAIN, zone=SIBLING
        )
    )

    # example. replays an old serial while sibling.test. advances; the stale
    # zone is skipped but the other zone still imports and switches.
    mixed = make_versioned_message(
        private_key,
        dnskey_rdata,
        9,
        extra=[(SIBLING, 8, SIBLING_CHAIN)],
    )
    report = cache.import_response(mixed)
    assert report.stale == {ZONE}
    assert report.ignored_stale == 3
    assert report.switched == {SIBLING}
    assert cache.zone_serial(ZONE) == 10
    assert cache.zone_serial(SIBLING) == 8
    assert cache.lookup(MISSING, dns.rdatatype.A) is not None  # v10 evidence intact
    assert cache.lookup("gone.sibling.test.", dns.rdatatype.A) is not None


def plain_positive_answer(name="www.example.", address="192.0.2.99"):
    qname = dns.name.from_text(name)
    query = dns.message.make_query(qname, dns.rdatatype.A)
    response = dns.message.make_response(query)
    response.answer.append(
        dns.rrset.from_text(name, 300, dns.rdataclass.IN, dns.rdatatype.A, address)
    )
    return dns.resolver.Answer(qname, dns.rdatatype.A, dns.rdataclass.IN, response)


@pytest.mark.parametrize("cache_factory", [dns.resolver.Cache, dns.resolver.LRUCache])
def test_plain_caches_observe_the_switch_point(
    private_key, dnskey_rdata, dnskey_rrset, cache_factory
):
    clock = MutableClock()
    cache = make_version_cache(dnskey_rrset, clock, zones=(ZONE, SIBLING))
    v1_message = make_versioned_message(private_key, dnskey_rdata, 1)
    cache.import_response(v1_message)
    cache.import_response(
        make_versioned_message(
            private_key, dnskey_rdata, 1, SIBLING_CHAIN, zone=SIBLING
        )
    )

    plain = cache_factory()
    if cache_factory is dns.resolver.LRUCache:
        plain = cache_factory(max_size=16)
    nx_key = (MISSING, dns.rdatatype.ANY, dns.rdataclass.IN)
    bound_key = (MISSING, dns.rdatatype.A, dns.rdataclass.IN)

    # A synthesized negative answer and a received-then-bound negative answer
    # both go into the plain cache.
    synthesized = cache.answer(MISSING, dns.rdatatype.A)
    assert synthesized is not None
    plain.put(nx_key, synthesized)
    bound = cache.bind_imported_response(v1_message)
    plain.put(bound_key, bound)
    # An answer fetched before the switch but only written afterwards.
    in_flight = cache.answer(OTHER, dns.rdatatype.A)
    assert in_flight is not None
    # Unrelated entries: a normal positive answer and another zone's proof.
    positive_key = (
        dns.name.from_text("www.example."),
        dns.rdatatype.A,
        dns.rdataclass.IN,
    )
    plain.put(positive_key, plain_positive_answer())
    sibling = cache.answer("gone.sibling.test.", dns.rdatatype.A)
    assert sibling is not None
    sibling_key = (
        dns.name.from_text("gone.sibling.test."),
        dns.rdatatype.ANY,
        dns.rdataclass.IN,
    )
    plain.put(sibling_key, sibling)

    assert plain.get(nx_key) is synthesized
    assert plain.get(bound_key) is bound

    # The zone switches to a newer version.
    cache.import_response(
        make_versioned_message(private_key, dnskey_rdata, 2, V2_CHAIN)
    )

    # Negative answers bound to the old version no longer match, including
    # the in-flight answer written only now, after the switch.
    plain.put((OTHER, dns.rdatatype.ANY, dns.rdataclass.IN), in_flight)
    assert plain.get(nx_key) is None
    assert plain.get(bound_key) is None
    assert plain.get((OTHER, dns.rdatatype.ANY, dns.rdataclass.IN)) is None

    # Entries unrelated to this zone's proofs are unaffected.
    assert plain.get(positive_key) is not None
    assert plain.get(sibling_key) is sibling


def test_answers_from_superseded_versions_expire_immediately(
    private_key, dnskey_rdata, dnskey_rrset
):
    cache = make_version_cache(dnskey_rrset)
    cache.import_response(make_versioned_message(private_key, dnskey_rdata, 1))
    answer = cache.answer(MISSING, dns.rdatatype.A)
    assert answer is not None
    assert answer.is_expired() is False

    cache.import_response(
        make_versioned_message(private_key, dnskey_rdata, 2, V2_CHAIN)
    )
    assert answer.is_expired() is True

    # The replacement answer is bound to the new version and stays valid.
    replacement = cache.answer(OTHER, dns.rdatatype.A)
    assert replacement is not None
    assert replacement.is_expired() is False


def test_resolver_goes_upstream_after_switch_and_rehits_cache(
    monkeypatch, private_key, dnskey_rdata, dnskey_rrset
):
    udp = install_udp_mock(monkeypatch)
    clock = MutableClock()
    proof_cache = make_version_cache(dnskey_rrset, clock)
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = ["127.0.0.1"]
    resolver.proof_cache = proof_cache
    resolver.cache = dns.resolver.Cache()

    # v1 proves missing.example. absent; the resolver answers without any
    # upstream query and caches the synthesized NXDOMAIN.
    proof_cache.import_response(make_versioned_message(private_key, dnskey_rdata, 1))
    with pytest.raises(dns.resolver.NXDOMAIN):
        resolver.resolve("missing.example.", dns.rdatatype.A)
    assert udp.calls == 0

    # The zone switches: v2 has missing.example. as an existing name.
    proof_cache.import_response(
        make_versioned_message(private_key, dnskey_rdata, 2, V2_CHAIN)
    )

    # The stale cached NXDOMAIN is not served; the query goes back upstream
    # and gets the (positive) answer from the authoritative server.
    answer = resolver.resolve("missing.example.", dns.rdatatype.A)
    assert udp.calls == 1
    assert answer[0].address == "192.0.2.10"

    # The new version's proofs answer again without upstream traffic...
    with pytest.raises(dns.resolver.NXDOMAIN):
        resolver.resolve("other.example.", dns.rdatatype.A)
    assert udp.calls == 1

    # ...and the plain cache re-hits for both kinds of answers.
    with pytest.raises(dns.resolver.NXDOMAIN):
        resolver.resolve("other.example.", dns.rdatatype.A)
    resolver.resolve("missing.example.", dns.rdatatype.A)
    assert udp.calls == 1


def test_same_version_insufficient_evidence_still_goes_upstream(
    monkeypatch, private_key, dnskey_rdata, dnskey_rrset
):
    udp = install_udp_mock(monkeypatch)
    proof_cache = make_version_cache(dnskey_rrset)
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = ["127.0.0.1"]
    resolver.proof_cache = proof_cache

    proof_cache.import_response(make_versioned_message(private_key, dnskey_rdata, 1))
    # a.example. exists (it is an NSEC owner whose bitmap lists A), so the
    # cache has no negative answer for it and the resolver goes upstream.
    answer = resolver.resolve("a.example.", dns.rdatatype.A)
    assert answer[0].address == "192.0.2.10"
    assert udp.calls == 1
