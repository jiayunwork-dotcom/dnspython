#!/usr/bin/env python3
"""Terminal demonstration of dnspython's verified NSEC proof cache.

Run from a checkout with DNSSEC dependencies installed::

    python examples/negative_proof_cache_demo.py

The demo never sends real network traffic: its "upstream" is an in-process
mock UDP entry point that counts calls.
"""

# flake8: noqa: E402

from __future__ import annotations

import copy
import sys
import time
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

try:
    from cryptography.hazmat.primitives.serialization import (
        load_pem_private_key,
    )
except ImportError:
    print(
        "This demo requires the 'cryptography' package: pip install dnspython[dnssec]"
    )
    raise

import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import dns.rrset
import dns.zone

from dns.proofcache import NegativeProofCache
from tests.keys import test_dnskeys
from tests.test_dnssec import test_zone_sans_nsec

NOW = 1_760_000_000
ZONE = dns.name.from_text("example.")
TEST_KEY = test_dnskeys[4]


class Clock:
    def __init__(self):
        self.now = float(NOW)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def title(text):
    print("\n" + "=" * 78)
    print(text)
    print("=" * 78)


def ok(text):
    print(f"  ✓ {text}")


private_key = load_pem_private_key(TEST_KEY.private_pem.encode(), password=None)
dnskey = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.DNSKEY, TEST_KEY.dnskey)
dnskey_rrset = dns.rrset.from_rdata(ZONE, 3600, dnskey)


def sign(rrset, expiration=NOW + 86_400, inception=NOW - 3600):
    sig = dns.dnssec.sign(
        rrset,
        private_key,
        ZONE,
        dnskey,
        inception=inception,
        expiration=expiration,
    )
    return dns.rrset.from_rdata(rrset.name, rrset.ttl, sig)


def zone_message():
    text = test_zone_sans_nsec + """
alias.example. 300 IN CNAME target.example.
anchored.wildtest.example. 300 IN A 192.0.2.7
*.wild.example. 300 IN A 192.0.2.6
"""
    zone = dns.zone.from_text(text, "example.", relativize=False)
    dns.dnssec.sign_zone(
        zone,
        keys=[(private_key, dnskey)],
        inception=NOW - 3600,
        expiration=NOW + 86_400,
    )
    message = dns.message.QueryMessage()
    message.flags = dns.flags.QR | dns.flags.AA
    for name, rdataset in zone.iterate_rdatasets():
        message.authority.append(
            dns.rrset.from_rdata(name, rdataset.ttl, *list(rdataset))
        )
    return message


title("1. Import only cryptographically verified SOA/NSEC evidence")
clock = Clock()
proofs = NegativeProofCache({ZONE: dnskey_rrset}, clock=clock)
message = zone_message()
report = proofs.import_response(message)
ok(f"accepted {report.accepted_soa} SOA and {report.accepted_nsec} NSEC RRs")
ok(f"common proof expiry is {report.expires_at - NOW:.0f} seconds after receipt")

bad = copy.deepcopy(message)
for rrset in bad.authority:
    if rrset.rdtype == dns.rdatatype.NSEC:
        rrset.ttl += 1
        break
try:
    NegativeProofCache({ZONE: dnskey_rrset}).import_response(bad)
except dns.dnssec.ValidationFailure:
    ok("TTL-tampered NSEC/RRSIG pair rejected")

ad_only = dns.message.from_text("""id 12345
flags qr aa ad
;QUESTION
missing.example. IN A
;ANSWER
;AUTHORITY
example. 300 IN SOA ns1.example. admin.example. 1 7200 3600 1209600 300
missing.example. 300 IN NSEC z.example. NSEC RRSIG
;ADDITIONAL
""")
try:
    NegativeProofCache({ZONE: dnskey_rrset}).import_response(ad_only)
except dns.dnssec.ValidationFailure:
    ok("AD flag and unsigned records are not trusted")


title("2. NODATA/NXDOMAIN rules, empty non-terminals and delegation")
checks = [
    ("ns1.example.", "AAAA", "nodata"),
    ("missing.example.", "A", "nxdomain"),
    ("nope.anchored.wildtest.example.", "A", "nxdomain"),
]
for qname, qtype, expected in checks:
    decision = proofs.lookup(qname, qtype)
    assert decision is not None and decision.kind == expected
    extra = ""
    if decision.kind == "nxdomain":
        extra = f", wildcard proof for {decision.wildcard}"
    ok(f"{qname} {qtype}: {decision.kind}{extra}")

for qname, expected_reason in [
    ("ns1.example. A", "type-or-alias-exists"),
    ("alias.example. A", "type-or-alias-exists"),
    ("foo.example. A", "empty-nonterminal"),
    ("something.wild.example. A", "wildcard-exists"),
    ("deep.sub.example. A", "delegation"),
]:
    name, rdtype = qname.split()
    assert proofs.lookup(name, rdtype) is None
    assert proofs.last_result == f"miss:{expected_reason}"
    ok(f"{qname}: fallback ({expected_reason})")


title("3. Resolver uses proof with zero mock upstream packet calls")
upstream_calls = []


def positive_response(request):
    question = request.question[0]
    response = dns.message.make_response(
        dns.message.make_query(question.name, question.rdtype, question.rdclass)
    )
    if question.rdtype == dns.rdatatype.AAAA:
        rdata = dns.rdata.from_text(question.rdclass, question.rdtype, "2001:db8::1")
    else:
        rdata = dns.rdata.from_text(question.rdclass, question.rdtype, "192.0.2.10")
    response.answer.append(dns.rrset.from_rdata(question.name, 60, rdata))
    response.index = None
    return response


def counting_udp(request, *args, **kwargs):
    upstream_calls.append(request.question[0].name)
    return positive_response(request)


dns.query.udp = counting_udp
resolver = dns.resolver.Resolver(configure=False)
resolver.nameservers = ["127.0.0.1"]
resolver.proof_cache = proofs

try:
    resolver.resolve("missing.example.", "A")
except dns.resolver.NXDOMAIN as exc:
    wire = exc.response(dns.name.from_text("missing.example.")).to_wire()
    parsed = dns.message.from_wire(wire)
    ok(f"NXDOMAIN returned through normal exception path; wire={len(wire)} bytes")
    assert parsed.rcode() == dns.rcode.NXDOMAIN

try:
    resolver.resolve("ns1.example.", "AAAA")
except dns.resolver.NoAnswer as exc:
    wire = exc.response().to_wire()
    ok(f"NoAnswer returned through normal exception path; wire={len(wire)} bytes")

answer = resolver.resolve("ns1.example.", "AAAA", raise_on_no_answer=False)
assert answer is not None and answer.rrset is None
ok("raise_on_no_answer=False returns an empty Answer")
ok(f"upstream packet calls for all proof hits: {len(upstream_calls)}")
assert not upstream_calls


title("4. TTL, SOA negative TTL and RRSIG expiration boundaries")


def boundary_bundle(**kwargs):
    nsec_ttl = kwargs.pop("nsec_ttl", 300)
    soa_ttl = kwargs.pop("soa_ttl", 300)
    minimum = kwargs.pop("minimum", 300)
    nsec_sig_end = kwargs.pop("nsec_sig_end", NOW + 300)
    soa_sig_end = kwargs.pop("soa_sig_end", NOW + 300)
    clk = Clock()
    cache = NegativeProofCache({ZONE: dnskey_rrset}, clock=clk)
    qname = dns.name.from_text("boundary.example.")
    soa = dns.rrset.from_text(
        ZONE,
        soa_ttl,
        "IN",
        "SOA",
        f"ns1.example. admin.example. 1 7200 3600 1209600 {minimum}",
    )
    nsec = dns.rrset.from_text(qname, nsec_ttl, "IN", "NSEC", "z.example. RRSIG NSEC")
    msg = dns.message.make_response(dns.message.make_query(qname, "AAAA"))
    msg.authority.extend([soa, sign(soa, soa_sig_end), nsec, sign(nsec, nsec_sig_end)])
    cache.import_response(msg)
    expiry = min(
        NOW + nsec_ttl,
        NOW + min(soa_ttl, minimum),
        nsec_sig_end,
        soa_sig_end,
    )
    return SimpleNamespace(cache=cache, clock=clk, qname=qname, expiry=expiry)


scenarios = [
    ("NSEC RR TTL=7", {"nsec_ttl": 7}),
    ("SOA minimum=5", {"minimum": 5}),
    ("SOA TTL=3/minimum=300", {"soa_ttl": 3}),
    ("NSEC RRSIG expires at +11", {"nsec_sig_end": NOW + 11}),
    ("SOA RRSIG expires at +13", {"soa_sig_end": NOW + 13}),
]
for label, kwargs in scenarios:
    bundle = boundary_bundle(**kwargs)
    bundle.clock.now = bundle.expiry - 1
    assert bundle.cache.lookup(bundle.qname, "AAAA") is not None
    bundle.clock.advance(1)
    assert bundle.cache.lookup(bundle.qname, "AAAA") is None
    ok(f"{label}: hit one second before boundary, miss at boundary")

old_cache = dns.resolver.Cache()
bundle = boundary_bundle(nsec_ttl=7)
answer = bundle.cache.answer(bundle.qname, "AAAA")
key = (bundle.qname, dns.rdatatype.AAAA, dns.rdataclass.IN)
old_cache.put(key, answer)
assert answer.chaining_result.minimum_ttl == 7
bundle.clock.advance(7)
assert old_cache.get(key) is None
ok("proof-bound Answer placed in dns.resolver.Cache cannot outlive proof")


title("5. 10,000 valid NSEC records: indexed retrieval and access count")
big_clock = Clock()
big = NegativeProofCache({ZONE: dnskey_rrset}, clock=big_clock)
big_message = dns.message.QueryMessage()
soa = dns.rrset.from_text(
    ZONE,
    3600,
    "IN",
    "SOA",
    "ns1.example. admin.example. 1 7200 3600 1209600 3600",
)
big_message.authority.extend([soa, sign(soa, NOW + 10 * 86_400)])
apex = dns.rrset.from_text(
    ZONE,
    3600,
    "IN",
    "NSEC",
    "host00000.example. NS SOA NSEC RRSIG DNSKEY",
)
big_message.authority.extend([apex, sign(apex, NOW + 10 * 86_400)])
for i in range(10_000):
    owner = f"host{i:05d}.example."
    nxt = f"host{i + 1:05d}.example." if i < 9_999 else "example."
    nsec = dns.rrset.from_text(owner, 3600, "IN", "NSEC", f"{nxt} A NSEC RRSIG")
    big_message.authority.extend([nsec, sign(nsec, NOW + 10 * 86_400)])

started = time.perf_counter()
big.import_response(big_message)
import_seconds = time.perf_counter() - started
q = dns.name.from_text("host05000zzz.example.")
before = big.access_count
decision = big.lookup(q, "A")
accessed = big.access_count - before
assert decision is not None and decision.kind == "nxdomain"
ok(f"imported {len(big)} signed NSEC RRs in {import_seconds:.2f}s")
ok(
    "covered lookup used "
    f"{big.last_index_probes} binary-index probes, "
    f"{big.last_records_examined} candidate RRs, "
    f"{big.last_ancestor_checks} ancestor checks ({accessed} total accesses)"
)
assert accessed < 100
removed = big.cleanup_expired(NOW + 11 * 86_400)
ok(f"lifetime heap cleanup removed {removed} expired proofs")


title("Done")
print("""The cache uses owner hash lookup for NODATA, bisect on sorted canonical
NSEC owners for interval proofs, O(depth) ancestor/refcount checks for
delegation and empty non-terminals, and a min-heap for expiry.  Valid NSEC
chains have disjoint intervals; overlapping stale imports fail closed to the
normal resolver path.  Cleanup pops expired heap entries and periodically
compacts the sorted owner list in O(n); reads never scan all 10k records.""")
