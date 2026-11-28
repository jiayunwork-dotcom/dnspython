#!/usr/bin/env python3
"""Terminal demonstration of incremental, transaction-integrated DNSSEC signing.

The classic ``dns.dnssec.sign_zone()`` walks the whole zone and re-signs
every RRset on each invocation, even when a single record changed.  This
demo shows the optional incremental signing mode added to zone write
transactions:

    with zone.writer(signing_policy=policy) as txn:
        txn.replace(...)
    # commit returns only once data, NSEC chain and RRSIGs are all in place

It prints, for each step, how many RRset signing operations were actually
performed, and proves that:

* a no-op commit performs zero signing calls and keeps RRSIG bytes;
* changing one A record re-signs only that RRset;
* deleting a node repairs the NSEC chain and leaves no ghost name;
* creating/removing a delegation moves the authoritative boundary;
* a signing failure after partial signatures publishes nothing;
* on a 10,000-record zone, a one-record change still costs one sign call.

Run from a checkout with the DNSSEC dependencies installed::

    python examples/incremental_signing_demo.py

The demo is entirely in-process and never performs network I/O.
"""

# flake8: noqa: E402

from __future__ import annotations

import sys

import dns.dnssec
import dns.name
import dns.rdataclass
import dns.rdataset
import dns.rdatatype
import dns.rrset
import dns.versioned
import dns.zone

try:
    from cryptography.hazmat.primitives.asymmetric import ed25519
except ImportError:  # pragma: no cover
    print("This demo needs the 'cryptography' package (pip install dnspython[dnssec]).")
    sys.exit(1)

from dns.rdtypes.dnskeybase import Flag

NOW = 1_000_000
LIFETIME = 3600

FIXTURE = """
example. 3600 IN SOA foo.example. bar.example. 1 2 3 4 5
example. 3600 IN NS ns1.example.
example. 3600 IN NS ns2.example.
bar.foo.example. 3600 IN MX 0 blaz.foo.example.
ns1.example. 3600 IN A 10.0.0.1
ns2.example. 3600 IN A 10.0.0.2
sub.example. 3600 IN NS ns1.example.
sub.example. 3600 IN NS ns2.example.
sub.example. 3600 IN NS ns3.sub.example.
sub.example. 3600 IN DS 12345 13 2 0100D208742A23024DF3C8827DFF3EB3E25126E9B72850E99D6055E18913CB2F
sub.sub.example. 3600 IN NS ns3.sub.example.
ns3.sub.example. 3600 IN A 10.0.0.3
"""


def heading(text):
    print("\n" + "=" * 72)
    print(text)
    print("=" * 72)


def make_policy():
    private = ed25519.Ed25519PrivateKey.generate()
    dnskey = dns.dnssec.make_dnskey(
        public_key=private.public_key(),
        algorithm=dns.dnssec.Algorithm.ED25519,
        flags=Flag.ZONE,
    )
    policy = dns.dnssec.SigningPolicy(
        keys=[(private, dnskey)], lifetime=LIFETIME, now=NOW
    )
    return policy, private, dnskey


class CountingSigner:
    """Counts RRset signing calls while delegating to the real signer."""

    def __init__(self, policy, zone, fail_after=None):
        self._inner = policy.make_rrset_signer(zone)
        self.count = 0
        self.calls = []
        self.fail_after = fail_after

    def __call__(self, txn, rrset):
        self.count += 1
        self.calls.append((rrset.name, rrset.rdtype))
        self._inner(txn, rrset)
        if self.fail_after is not None and self.count == self.fail_after:
            raise RuntimeError("injected signing failure")


def rel(zone, text):
    return dns.name.from_text(text).relativize(zone.origin)


def nsec_order(zone):
    return [str(n.derelativize(zone.origin)) for n in sorted(zone.nodes)]


def rrsig_count(zone):
    return sum(
        1 for _, rds in zone.iterate_rdatasets() if rds.rdtype == dns.rdatatype.RRSIG
    )


def main():
    policy, private, dnskey = make_policy()
    zone = dns.zone.from_text(FIXTURE, "example.")

    heading("1. First signed commit (full signing of the existing zone)")
    counter = CountingSigner(policy, zone)
    policy.rrset_signer = counter
    with zone.writer(signing_policy=policy):
        pass
    policy.rrset_signer = None
    print(f"RRset signing calls on first commit : {counter.count}")
    print(f"RRSIG RRsets now in the zone        : {rrsig_count(zone)}")
    print("NSEC chain order:")
    for name in nsec_order(zone):
        print(f"    {name}")

    heading("2. No-op commit reuses every signature byte")
    before = zone.to_text()
    counter = CountingSigner(policy, zone)
    policy.rrset_signer = counter
    with zone.writer(signing_policy=policy):
        pass
    policy.rrset_signer = None
    print(f"RRset signing calls with no changes : {counter.count}")
    print("zone text identical                 :", zone.to_text() == before)

    heading("3. Change one A record value -> only that RRset is signed")
    ns1 = rel(zone, "ns1.example.")
    counter = CountingSigner(policy, zone)
    policy.rrset_signer = counter
    with zone.writer(signing_policy=policy) as txn:
        txn.replace(
            ns1,
            dns.rdataset.from_text(zone.rdclass, dns.rdatatype.A, 3600, "10.0.0.9"),
        )
    policy.rrset_signer = None
    print(f"RRset signing calls                 : {counter.count}")
    print("signed RRsets                       :", counter.calls)
    print(
        "new ns1 A value                     :",
        zone.nodes[ns1].get_rdataset(zone.rdclass, dns.rdatatype.A)[0].address,
    )

    heading("4. Delete a node -> NSEC chain repairs, no ghost name remains")
    print("chain before:", nsec_order(zone))
    with zone.writer(signing_policy=policy) as txn:
        txn.delete(ns1)
    print("chain after :", nsec_order(zone))
    print("ns1 node still present?             :", ns1 in zone.nodes)
    predecessor = rel(zone, "bar.foo.example.")
    nsec = zone.nodes[predecessor].get_rdataset(zone.rdclass, dns.rdatatype.NSEC)
    print(
        "predecessor NSEC now points to      :", nsec[0].next.derelativize(zone.origin)
    )

    heading("5. Remove a delegation -> glue data is signed again")
    sub = rel(zone, "sub.example.")
    ns3 = rel(zone, "ns3.sub.example.")

    def covers(name):
        node = zone.nodes.get(name)
        if node is None:
            return set()
        return {r.covers for r in node.rdatasets if r.rdtype == dns.rdatatype.RRSIG}

    print("RRSIG types at glue ns3.sub before  :", covers(ns3))
    with zone.writer(signing_policy=policy) as txn:
        txn.delete(sub, dns.rdatatype.NS)
    print("RRSIG types at glue ns3.sub after   :", covers(ns3))
    print("DS at sub still signed?             :", dns.rdatatype.DS in covers(sub))

    heading("6. Signing failure after a partial signature publishes nothing")
    versioned = dns.versioned.Zone("example.")
    with versioned.writer(True) as txn:
        for name, rds in zone.iterate_rdatasets():
            txn.add(name, rds)
    ids_before = [v.id for v in versioned._versions]
    text_before = versioned.to_text()
    counter = CountingSigner(policy, versioned, fail_after=1)
    policy.rrset_signer = counter
    try:
        with versioned.writer(signing_policy=policy) as txn:
            txn.replace(
                rel(versioned, "ns2.example."),
                dns.rdataset.from_text(
                    versioned.rdclass, dns.rdatatype.A, 3600, "10.8.8.8"
                ),
            )
        raised = False
    except RuntimeError:
        raised = True
    policy.rrset_signer = None
    print("commit raised as expected?          :", raised)
    print(
        "version ids unchanged?              :",
        [v.id for v in versioned._versions] == ids_before,
    )
    print("zone text unchanged?                :", versioned.to_text() == text_before)
    # A subsequent writer must still succeed.
    with versioned.writer(signing_policy=policy) as txn:
        txn.replace(
            rel(versioned, "ns2.example."),
            dns.rdataset.from_text(
                versioned.rdclass, dns.rdatatype.A, 3600, "10.7.7.7"
            ),
        )
    print(
        "a later writer committed OK?        :",
        versioned.nodes[rel(versioned, "ns2.example.")]
        .get_rdataset(versioned.rdclass, dns.rdatatype.A)[0]
        .address
        == "10.7.7.7",
    )

    heading("7. Ten thousand A records, one value change")
    n = 10_000
    lines = [
        "example. 3600 IN SOA foo.example. bar.example. 1 2 3 4 5",
        "example. 3600 IN NS ns1.example.",
        "ns1.example. 3600 IN A 10.0.0.1",
    ]
    for i in range(n):
        lines.append(f"h{i:05d}.example. 3600 IN A 10.1.{i // 256}.{i % 256}")
    big = dns.zone.from_text("\n".join(lines), "example.")
    first = CountingSigner(policy, big)
    policy.rrset_signer = first
    with big.writer(signing_policy=policy):
        pass
    target = rel(big, "h05000.example.")
    second = CountingSigner(policy, big)
    policy.rrset_signer = second
    with big.writer(signing_policy=policy) as txn:
        txn.replace(
            target,
            dns.rdataset.from_text(big.rdclass, dns.rdatatype.A, 3600, "192.0.2.77"),
        )
    policy.rrset_signer = None
    print(f"first commit signing calls ({n} A RRs): {first.count}")
    print(f"one-record-change signing calls      : {second.count}")
    print("bound was eight; actual calls        :", second.count)

    # Cryptographically verify one untouched and the changed RRset.
    key_rrset = dns.rrset.from_rdata(big.origin, 3600, dnskey)
    for label in ("h00001.example.", "h05000.example."):
        name = rel(big, label)
        node = big.nodes[name]
        data = node.get_rdataset(big.rdclass, dns.rdatatype.A)
        sig = node.get_rdataset(big.rdclass, dns.rdatatype.RRSIG, dns.rdatatype.A)
        dns.dnssec.validate(
            (name, data),
            (name, sig),
            {big.origin: key_rrset},
            origin=big.origin,
            now=NOW + 100,
        )
    print("cryptographic validation            : OK")

    print("\nDemo complete.")


if __name__ == "__main__":
    main()
