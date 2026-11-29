.. _resolver-caching:

Resolver Caching Classes
========================

The dnspython resolver does not cache by default, but caching can be
enabled by creating a cache and assigning it to the resolver's *cache*
attribute.  If a cache has been configured, the resolver caches both
positive and negative responses.  The cache respects the DNS TTL of
the data, and will not return expired entries.

Two thread-safe cache implementations are provided, a simple
dictionary-based Cache, and an LRUCache which provides cache size
control suitable for use in web crawlers.  Both are subclasses of
a common base class which provides basic statistics.  The LRUCache can
also provide a hits count per cache entry.

.. autoclass:: dns.resolver.CacheBase
   :members:

.. autoclass:: dns.resolver.Cache
   :members:

.. autoclass:: dns.resolver.LRUCache
   :members:

.. autoclass:: dns.resolver.CacheStatistics
   :members:

Verified Negative Proof Caching
===============================

A :class:`dns.proofcache.NegativeProofCache` can be attached to a resolver
as its ``proof_cache``.  It imports the SOA and NSEC records of received
authoritative responses after validating their RRSIGs against fixed,
caller-supplied DNSKEYs, and answers future queries with verified
NXDOMAIN/NODATA responses when the cached proofs are sufficient.  Negative
answers synthesized from proofs, and received responses bound to imported
proofs, may also be placed in the ordinary ``Cache``/``LRUCache``; their
TTLs are capped so they cannot outlive the proofs.

Zone versions and the switch point
----------------------------------

Each trusted zone is versioned by the serial of its first successfully
validated SOA.  A later SOA serial ``s`` is compared to the confirmed
serial ``c`` with RFC 1982 arithmetic, ``d = (s - c) mod 2**32``:

* ``d == 0`` — the same version; the message may supplement the zone's
  evidence (for example, refresh the SOA or add NSECs);
* ``0 < d < 2**31`` — a newer version.  The zone switches only after the
  whole import validates; once it commits, evidence from the older version
  no longer influences NODATA, NXDOMAIN, closest-encloser, or delegation
  decisions;
* ``d == 2**31`` — incomparable;
* ``d > 2**31`` — an older version.

Messages with an older or incomparable serial are validated but never
update the zone's evidence or expiry, and an NSEC is only imported when
the same message carries a validated SOA for its zone.  The confirmed
serial is remembered even after the evidence expires, so stale replays
cannot roll the zone back.

The plain caches observe the same switch point.  Proof-bound answers carry
the zone version they were created from; once the zone switches, those
answers are treated as expired by ``Cache`` and ``LRUCache`` alike — even
if a query that started before the switch only writes its answer into the
cache afterwards.  Queries that begin after the switch therefore never see
old-version negative answers: they fall back to the new version's proofs,
or to the normal upstream resolution path when those proofs are
insufficient.  Entries unrelated to the zone's proofs — normal positive
answers and other zones' proofs — are not affected, and when no proof
cache is configured the caches behave exactly as before.

