.. module:: dns.dnssec
.. _dnssec:

DNSSEC
======

Dnspython can do simple DNSSEC signature validation and signing.  In order to use DNSSEC functions, you must have
``python cryptography`` installed.

DNSSEC Functions
----------------

.. autofunction:: dns.dnssec.algorithm_from_text
.. autofunction:: dns.dnssec.algorithm_to_text
.. autofunction:: dns.dnssec.key_id
.. autofunction:: dns.dnssec.make_ds
.. autofunction:: dns.dnssec.make_cds
.. autofunction:: dns.dnssec.make_dnskey
.. autofunction:: dns.dnssec.make_cdnskey()
.. autofunction:: dns.dnssec.sign
.. autofunction:: dns.dnssec.validate
.. autofunction:: dns.dnssec.validate_rrsig
.. autofunction:: dns.dnssec.nsec3_hash
.. autofunction:: dns.dnssec.make_ds_rdataset()
.. autofunction:: dns.dnssec.cds_rdataset_to_ds_rdataset()
.. autofunction:: dns.dnssec.dnskey_rdataset_to_cds_rdataset()
.. autofunction:: dns.dnssec.dnskey_rdataset_to_cdnskey_rdataset()
.. autofunction:: dns.dnssec.default_rrset_signer()
.. autofunction:: dns.dnssec.sign_zone()
.. autoclass:: dns.dnssec.SigningPolicy
   :members:
.. autofunction:: dns.dnssec.sign_txn()

Incremental (transaction-integrated) signing
--------------------------------------------

``sign_zone()`` walks the whole zone and re-signs every RRset each time it
runs, which is expensive when only one record changed.  A write
transaction can instead be opened with a :class:`dns.dnssec.SigningPolicy`;
the transaction then signs its tentative data as part of the commit, so a
reader never observes a published version without the signatures that go
with its data::

    policy = dns.dnssec.SigningPolicy(
        keys=[(private_key, dnskey)], lifetime=3600, now=now
    )
    with zone.writer(signing_policy=policy) as txn:
        txn.replace(name, rdataset)
    # commit returns only once data, NSEC chain and RRSIGs are all in place

Omitting the policy keeps the original, unsigned write semantics.

How the signer decides what to re-sign
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Two broad strategies exist, each with different costs:

*Maintain a dependency set while the transaction runs.*  Hooks on every
``add``/``replace``/``delete`` would mark affected names, their predecessor
and successor in the NSEC order, and any delegation that contains them.
This gives a precise work list, but it duplicates DNSSEC knowledge inside
the generic transaction layer, has to reason about changes that are later
undone within the same transaction, and must treat every entry point
(including raw ``WritableVersion`` use) consistently or it silently misses
updates.

*Compare at commit time.*  dnspython's copy-on-write transaction already
retains both the previously published zone (``zone.nodes``) and the
tentative version.  The incremental signer therefore compares the two at
commit, which is when the final content is known.  The comparison is:

* the NSEC chain is rebuilt from the *tentative* authoritative name set, so
  additions, deletions and moving delegation boundaries are reflected by
  construction rather than by remembering each edit;

* an RRset is re-signed only when its rdata or TTL differs from the
  published RRset, or its existing RRSIG cannot be reused because it has
  expired, was made by a key outside the policy, or carries a different
  validity window.  An unchanged, still-valid RRset keeps its RRSIG bytes
  verbatim;

* stale RRSIGs are swept by comparing what the tentative node actually
  signs against the RRSIG rdatasets that remain, which catches deletions
  and authoritative-boundary changes without depending on edit history.

Deletions cannot be missed because the signer starts from the tentative
node map, not from a list of changed names: a name whose last business
record was removed has no node and simply is not placed on the chain, and
any surviving NSEC/RRSIG-only node is removed rather than left as a ghost.
Delegation changes are handled by recomputing the set of delegation points
(non-apex names with an NS RRset); data beneath a delegation is never
signed, the DS at the delegation point always is, and a delegation that is
removed causes the affected data to be signed again on the next commit.

The cost is a linear scan of the tentative zone per commit (cheap relative
to even a single cryptographic signature), while the number of actual
``RRset`` signing operations is proportional to the real changes, not to
the size of the zone.  On a ten-thousand-record zone, changing the value
of one existing A record re-signs that one RRset.

Atomicity
~~~~~~~~~

Signing happens inside the transaction, before any new version is
published.  If the signer raises -- including after it has already
generated some signatures -- the commit is abandoned, the write slot is
released, the previously published version is unchanged, and existing
readers keep their view.  There is no intermediate state in which unsigned
data is visible and later "topped up" with signatures.

DNSSEC Algorithms
-----------------

.. autodata:: dns.dnssec.RSAMD5
.. autodata:: dns.dnssec.DH
.. autodata:: dns.dnssec.DSA
.. autodata:: dns.dnssec.ECC
.. autodata:: dns.dnssec.RSASHA1
.. autodata:: dns.dnssec.DSANSEC3SHA1
.. autodata:: dns.dnssec.RSASHA1NSEC3SHA1
.. autodata:: dns.dnssec.RSASHA256
.. autodata:: dns.dnssec.RSASHA512
.. autodata:: dns.dnssec.ECDSAP256SHA256
.. autodata:: dns.dnssec.ECDSAP384SHA384
.. autodata:: dns.dnssec.INDIRECT
.. autodata:: dns.dnssec.PRIVATEDNS
.. autodata:: dns.dnssec.PRIVATEOID
