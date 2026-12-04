"""Tests for split nameserver routing on dns.resolver.Resolver and
dns.asyncresolver.Resolver.

Run with: python3 -I run_tests.py
"""

import asyncio
import sys
import time
import unittest

sys.path.insert(0, "/workspace")
sys.path.insert(0, "/workspace/splittest_support")

import dns.asyncresolver
import dns.flags
import dns.message
import dns.name
import dns.nameserver
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.resolver
from support import FakeNameserver, ThreadedDNSServer


def make_response(request, rcode=dns.rcode.NOERROR, answers=(), authority=()):
    """Build a response to *request*.

    *answers* and *authority* are (name_text, rdtype_text, ttl, rdata_text)
    tuples.
    """
    response = dns.message.make_response(request)
    response.set_rcode(rcode)
    response.flags |= dns.flags.RA
    for name_text, rdtype_text, ttl, rdata_text in answers:
        rrset = response.find_rrset(
            response.answer,
            dns.name.from_text(name_text),
            dns.rdataclass.IN,
            dns.rdatatype.from_text(rdtype_text),
            create=True,
        )
        rrset.add(
            dns.rdata.from_text(dns.rdataclass.IN, rdtype_text, rdata_text), ttl
        )
    for name_text, rdtype_text, ttl, rdata_text in authority:
        rrset = response.find_rrset(
            response.authority,
            dns.name.from_text(name_text),
            dns.rdataclass.IN,
            dns.rdatatype.from_text(rdtype_text),
            create=True,
        )
        rrset.add(
            dns.rdata.from_text(dns.rdataclass.IN, rdtype_text, rdata_text), ttl
        )
    return response


def qname_of(message_):
    return message_.question[0].name


class ServerFarm:
    """A collection of named in-process upstream servers."""

    def __init__(self, handlers):
        self.servers = {}
        self.nameservers = {}
        for label, handler in handlers.items():
            server = ThreadedDNSServer(handler)
            self.servers[label] = server
        self._entered = False

    def __enter__(self):
        for label, server in self.servers.items():
            server.__enter__()
            self.nameservers[label] = FakeNameserver(
                server.address[0], server.address[1]
            )
        self._entered = True
        return self

    def __exit__(self, *exc):
        for server in self.servers.values():
            server.__exit__(*exc)

    def queries_for(self, label):
        return self.servers[label].queries


def new_resolver(default_ns):
    res = dns.resolver.Resolver(configure=False)
    res.nameservers = [default_ns]
    res.timeout = 2.0
    res.lifetime = 10.0
    return res


class SplitValidationTests(unittest.TestCase):
    def setUp(self):
        self.res = dns.resolver.Resolver(configure=False)
        self.ns = FakeNameserver("127.0.0.1", 5300)
        self.absolute = dns.name.from_text("internal.")
        self.relative = dns.name.from_text("internal", None)

    def test_returns_none(self):
        result = self.res.set_split_nameservers({self.absolute: (self.ns,)})
        self.assertIsNone(result)

    def test_empty_dict_is_allowed_and_returns_none(self):
        self.res.set_split_nameservers({self.absolute: (self.ns,)})
        self.assertIsNone(self.res.set_split_nameservers({}))
        self.assertEqual(self.res._split_nameservers, {})

    def test_routes_must_be_dict(self):
        for bad in [None, [], [("a",)], "x", 42]:
            with self.assertRaises(ValueError):
                self.res.set_split_nameservers(bad)

    def test_keys_must_be_absolute_names(self):
        with self.assertRaises(ValueError):
            self.res.set_split_nameservers({self.relative: (self.ns,)})
        with self.assertRaises(ValueError):
            self.res.set_split_nameservers({"internal.": (self.ns,)})
        with self.assertRaises(ValueError):
            self.res.set_split_nameservers({42: (self.ns,)})

    def test_values_must_be_nonempty_nameserver_tuples(self):
        good_name = self.absolute
        with self.assertRaises(ValueError):
            self.res.set_split_nameservers({good_name: []})
        with self.assertRaises(ValueError):
            self.res.set_split_nameservers({good_name: [self.ns]})
        with self.assertRaises(ValueError):
            self.res.set_split_nameservers({good_name: ()})
        with self.assertRaises(ValueError):
            self.res.set_split_nameservers({good_name: ("127.0.0.1",)})
        with self.assertRaises(ValueError):
            self.res.set_split_nameservers({good_name: (self.ns, "127.0.0.1")})

    def test_failed_validation_keeps_old_config(self):
        routes = {self.absolute: (self.ns,)}
        self.res.set_split_nameservers(routes)
        before = self.res._split_nameservers
        version_before = self.res._split_nameservers_version
        # A relative Name key is rejected.
        with self.assertRaises(ValueError):
            self.res.set_split_nameservers(
                {dns.name.from_text("other", None): (self.ns,)}
            )
        # An empty tuple value is rejected.
        with self.assertRaises(ValueError):
            self.res.set_split_nameservers({self.absolute: ()})
        # A non-dict is rejected.
        with self.assertRaises(ValueError):
            self.res.set_split_nameservers([(self.absolute, (self.ns,))])
        self.assertIs(self.res._split_nameservers, before)
        self.assertEqual(
            self.res._split_nameservers_version, version_before
        )

    def test_async_resolver_has_interface(self):
        res = dns.asyncresolver.Resolver(configure=False)
        self.assertIsNone(
            res.set_split_nameservers({self.absolute: (self.ns,)})
        )


class SplitRoutingTests(unittest.TestCase):
    def test_longest_suffix_match_and_default_group(self):
        def internal_handler(request):
            return make_response(
                request,
                answers=(("host.internal.", "A", 100, "10.1.1.1"),),
            )

        def corp_handler(request):
            return make_response(
                request,
                answers=(("host.sub.corp.", "A", 100, "10.2.2.2"),),
            )

        def public_handler(request):
            return make_response(
                request,
                answers=(("example.com.", "A", 100, "203.0.113.7"),),
            )

        with ServerFarm(
            {
                "internal": internal_handler,
                "corp": corp_handler,
                "public": public_handler,
            }
        ) as farm:
            res = new_resolver(farm.nameservers["public"])
            res.set_split_nameservers(
                {
                    dns.name.from_text("internal."): (
                        farm.nameservers["internal"],
                    ),
                    dns.name.from_text("sub.corp."): (
                        farm.nameservers["corp"],
                    ),
                    dns.name.from_text("corp."): (
                        farm.nameservers["public"],
                    ),
                }
            )
            # Exact suffix match goes to internal group.
            ans = res.resolve("host.internal.", "A")
            self.assertEqual(ans[0].address, "10.1.1.1")
            self.assertEqual(
                [qname_of(q) for q in farm.queries_for("internal")],
                [dns.name.from_text("host.internal.")],
            )
            # Longest suffix: sub.corp. beats corp.
            ans = res.resolve("host.sub.corp.", "A")
            self.assertEqual(ans[0].address, "10.2.2.2")
            self.assertEqual(
                [qname_of(q) for q in farm.queries_for("corp")],
                [dns.name.from_text("host.sub.corp.")],
            )
            # No matching suffix -> ordinary nameservers.
            ans = res.resolve("example.com.", "A")
            self.assertEqual(ans[0].address, "203.0.113.7")
            self.assertEqual(
                [qname_of(q) for q in farm.queries_for("public")],
                [dns.name.from_text("example.com.")],
            )

    def test_negative_answer_does_not_switch_groups(self):
        # The internal group always says NXDOMAIN for this name; the
        # public group would answer it.  The resolver must NOT try the
        # public group.
        def nxdomain_handler(request):
            return make_response(request, rcode=dns.rcode.NXDOMAIN)

        def public_handler(request):
            return make_response(
                request, answers=(("x.internal.", "A", 100, "203.0.113.9"),)
            )

        with ServerFarm(
            {"internal": nxdomain_handler, "public": public_handler}
        ) as farm:
            res = new_resolver(farm.nameservers["public"])
            res.set_split_nameservers(
                {dns.name.from_text("internal."): (farm.nameservers["internal"],)}
            )
            with self.assertRaises(dns.resolver.NXDOMAIN):
                res.resolve("x.internal.", "A")
            # Public group must never have been contacted about this name.
            public_qs = [
                qname_of(q)
                for q in farm.queries_for("public")
                if qname_of(q) == dns.name.from_text("x.internal.")
            ]
            self.assertEqual(public_qs, [])
            self.assertGreaterEqual(len(farm.queries_for("internal")), 1)

    def test_failure_does_not_switch_groups(self):
        # Internal group always REFUSEs.  Public would answer.  Resolver
        # must keep trying only the internal group, then NoNameservers.
        def refused_handler(request):
            return make_response(request, rcode=dns.rcode.REFUSED)

        def public_handler(request):
            return make_response(
                request, answers=(("x.internal.", "A", 100, "203.0.113.9"),)
            )

        with ServerFarm(
            {"internal": refused_handler, "public": public_handler}
        ) as farm:
            res = new_resolver(farm.nameservers["public"])
            res.set_split_nameservers(
                {dns.name.from_text("internal."): (farm.nameservers["internal"],)}
            )
            with self.assertRaises(dns.resolver.NoNameservers):
                res.resolve("x.internal.", "A")
            self.assertEqual(
                [qname_of(q) for q in farm.queries_for("public")], []
            )

    def test_cross_group_cname_chain(self):
        # internal group: a.internal CNAME b.external (and includes a
        # "helpful" extra A record for b.external that must be ignored).
        # external group: authoritative A for b.external.
        def internal_handler(request):
            qn = qname_of(request)
            if qn == dns.name.from_text("a.internal."):
                return make_response(
                    request,
                    answers=(
                        ("a.internal.", "CNAME", 30, "b.external."),
                        # Untrusted cross-group glue, must be ignored.
                        ("b.external.", "A", 30, "198.51.100.1"),
                    ),
                )
            return make_response(request, rcode=dns.rcode.REFUSED)

        def external_handler(request):
            qn = qname_of(request)
            self.assertEqual(qn, dns.name.from_text("b.external."))
            return make_response(
                request, answers=(("b.external.", "A", 300, "198.51.100.77"),)
            )

        with ServerFarm(
            {"internal": internal_handler, "external": external_handler}
        ) as farm:
            res = new_resolver(farm.nameservers["external"])
            res.set_split_nameservers(
                {
                    dns.name.from_text("internal."): (
                        farm.nameservers["internal"],
                    ),
                    dns.name.from_text("external."): (
                        farm.nameservers["external"],
                    ),
                }
            )
            ans = res.resolve("a.internal.", "A")
            # The terminal A must come from the external group, not the
            # untrusted record in the internal response.
            self.assertEqual(ans[0].address, "198.51.100.77")
            self.assertEqual(ans.qname, dns.name.from_text("a.internal."))
            self.assertEqual(
                ans.canonical_name, dns.name.from_text("b.external.")
            )
            self.assertEqual(ans.rrset.name, dns.name.from_text("b.external."))
            # Both groups queried, each for the name it owns.
            self.assertEqual(
                [qname_of(q) for q in farm.queries_for("internal")],
                [dns.name.from_text("a.internal.")],
            )
            self.assertEqual(
                [qname_of(q) for q in farm.queries_for("external")],
                [dns.name.from_text("b.external.")],
            )
            # Answer section contains only adopted records: the CNAME and
            # the terminal A, nothing else.
            owners = sorted(str(r.name) for r in ans.response.answer)
            self.assertEqual(owners, ["a.internal.", "b.external."])
            for rrset in ans.response.answer:
                if rrset.rdtype == dns.rdatatype.A:
                    self.assertEqual(
                        [r.address for r in rrset], ["198.51.100.77"]
                    )

    def test_chain_uses_original_rdtype_and_class(self):
        def internal_handler(request):
            return make_response(
                request,
                answers=(("a.internal.", "CNAME", 30, "b.external."),),
            )

        def external_handler(request):
            # Assert the forwarded query keeps the original type/class.
            question = request.question[0]
            assert question.rdtype == dns.rdatatype.AAAA
            assert question.rdclass == dns.rdataclass.IN
            return make_response(
                request,
                answers=(
                    ("b.external.", "AAAA", 300, "2001:db8::1"),
                ),
            )

        with ServerFarm(
            {"internal": internal_handler, "external": external_handler}
        ) as farm:
            res = new_resolver(farm.nameservers["external"])
            res.set_split_nameservers(
                {
                    dns.name.from_text("internal."): (
                        farm.nameservers["internal"],
                    ),
                    dns.name.from_text("external."): (
                        farm.nameservers["external"],
                    ),
                }
            )
            ans = res.resolve("a.internal.", "AAAA")
            self.assertEqual(str(ans[0]), "2001:db8::1")
            self.assertEqual(ans.rdtype, dns.rdatatype.AAAA)

    def test_repeated_name_raises_chain_too_long(self):
        # a.internal -> b.external -> a.internal (loop across groups).
        def internal_handler(request):
            qn = qname_of(request)
            if qn == dns.name.from_text("a.internal."):
                return make_response(
                    request,
                    answers=(("a.internal.", "CNAME", 30, "b.external."),),
                )
            return make_response(request, rcode=dns.rcode.REFUSED)

        def external_handler(request):
            return make_response(
                request,
                answers=(("b.external.", "CNAME", 30, "a.internal."),),
            )

        with ServerFarm(
            {"internal": internal_handler, "external": external_handler}
        ) as farm:
            res = new_resolver(farm.nameservers["external"])
            res.set_split_nameservers(
                {
                    dns.name.from_text("internal."): (
                        farm.nameservers["internal"],
                    ),
                    dns.name.from_text("external."): (
                        farm.nameservers["external"],
                    ),
                }
            )
            with self.assertRaises(dns.message.ChainTooLong):
                res.resolve("a.internal.", "A")

    def test_nxdomain_continues_to_next_search_candidate(self):
        # Relative name with a search list.  First candidate NXDOMAIN,
        # second succeeds.
        def internal_handler(request):
            qn = qname_of(request)
            if qn == dns.name.from_text("host.internal."):
                return make_response(request, rcode=dns.rcode.NXDOMAIN)
            return make_response(
                request, answers=(("host.corp.", "A", 100, "10.9.9.9"),)
            )

        def corp_handler(request):
            return make_response(
                request, answers=(("host.corp.", "A", 100, "10.9.9.9"),)
            )

        with ServerFarm(
            {"internal": internal_handler, "corp": corp_handler}
        ) as farm:
            res = new_resolver(farm.nameservers["corp"])
            res.search = [
                dns.name.from_text("internal."),
                dns.name.from_text("corp."),
            ]
            res.set_split_nameservers(
                {
                    dns.name.from_text("internal."): (
                        farm.nameservers["internal"],
                    ),
                    dns.name.from_text("corp."): (farm.nameservers["corp"],),
                }
            )
            ans = res.resolve("host", "A", search=True)
            self.assertEqual(ans.qname, dns.name.from_text("host.corp."))
            self.assertEqual(ans[0].address, "10.9.9.9")

    def test_expiration_min_of_ttls(self):
        def internal_handler(request):
            return make_response(
                request,
                answers=(("a.internal.", "CNAME", 10, "b.external."),),
            )

        def external_handler(request):
            return make_response(
                request, answers=(("b.external.", "A", 300, "198.51.100.5"),)
            )

        with ServerFarm(
            {"internal": internal_handler, "external": external_handler}
        ) as farm:
            res = new_resolver(farm.nameservers["external"])
            res.set_split_nameservers(
                {
                    dns.name.from_text("internal."): (
                        farm.nameservers["internal"],
                    ),
                    dns.name.from_text("external."): (
                        farm.nameservers["external"],
                    ),
                }
            )
            before = time.time()
            ans = res.resolve("a.internal.", "A")
            # CNAME TTL 10 dominates; expiration ~= now + 10.
            self.assertLessEqual(ans.expiration, before + 10 + 1)
            self.assertGreater(ans.expiration, before + 5)

    def test_nodata_raises_noanswer_or_returns_empty(self):
        def handler(request):
            return make_response(request)  # NOERROR no data

        with ServerFarm({"only": handler}) as farm:
            res = new_resolver(farm.nameservers["only"])
            res.set_split_nameservers(
                {dns.name.from_text("zone."): (farm.nameservers["only"],)}
            )
            with self.assertRaises(dns.resolver.NoAnswer):
                res.resolve("host.zone.", "SRV")
            ans = res.resolve("host.zone.", "SRV", raise_on_no_answer=False)
            self.assertIsNone(ans.rrset)
            self.assertEqual(ans.qname, dns.name.from_text("host.zone."))


class SplitCacheTests(unittest.TestCase):
    def _two_group_farm(self):
        def internal_handler(request):
            qn = qname_of(request)
            if qn == dns.name.from_text("a.internal."):
                return make_response(
                    request,
                    answers=(("a.internal.", "CNAME", 30, "b.external."),),
                )
            return make_response(request, rcode=dns.rcode.REFUSED)

        def external_handler(request):
            return make_response(
                request, answers=(("b.external.", "A", 300, "198.51.100.77"),)
            )

        return ServerFarm(
            {"internal": internal_handler, "external": external_handler}
        )

    def _routes(self, farm, res):
        res.set_split_nameservers(
            {
                dns.name.from_text("internal."): (farm.nameservers["internal"],),
                dns.name.from_text("external."): (farm.nameservers["external"],),
            }
        )

    def test_successive_resolve_is_cache_hit(self):
        with self._two_group_farm() as farm:
            res = new_resolver(farm.nameservers["external"])
            res.cache = dns.resolver.Cache()
            self._routes(farm, res)
            ans1 = res.resolve("a.internal.", "A")
            internal_queries = len(farm.queries_for("internal"))
            external_queries = len(farm.queries_for("external"))
            ans2 = res.resolve("a.internal.", "A")
            self.assertIs(ans1, ans2)
            # No additional wire queries.
            self.assertEqual(len(farm.queries_for("internal")), internal_queries)
            self.assertEqual(len(farm.queries_for("external")), external_queries)

    def test_terminal_lookup_hits_after_alias_expires(self):
        with self._two_group_farm() as farm:
            res = new_resolver(farm.nameservers["external"])
            res.cache = dns.resolver.Cache(cleaning_interval=100000)
            self._routes(farm, res)
            chain = res.resolve("a.internal.", "A")
            self.assertEqual(chain[0].address, "198.51.100.77")
            # Expire the full-chain (alias) entry but keep the terminal.
            chain.expiration = time.time() - 1
            # Direct terminal lookup must be a cache hit even though the
            # alias has expired.
            terminal = res.resolve("b.external.", "A")
            self.assertEqual(terminal[0].address, "198.51.100.77")
            # External group not contacted again for the terminal name.
            external_qs = [
                q for q in farm.queries_for("external")
                if qname_of(q) == dns.name.from_text("b.external.")
            ]
            self.assertEqual(len(external_qs), 1)

    def test_shared_cache_does_not_leak_between_resolvers(self):
        with self._two_group_farm() as farm:
            shared = dns.resolver.Cache(cleaning_interval=100000)
            res1 = new_resolver(farm.nameservers["external"])
            res1.cache = shared
            self._routes(farm, res1)
            ans1 = res1.resolve("a.internal.", "A")
            # A second resolver, same cache, but pointing its groups at
            # different addresses (same local ports would otherwise
            # answer anyway).  Use distinct routes so its identity differs.
            res2 = dns.resolver.Resolver(configure=False)
            res2.nameservers = [farm.nameservers["external"]]
            res2.cache = shared
            res2.timeout = 2.0
            res2.lifetime = 10.0
            res2.set_split_nameservers(
                {
                    dns.name.from_text("other.internal."): (
                        farm.nameservers["internal"],
                    ),
                }
            )
            # res2 must not reuse res1's answer because the cache key
            # carries res1's identity; this name matches no res2 route and
            # the ordinary nameserver is used, which will do a fresh query.
            ans2 = res2.resolve("b.external.", "A")
            self.assertIsNot(ans1, ans2)
            self.assertEqual(ans2[0].address, "198.51.100.77")

    def test_route_update_invalidates_old_answers(self):
        with self._two_group_farm() as farm:
            res = new_resolver(farm.nameservers["external"])
            res.cache = dns.resolver.Cache(cleaning_interval=100000)
            self._routes(farm, res)
            ans1 = res.resolve("a.internal.", "A")
            internal_before = len(farm.queries_for("internal"))
            # Update the routing table (same content) -> new version.
            self._routes(farm, res)
            ans2 = res.resolve("a.internal.", "A")
            self.assertIsNot(ans1, ans2)
            # Old version could not be reused, so a fresh query happened.
            self.assertGreater(
                len(farm.queries_for("internal")), internal_before
            )

    def test_lru_cache_variant(self):
        with self._two_group_farm() as farm:
            res = new_resolver(farm.nameservers["external"])
            res.cache = dns.resolver.LRUCache(100)
            self._routes(farm, res)
            ans1 = res.resolve("a.internal.", "A")
            n = len(farm.queries_for("internal"))
            ans2 = res.resolve("a.internal.", "A")
            self.assertIs(ans1, ans2)
            self.assertEqual(len(farm.queries_for("internal")), n)
            # Terminal survives alias expiry.
            ans1.expiration = time.time() - 1
            terminal = res.resolve("b.external.", "A")
            self.assertEqual(terminal[0].address, "198.51.100.77")


class AsyncSplitTests(unittest.TestCase):
    def test_async_chain_and_cache(self):
        def internal_handler(request):
            return make_response(
                request,
                answers=(("a.internal.", "CNAME", 30, "b.external."),),
            )

        def external_handler(request):
            return make_response(
                request, answers=(("b.external.", "A", 300, "198.51.100.77"),)
            )

        async def main():
            with ServerFarm(
                {"internal": internal_handler, "external": external_handler}
            ) as farm:
                res = dns.asyncresolver.Resolver(configure=False)
                res.nameservers = [farm.nameservers["external"]]
                res.timeout = 2.0
                res.lifetime = 10.0
                res.cache = dns.resolver.Cache()
                res.set_split_nameservers(
                    {
                        dns.name.from_text("internal."): (
                            farm.nameservers["internal"],
                        ),
                        dns.name.from_text("external."): (
                            farm.nameservers["external"],
                        ),
                    }
                )
                ans1 = await res.resolve("a.internal.", "A")
                self.assertEqual(ans1[0].address, "198.51.100.77")
                self.assertEqual(
                    ans1.qname, dns.name.from_text("a.internal.")
                )
                ans2 = await res.resolve("a.internal.", "A")
                self.assertIs(ans1, ans2)
                # Direct terminal hit.
                ans1.expiration = time.time() - 1
                terminal = await res.resolve("b.external.", "A")
                self.assertEqual(terminal[0].address, "198.51.100.77")
                # Validation interface present.
                with self.assertRaises(ValueError):
                    res.set_split_nameservers(
                        {dns.name.from_text("rel", None): (
                            farm.nameservers["internal"],
                        )}
                    )

        asyncio.run(main())


if __name__ == "__main__":
    unittest.main(verbosity=2)
