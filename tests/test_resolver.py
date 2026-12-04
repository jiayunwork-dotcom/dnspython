# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

# Copyright (C) 2003-2017 Nominum, Inc.
#
# Permission to use, copy, modify, and distribute this software and its
# documentation for any purpose with or without fee is hereby granted,
# provided that the above copyright notice and this permission notice
# appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND NOMINUM DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL NOMINUM BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT
# OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

import selectors
import socket
import sys
import threading
import time
import unittest
from io import StringIO
from unittest.mock import patch

import dns.win32util
import pytest

import dns.asyncquery
import dns.asyncresolver
import dns.e164
import dns.flags
import dns.message
import dns.name
import dns.nameserver
import dns.query
import dns.quic
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import dns.reversename
import dns.tsig
import dns.tsigkeyring
import tests.util

# Some tests use a "nano nameserver" for testing.  It requires trio
# and threading, so try to import it and if it doesn't work, skip
# those tests.
try:
    from .nanonameserver import Server

    _nanonameserver_available = True
except ImportError:
    _nanonameserver_available = False

    class Server(object):
        pass


# Look for systemd-resolved, as it does dangling CNAME responses incorrectly.
#
# Currently we simply check if the nameserver is 127.0.0.53.
_systemd_resolved_present = False
try:
    _resolver = dns.resolver.Resolver()
    if _resolver.nameservers == ["127.0.0.53"]:
        _systemd_resolved_present = True
except Exception:
    pass

# Docker too!  It not only has problems with dangling CNAME, but also says NXDOMAIN when
# it should say no error no data.
_is_docker = tests.util.is_docker()


resolv_conf = """
    /t/t
# comment 1
; comment 2
domain foo
nameserver 10.0.0.1
nameserver 10.0.0.2
"""

resolv_conf_options1 = """
nameserver 10.0.0.1
nameserver 10.0.0.2
search search1 search2
options rotate timeout:1 edns0 ndots:2
"""

bad_timeout_1 = """
nameserver 10.0.0.1
nameserver 10.0.0.2
options rotate timeout
"""

bad_timeout_2 = """
nameserver 10.0.0.1
nameserver 10.0.0.2
options rotate timeout:bogus
"""

bad_ndots_1 = """
nameserver 10.0.0.1
nameserver 10.0.0.2
options rotate ndots
"""

bad_ndots_2 = """
nameserver 10.0.0.1
nameserver 10.0.0.2
options rotate ndots:bogus
"""

no_nameservers = """
options rotate
"""

unknown_and_bad_directives = """
nameserver 10.0.0.1
foo bar
bad
"""

unknown_option = """
nameserver 10.0.0.1
option foobar
"""

message_text = """id 1234
opcode QUERY
rcode NOERROR
flags QR AA RD
;QUESTION
example. IN A
;ANSWER
example. 1 IN A 10.0.0.1
;AUTHORITY
;ADDITIONAL
"""

message_text_mx = """id 1234
opcode QUERY
rcode NOERROR
flags QR AA RD
;QUESTION
example. IN MX
;ANSWER
example. 1 IN A 10.0.0.1
;AUTHORITY
;ADDITIONAL
"""

dangling_cname_0_message_text = """id 10000
opcode QUERY
rcode NOERROR
flags QR AA RD RA
;QUESTION
91.11.17.172.in-addr.arpa.none. IN PTR
;ANSWER
;AUTHORITY
;ADDITIONAL
"""

dangling_cname_1_message_text = """id 10001
opcode QUERY
rcode NOERROR
flags QR AA RD RA
;QUESTION
91.11.17.172.in-addr.arpa. IN PTR
;ANSWER
11.17.172.in-addr.arpa. 86400 IN DNAME 11.8-22.17.172.in-addr.arpa.
91.11.17.172.in-addr.arpa. 86400 IN CNAME 91.11.8-22.17.172.in-addr.arpa.
;AUTHORITY
;ADDITIONAL
"""

dangling_cname_2_message_text = """id 10002
opcode QUERY
rcode NOERROR
flags QR AA RD RA
;QUESTION
91.11.17.172.in-addr.arpa.example. IN PTR
;ANSWER
91.11.17.172.in-addr.arpa.example. 86400 IN CNAME 91.11.17.172.in-addr.arpa.base.
91.11.17.172.in-addr.arpa.base. 86400 IN CNAME 91.11.17.172.clients.example.
91.11.17.172.clients.example. 86400 IN CNAME 91-11-17-172.dynamic.example.
;AUTHORITY
;ADDITIONAL
"""


class FakeAnswer(object):
    def __init__(self, expiration):
        self.expiration = expiration


class FakeTime:
    # Mock the clock!
    def __init__(self, now=None, want_fake=True):
        if now is None:
            now = time.time()
        self.now = now
        self.saved_time = time.time
        self.want_fake = want_fake

    def __enter__(self):
        if self.want_fake:
            time.time = self.time
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        if self.want_fake:
            time.time = self.saved_time
        return False

    def time(self):
        if self.want_fake:
            return self.now
        else:
            return time.time()

    def sleep(self, offset):
        if self.want_fake:
            self.now += offset
        else:
            time.sleep(offset)


class BaseResolverTests(unittest.TestCase):
    def testRead(self):
        f = StringIO(resolv_conf)
        r = dns.resolver.Resolver(configure=False)
        r.read_resolv_conf(f)
        self.assertEqual(r.nameservers, ["10.0.0.1", "10.0.0.2"])
        self.assertEqual(r.domain, dns.name.from_text("foo"))

    def testReadOptions(self):
        f = StringIO(resolv_conf_options1)
        r = dns.resolver.Resolver(configure=False)
        r.read_resolv_conf(f)
        self.assertEqual(r.nameservers, ["10.0.0.1", "10.0.0.2"])
        self.assertTrue(r.rotate)
        self.assertEqual(r.timeout, 1)
        self.assertEqual(r.ndots, 2)
        self.assertEqual(r.edns, 0)
        self.assertEqual(r.payload, dns.message.DEFAULT_EDNS_PAYLOAD)

    def testReadOptionsBadTimeouts(self):
        f = StringIO(bad_timeout_1)
        r = dns.resolver.Resolver(configure=False)
        r.read_resolv_conf(f)
        # timeout should still be default
        self.assertEqual(r.timeout, 2.0)
        f = StringIO(bad_timeout_2)
        r = dns.resolver.Resolver(configure=False)
        r.read_resolv_conf(f)
        # timeout should still be default
        self.assertEqual(r.timeout, 2.0)

    def testReadOptionsBadNdots(self):
        f = StringIO(bad_ndots_1)
        r = dns.resolver.Resolver(configure=False)
        r.read_resolv_conf(f)
        # ndots should still be default
        self.assertEqual(r.ndots, None)
        f = StringIO(bad_ndots_2)
        r = dns.resolver.Resolver(configure=False)
        r.read_resolv_conf(f)
        # ndots should still be default
        self.assertEqual(r.ndots, None)

    def testReadNoNameservers(self):
        f = StringIO(no_nameservers)
        r = dns.resolver.Resolver(configure=False)
        with self.assertRaises(dns.resolver.NoResolverConfiguration):
            r.read_resolv_conf(f)

    def testReadUnknownDirective(self):
        # The real test here is ignoring the unknown directive and the bad
        # directive.
        f = StringIO(unknown_and_bad_directives)
        r = dns.resolver.Resolver(configure=False)
        r.read_resolv_conf(f)
        self.assertEqual(r.nameservers, ["10.0.0.1"])

    def testReadUnknownOption(self):
        # The real test here is ignoring the unknown option
        f = StringIO(unknown_option)
        r = dns.resolver.Resolver(configure=False)
        r.read_resolv_conf(f)
        self.assertEqual(r.nameservers, ["10.0.0.1"])

    def testCacheExpiration(self):
        with FakeTime() as fake_time:
            message = dns.message.from_text(message_text)
            name = dns.name.from_text("example.")
            answer = dns.resolver.Answer(
                name, dns.rdatatype.A, dns.rdataclass.IN, message
            )
            cache = dns.resolver.Cache()
            cache.put((name, dns.rdatatype.A, dns.rdataclass.IN), answer)
            fake_time.sleep(2)
            self.assertTrue(
                cache.get((name, dns.rdatatype.A, dns.rdataclass.IN)) is None
            )

    def testCacheCleaning(self):
        with FakeTime() as fake_time:
            message = dns.message.from_text(message_text)
            name = dns.name.from_text("example.")
            answer = dns.resolver.Answer(
                name, dns.rdatatype.A, dns.rdataclass.IN, message
            )
            cache = dns.resolver.Cache(cleaning_interval=1.0)
            cache.put((name, dns.rdatatype.A, dns.rdataclass.IN), answer)
            fake_time.sleep(2)
            cache._maybe_clean()
            self.assertTrue(
                cache.data.get((name, dns.rdatatype.A, dns.rdataclass.IN)) is None
            )

    def testCacheNonCleaning(self):
        with FakeTime() as fake_time:
            message = dns.message.from_text(message_text)
            name = dns.name.from_text("example.")
            answer = dns.resolver.Answer(
                name, dns.rdatatype.A, dns.rdataclass.IN, message
            )
            # override TTL as we're testing non-cleaning
            answer.expiration = fake_time.time() + 100
            cache = dns.resolver.Cache(cleaning_interval=1.0)
            cache.put((name, dns.rdatatype.A, dns.rdataclass.IN), answer)
            fake_time.sleep(1.1)
            self.assertEqual(
                cache.get((name, dns.rdatatype.A, dns.rdataclass.IN)), answer
            )

    def testIndexErrorOnEmptyRRsetAccess(self):
        def bad():
            message = dns.message.from_text(message_text_mx)
            name = dns.name.from_text("example.")
            answer = dns.resolver.Answer(
                name, dns.rdatatype.MX, dns.rdataclass.IN, message
            )
            return answer[0]

        self.assertRaises(IndexError, bad)

    def testIndexErrorOnEmptyRRsetDelete(self):
        def bad():
            message = dns.message.from_text(message_text_mx)
            name = dns.name.from_text("example.")
            answer = dns.resolver.Answer(
                name, dns.rdatatype.MX, dns.rdataclass.IN, message
            )
            del answer[0]

        self.assertRaises(IndexError, bad)

    def testRRsetDelete(self):
        message = dns.message.from_text(message_text)
        name = dns.name.from_text("example.")
        answer = dns.resolver.Answer(name, dns.rdatatype.A, dns.rdataclass.IN, message)
        del answer[0]
        self.assertEqual(len(answer), 0)

    def testLRUReplace(self):
        cache = dns.resolver.LRUCache(4)
        for i in range(0, 5):
            name = dns.name.from_text("example%d." % i)
            answer = FakeAnswer(time.time() + 1)
            cache.put((name, dns.rdatatype.A, dns.rdataclass.IN), answer)
        for i in range(0, 5):
            name = dns.name.from_text("example%d." % i)
            if i == 0:
                self.assertTrue(
                    cache.get((name, dns.rdatatype.A, dns.rdataclass.IN)) is None
                )
            else:
                self.assertTrue(
                    not cache.get((name, dns.rdatatype.A, dns.rdataclass.IN)) is None
                )

    def testLRUDoesLRU(self):
        cache = dns.resolver.LRUCache(4)
        for i in range(0, 4):
            name = dns.name.from_text("example%d." % i)
            answer = FakeAnswer(time.time() + 1)
            cache.put((name, dns.rdatatype.A, dns.rdataclass.IN), answer)
        name = dns.name.from_text("example0.")
        cache.get((name, dns.rdatatype.A, dns.rdataclass.IN))
        # The LRU is now example1.
        name = dns.name.from_text("example4.")
        answer = FakeAnswer(time.time() + 1)
        cache.put((name, dns.rdatatype.A, dns.rdataclass.IN), answer)
        for i in range(0, 5):
            name = dns.name.from_text("example%d." % i)
            if i == 1:
                self.assertTrue(
                    cache.get((name, dns.rdatatype.A, dns.rdataclass.IN)) is None
                )
            else:
                self.assertTrue(
                    not cache.get((name, dns.rdatatype.A, dns.rdataclass.IN)) is None
                )

    def testLRUExpiration(self):
        with FakeTime() as fake_time:
            cache = dns.resolver.LRUCache(4)
            for i in range(0, 4):
                name = dns.name.from_text("example%d." % i)
                answer = FakeAnswer(time.time() + 1)
                cache.put((name, dns.rdatatype.A, dns.rdataclass.IN), answer)
            fake_time.sleep(2)
            for i in range(0, 4):
                name = dns.name.from_text("example%d." % i)
                self.assertTrue(
                    cache.get((name, dns.rdatatype.A, dns.rdataclass.IN)) is None
                )

    def test_cache_flush(self):
        name1 = dns.name.from_text("name1")
        name2 = dns.name.from_text("name2")
        name3 = dns.name.from_text("name3")
        basic_cache = dns.resolver.Cache()
        lru_cache = dns.resolver.LRUCache(100)
        for cache in [basic_cache, lru_cache]:
            answer1 = FakeAnswer(time.time() + 10)
            answer2 = FakeAnswer(time.time() + 10)
            cache.put((name1, dns.rdatatype.A, dns.rdataclass.IN), answer1)
            cache.put((name2, dns.rdatatype.A, dns.rdataclass.IN), answer2)
            canswer = cache.get((name1, dns.rdatatype.A, dns.rdataclass.IN))
            self.assertTrue(canswer is answer1)
            canswer = cache.get((name2, dns.rdatatype.A, dns.rdataclass.IN))
            self.assertTrue(canswer is answer2)
            # explicit flush of nonexistent key, just to exercise the branch
            cache.flush((name3, dns.rdatatype.A, dns.rdataclass.IN))
            canswer = cache.get((name1, dns.rdatatype.A, dns.rdataclass.IN))
            self.assertTrue(canswer is answer1)
            canswer = cache.get((name2, dns.rdatatype.A, dns.rdataclass.IN))
            self.assertTrue(canswer is answer2)
            # explicit flush
            cache.flush((name1, dns.rdatatype.A, dns.rdataclass.IN))
            canswer = cache.get((name1, dns.rdatatype.A, dns.rdataclass.IN))
            self.assertTrue(canswer is None)
            canswer = cache.get((name2, dns.rdatatype.A, dns.rdataclass.IN))
            self.assertTrue(canswer is answer2)
            # flush all
            cache.flush()
            canswer = cache.get((name1, dns.rdatatype.A, dns.rdataclass.IN))
            self.assertTrue(canswer is None)
            canswer = cache.get((name2, dns.rdatatype.A, dns.rdataclass.IN))
            self.assertTrue(canswer is None)

    def test_LRUCache_set_max_size(self):
        cache = dns.resolver.LRUCache(4)
        self.assertEqual(cache.max_size, 4)
        cache.set_max_size(0)
        self.assertEqual(cache.max_size, 1)

    def test_LRUCache_overwrite(self):
        def on_lru_list(cache, key, value):
            cnode = cache.sentinel.next
            while cnode != cache.sentinel:
                if cnode.key == key and cnode.value is value:
                    return True
                cnode = cnode.next
            return False

        cache = dns.resolver.LRUCache(4)
        answer1 = FakeAnswer(time.time() + 10)
        answer2 = FakeAnswer(time.time() + 10)
        key = (dns.name.from_text("key."), dns.rdatatype.A, dns.rdataclass.IN)
        cache.put(key, answer1)
        canswer = cache.get(key)
        self.assertTrue(canswer is answer1)
        self.assertTrue(on_lru_list(cache, key, answer1))
        cache.put(key, answer2)
        canswer = cache.get(key)
        self.assertTrue(canswer is answer2)
        self.assertFalse(on_lru_list(cache, key, answer1))
        self.assertTrue(on_lru_list(cache, key, answer2))

    def test_cache_stats(self):
        caches = [dns.resolver.Cache(), dns.resolver.LRUCache(4)]
        key1 = (dns.name.from_text("key1."), dns.rdatatype.A, dns.rdataclass.IN)
        key2 = (dns.name.from_text("key2."), dns.rdatatype.A, dns.rdataclass.IN)
        for cache in caches:
            answer1 = FakeAnswer(time.time() + 10)
            answer2 = FakeAnswer(10)  # expired!
            a = cache.get(key1)
            self.assertIsNone(a)
            self.assertEqual(cache.hits(), 0)
            self.assertEqual(cache.misses(), 1)
            if isinstance(cache, dns.resolver.LRUCache):
                self.assertEqual(cache.get_hits_for_key(key1), 0)
            cache.put(key1, answer1)
            a = cache.get(key1)
            self.assertIs(a, answer1)
            self.assertEqual(cache.hits(), 1)
            self.assertEqual(cache.misses(), 1)
            if isinstance(cache, dns.resolver.LRUCache):
                self.assertEqual(cache.get_hits_for_key(key1), 1)
            cache.put(key2, answer2)
            a = cache.get(key2)
            self.assertIsNone(a)
            self.assertEqual(cache.hits(), 1)
            self.assertEqual(cache.misses(), 2)
            if isinstance(cache, dns.resolver.LRUCache):
                self.assertEqual(cache.get_hits_for_key(key2), 0)
            stats = cache.get_statistics_snapshot()
            self.assertEqual(stats.hits, 1)
            self.assertEqual(stats.misses, 2)
            cache.reset_statistics()
            stats = cache.get_statistics_snapshot()
            self.assertEqual(stats.hits, 0)
            self.assertEqual(stats.misses, 0)

    def testEmptyAnswerSection(self):
        # TODO: dangling_cname_0_message_text was the only sample message
        #       with an empty answer section. Other than that it doesn't
        #       apply.
        message = dns.message.from_text(dangling_cname_0_message_text)
        name = dns.name.from_text("example.")
        answer = dns.resolver.Answer(name, dns.rdatatype.A, dns.rdataclass.IN, message)

        def test_python_internal_truth(answer):
            if answer:
                return True
            else:
                return False

        self.assertFalse(test_python_internal_truth(answer))
        for a in answer:
            pass

    def testSearchListsRelative(self):
        res = dns.resolver.Resolver(configure=False)
        res.domain = dns.name.from_text("example")
        res.search = [dns.name.from_text(x) for x in ["dnspython.org", "dnspython.net"]]
        qname = dns.name.from_text("www", None)
        qnames = res._get_qnames_to_try(qname, True)
        self.assertEqual(
            qnames,
            [
                dns.name.from_text(x)
                for x in ["www.dnspython.org", "www.dnspython.net", "www."]
            ],
        )
        qnames = res._get_qnames_to_try(qname, False)
        self.assertEqual(qnames, [dns.name.from_text("www.")])
        qnames = res._get_qnames_to_try(qname, None)
        self.assertEqual(qnames, [dns.name.from_text("www.")])
        #
        # Now change search default on resolver to True
        #
        res.use_search_by_default = True
        qnames = res._get_qnames_to_try(qname, None)
        self.assertEqual(
            qnames,
            [
                dns.name.from_text(x)
                for x in ["www.dnspython.org", "www.dnspython.net", "www."]
            ],
        )
        #
        # Now test ndots
        #
        qname = dns.name.from_text("a.b", None)
        res.ndots = 1
        qnames = res._get_qnames_to_try(qname, True)
        self.assertEqual(
            qnames,
            [
                dns.name.from_text(x)
                for x in ["a.b", "a.b.dnspython.org", "a.b.dnspython.net"]
            ],
        )
        res.ndots = 2
        qnames = res._get_qnames_to_try(qname, True)
        self.assertEqual(
            qnames,
            [
                dns.name.from_text(x)
                for x in ["a.b.dnspython.org", "a.b.dnspython.net", "a.b"]
            ],
        )
        qname = dns.name.from_text("a.b.c", None)
        qnames = res._get_qnames_to_try(qname, True)
        self.assertEqual(
            qnames,
            [
                dns.name.from_text(x)
                for x in ["a.b.c", "a.b.c.dnspython.org", "a.b.c.dnspython.net"]
            ],
        )

    def testSearchListsAbsolute(self):
        res = dns.resolver.Resolver(configure=False)
        qname = dns.name.from_text("absolute")
        qnames = res._get_qnames_to_try(qname, True)
        self.assertEqual(qnames, [qname])
        qnames = res._get_qnames_to_try(qname, False)
        self.assertEqual(qnames, [qname])
        qnames = res._get_qnames_to_try(qname, None)
        self.assertEqual(qnames, [qname])

    def testUseEDNS(self):
        r = dns.resolver.Resolver(configure=False)
        r.use_edns(None)
        self.assertEqual(r.edns, -1)
        r.use_edns(False)
        self.assertEqual(r.edns, -1)
        r.use_edns(True)
        self.assertEqual(r.edns, 0)

    def testSetFlags(self):
        flags = dns.flags.CD | dns.flags.RD
        r = dns.resolver.Resolver(configure=False)
        r.set_flags(flags)
        self.assertEqual(r.flags, flags)

    def testUseTSIG(self):
        keyring = dns.tsigkeyring.from_text({"keyname.": "NjHwPsMKjdN++dOfE5iAiQ=="})
        r = dns.resolver.Resolver(configure=False)
        r.use_tsig(keyring)
        self.assertEqual(r.keyring, keyring)
        self.assertEqual(r.keyname, None)
        self.assertEqual(r.keyalgorithm, dns.tsig.default_algorithm)


keyname = dns.name.from_text("keyname")


@unittest.skipIf(not tests.util.is_internet_reachable(), "Internet not reachable")
class LiveResolverTests(unittest.TestCase):
    @tests.util.retry_on_timeout
    def testZoneForName1(self):
        name = dns.name.from_text("www.dnspython.org.")
        ezname = dns.name.from_text("dnspython.org.")
        zname = dns.resolver.zone_for_name(name)
        self.assertEqual(zname, ezname)

    @tests.util.retry_on_timeout
    def testZoneForName2(self):
        name = dns.name.from_text("a.b.www.dnspython.org.")
        ezname = dns.name.from_text("dnspython.org.")
        zname = dns.resolver.zone_for_name(name)
        self.assertEqual(zname, ezname)

    @tests.util.retry_on_timeout
    def testZoneForName3(self):
        ezname = dns.name.from_text("dnspython.org.")
        zname = dns.resolver.zone_for_name("dnspython.org.")
        self.assertEqual(zname, ezname)

    def testZoneForName4(self):
        def bad():
            name = dns.name.from_text("dnspython.org", None)
            dns.resolver.zone_for_name(name)

        self.assertRaises(dns.resolver.NotAbsolute, bad)

    @tests.util.retry_on_timeout
    def testResolve(self):
        answer = dns.resolver.resolve("dns.google.", "A")
        seen = set([rdata.address for rdata in answer])
        self.assertTrue("8.8.8.8" in seen)
        self.assertTrue("8.8.4.4" in seen)

    @tests.util.retry_on_timeout
    def testResolveTCP(self):
        answer = dns.resolver.resolve("dns.google.", "A", tcp=True)
        seen = set([rdata.address for rdata in answer])
        self.assertTrue("8.8.8.8" in seen)
        self.assertTrue("8.8.4.4" in seen)

    @tests.util.retry_on_timeout
    def testResolveAddress(self):
        answer = dns.resolver.resolve_address("8.8.8.8")
        dnsgoogle = dns.name.from_text("dns.google.")
        self.assertEqual(answer[0].target, dnsgoogle)

    @tests.util.retry_on_timeout
    def testResolveName(self):
        answers = dns.resolver.resolve_name("dns.google.")
        seen = set(answers.addresses())
        self.assertEqual(len(seen), 4)
        self.assertIn("8.8.8.8", seen)
        self.assertIn("8.8.4.4", seen)
        self.assertIn("2001:4860:4860::8844", seen)
        self.assertIn("2001:4860:4860::8888", seen)

        answers = dns.resolver.resolve_name("dns.google.", socket.AF_INET)
        seen = set(answers.addresses())
        self.assertEqual(len(seen), 2)
        self.assertIn("8.8.8.8", seen)
        self.assertIn("8.8.4.4", seen)

        answers = dns.resolver.resolve_name("dns.google.", socket.AF_INET6)
        seen = set(answers.addresses())
        self.assertEqual(len(seen), 2)
        self.assertIn("2001:4860:4860::8844", seen)
        self.assertIn("2001:4860:4860::8888", seen)

        with self.assertRaises(dns.resolver.NXDOMAIN):
            dns.resolver.resolve_name("nxdomain.dnspython.org")

        if not _is_docker:
            # We skip docker as it says NXDOMAIN!
            with self.assertRaises(dns.resolver.NoAnswer):
                dns.resolver.resolve_name(dns.reversename.from_address("8.8.8.8"))

    @tests.util.retry_on_timeout
    @patch.object(dns.message.Message, "use_edns")
    def testResolveEdnsOptions(self, message_use_edns_mock):
        resolver = dns.resolver.Resolver()
        options = [dns.edns.ECSOption("1.1.1.1")]
        resolver.use_edns(True, options=options)
        resolver.resolve("dns.google.", "A")
        assert {"options": options} in message_use_edns_mock.call_args

    @tests.util.retry_on_timeout
    def testResolveNodataException(self):
        def bad():
            dns.resolver.resolve("dnspython.org.", "SRV")

        self.assertRaises(dns.resolver.NoAnswer, bad)

    @tests.util.retry_on_timeout
    def testResolveNodataAnswer(self):
        qname = dns.name.from_text("dnspython.org")
        qclass = dns.rdataclass.from_text("IN")
        qtype = dns.rdatatype.from_text("SRV")
        answer = dns.resolver.resolve(qname, qtype, raise_on_no_answer=False)
        self.assertRaises(
            KeyError,
            lambda: answer.response.find_rrset(
                answer.response.answer, qname, qclass, qtype
            ),
        )

    @tests.util.retry_on_timeout
    def testResolveNXDOMAIN(self):
        qname = dns.name.from_text("nxdomain.dnspython.org")
        qclass = dns.rdataclass.from_text("IN")
        qtype = dns.rdatatype.from_text("A")

        def bad():
            answer = dns.resolver.resolve(qname, qtype)

        try:
            dns.resolver.resolve(qname, qtype)
            self.assertTrue(False)  # should not happen!
        except dns.resolver.NXDOMAIN as nx:
            self.assertIn(qname, nx.qnames())
            self.assertGreaterEqual(len(nx.responses()), 1)

    @unittest.skipIf(not tests.util.have_ipv4(), "IPv4 not reachable")
    @tests.util.retry_on_timeout
    def testResolveCacheHit(self):
        res = dns.resolver.Resolver(configure=False)
        res.nameservers = ["8.8.8.8"]
        res.cache = dns.resolver.Cache()
        answer1 = res.resolve("dns.google.", "A")
        seen = set([rdata.address for rdata in answer1])
        self.assertIn("8.8.8.8", seen)
        self.assertIn("8.8.4.4", seen)
        answer2 = res.resolve("dns.google.", "A")
        self.assertIs(answer2, answer1)

    @unittest.skipIf(not tests.util.have_ipv4(), "IPv4 not reachable")
    @tests.util.retry_on_timeout
    def testTLSNameserver(self):
        res = dns.resolver.Resolver(configure=False)
        res.nameservers = [dns.nameserver.DoTNameserver("8.8.8.8", 853)]
        answer = res.resolve("dns.google.", "A")
        seen = set([rdata.address for rdata in answer])
        self.assertIn("8.8.8.8", seen)
        self.assertIn("8.8.4.4", seen)

    @unittest.skipIf(
        not (tests.util.have_ipv4() and dns.quic.have_quic),
        "IPv4 not reachable or QUIC not available",
    )
    @tests.util.retry_on_timeout
    def testQuicNameserver(self):
        res = dns.resolver.Resolver(configure=False)
        res.nameservers = [dns.nameserver.DoQNameserver("94.140.14.14", 784)]
        answer = res.resolve("dns.adguard.com.", "A")
        seen = set([rdata.address for rdata in answer])
        self.assertIn("94.140.14.14", seen)
        self.assertIn("94.140.15.15", seen)

    @unittest.skipIf(not tests.util.have_ipv4(), "IPv4 not reachable")
    @tests.util.retry_on_timeout
    def testResolveAtAddress(self):
        answer = dns.resolver.resolve_at("8.8.8.8", "dns.google.", "A")
        seen = set([rdata.address for rdata in answer])
        self.assertIn("8.8.8.8", seen)
        self.assertIn("8.8.4.4", seen)

    @unittest.skipIf(not tests.util.have_ipv4(), "IPv4 not reachable")
    @tests.util.retry_on_timeout
    def testResolveAtName(self):
        answer = dns.resolver.resolve_at(
            "dns.google", "dns.google.", "A", family=socket.AF_INET
        )
        seen = set([rdata.address for rdata in answer])
        self.assertIn("8.8.8.8", seen)
        self.assertIn("8.8.4.4", seen)

    @tests.util.retry_on_timeout
    def testCanonicalNameNoCNAME(self):
        cname = dns.name.from_text("www.google.com")
        self.assertEqual(dns.resolver.canonical_name("www.google.com"), cname)

    @tests.util.retry_on_timeout
    def testCanonicalNameCNAME(self):
        name = dns.name.from_text("www.dnspython.org")
        cname = dns.name.from_text("dmfrjf4ips8xa.cloudfront.net")
        self.assertEqual(dns.resolver.canonical_name(name), cname)

    @unittest.skipIf(
        _systemd_resolved_present or _is_docker, "systemd-resolved or docker in use"
    )
    @tests.util.retry_on_timeout
    def testCanonicalNameDangling(self):
        name = dns.name.from_text("dangling-cname.dnspython.org")
        cname = dns.name.from_text("dangling-target.dnspython.org")
        self.assertEqual(dns.resolver.canonical_name(name), cname)

    def testNameserverSetting(self):
        res = dns.resolver.Resolver(configure=False)
        ns = ["1.2.3.4", "::1", "https://ns.example"]
        res.nameservers = ns[:]
        self.assertEqual(res.nameservers, ns)
        for ns in ["999.999.999.999", "ns.example.", "bogus://ns.example"]:
            with self.assertRaises(ValueError):
                res.nameservers = [ns]


class NXDOMAINExceptionTestCase(unittest.TestCase):
    # pylint: disable=broad-except

    def test_nxdomain_compatible(self):
        n1 = dns.name.Name(("a", "b", ""))
        n2 = dns.name.Name(("a", "b", "s", ""))

        try:
            raise dns.resolver.NXDOMAIN
        except dns.exception.DNSException as e:
            self.assertEqual(e.args, (e.__doc__,))
            self.assertTrue(("kwargs" in dir(e)))
            self.assertEqual(str(e), e.__doc__, str(e))
            self.assertTrue(("qnames" not in e.kwargs))
            self.assertTrue(("responses" not in e.kwargs))

        try:
            raise dns.resolver.NXDOMAIN("errmsg")
        except dns.exception.DNSException as e:
            self.assertEqual(e.args, ("errmsg",))
            self.assertTrue(("kwargs" in dir(e)))
            self.assertEqual(str(e), "errmsg", str(e))
            self.assertTrue(("qnames" not in e.kwargs))
            self.assertTrue(("responses" not in e.kwargs))

        try:
            raise dns.resolver.NXDOMAIN("errmsg", -1)
        except dns.exception.DNSException as e:
            self.assertEqual(e.args, ("errmsg", -1))
            self.assertTrue(("kwargs" in dir(e)))
            self.assertEqual(str(e), "('errmsg', -1)", str(e))
            self.assertTrue(("qnames" not in e.kwargs))
            self.assertTrue(("responses" not in e.kwargs))

        try:
            raise dns.resolver.NXDOMAIN(qnames=None)
        except Exception as e:
            self.assertTrue((isinstance(e, AttributeError)))

        try:
            raise dns.resolver.NXDOMAIN(qnames=n1)
        except Exception as e:
            self.assertTrue((isinstance(e, AttributeError)))

        try:
            raise dns.resolver.NXDOMAIN(qnames=[])
        except Exception as e:
            self.assertTrue((isinstance(e, AttributeError)))

        try:
            raise dns.resolver.NXDOMAIN(qnames=[n1])
        except dns.exception.DNSException as e:
            MSG = "The DNS query name does not exist: a.b."
            self.assertEqual(e.args, (MSG,), repr(e.args))
            self.assertTrue(("kwargs" in dir(e)))
            self.assertEqual(str(e), MSG, str(e))
            self.assertTrue(("qnames" in e.kwargs))
            self.assertEqual(e.kwargs["qnames"], [n1])
            self.assertTrue(("responses" in e.kwargs))
            self.assertEqual(e.kwargs["responses"], {})

        try:
            raise dns.resolver.NXDOMAIN(qnames=[n2, n1])
        except dns.resolver.NXDOMAIN as e:
            e0 = dns.resolver.NXDOMAIN("errmsg")
            e = e0 + e
            MSG = "None of DNS query names exist: a.b.s., a.b."
            self.assertEqual(e.args, (MSG,), repr(e.args))
            self.assertTrue(("kwargs" in dir(e)))
            self.assertEqual(str(e), MSG, str(e))
            self.assertTrue(("qnames" in e.kwargs))
            self.assertEqual(e.kwargs["qnames"], [n2, n1])
            self.assertTrue(("responses" in e.kwargs))
            self.assertEqual(e.kwargs["responses"], {})

        try:
            raise dns.resolver.NXDOMAIN(qnames=[n1], responses=["r1.1"])
        except Exception as e:
            self.assertTrue((isinstance(e, AttributeError)))

        try:
            raise dns.resolver.NXDOMAIN(qnames=[n1], responses={n1: "r1.1"})
        except dns.resolver.NXDOMAIN as e:
            MSG = "The DNS query name does not exist: a.b."
            self.assertEqual(e.args, (MSG,), repr(e.args))
            self.assertTrue(("kwargs" in dir(e)))
            self.assertEqual(str(e), MSG, str(e))
            self.assertTrue(("qnames" in e.kwargs))
            self.assertEqual(e.kwargs["qnames"], [n1])
            self.assertTrue(("responses" in e.kwargs))
            self.assertEqual(e.kwargs["responses"], {n1: "r1.1"})

    def test_nxdomain_merge(self):
        n1 = dns.name.Name(("a", "b", ""))
        n2 = dns.name.Name(("a", "b", ""))
        n3 = dns.name.Name(("a", "b", "c", ""))
        n4 = dns.name.Name(("a", "b", "d", ""))
        responses1 = {n1: "r1.1", n2: "r1.2", n4: "r1.4"}
        qnames1 = [n1, n4]  # n2 == n1
        responses2 = {n2: "r2.2", n3: "r2.3"}
        qnames2 = [n2, n3]
        e0 = dns.resolver.NXDOMAIN()
        e1 = dns.resolver.NXDOMAIN(qnames=qnames1, responses=responses1)
        e2 = dns.resolver.NXDOMAIN(qnames=qnames2, responses=responses2)
        e = e1 + e0 + e2
        self.assertRaises(AttributeError, lambda: e0 + e0)
        self.assertEqual(e.kwargs["qnames"], [n1, n4, n3], repr(e.kwargs["qnames"]))
        self.assertTrue(e.kwargs["responses"][n1].startswith("r2."))
        self.assertTrue(e.kwargs["responses"][n2].startswith("r2."))
        self.assertTrue(e.kwargs["responses"][n3].startswith("r2."))
        self.assertTrue(e.kwargs["responses"][n4].startswith("r1."))

    def test_nxdomain_canonical_name(self):
        cname1 = "91.11.8-22.17.172.in-addr.arpa."
        cname2 = "91-11-17-172.dynamic.example."
        message0 = dns.message.from_text(dangling_cname_0_message_text)
        message1 = dns.message.from_text(dangling_cname_1_message_text)
        message2 = dns.message.from_text(dangling_cname_2_message_text)
        qname0 = message0.question[0].name
        qname1 = message1.question[0].name
        qname2 = message2.question[0].name
        responses = {qname0: message0, qname1: message1, qname2: message2}
        eX = dns.resolver.NXDOMAIN()
        e0 = dns.resolver.NXDOMAIN(qnames=[qname0], responses=responses)
        e1 = dns.resolver.NXDOMAIN(qnames=[qname0, qname1, qname2], responses=responses)
        e2 = dns.resolver.NXDOMAIN(qnames=[qname0, qname2, qname1], responses=responses)
        self.assertRaises(TypeError, lambda: eX.canonical_name)
        self.assertEqual(e0.canonical_name, qname0)
        self.assertEqual(e1.canonical_name, dns.name.from_text(cname1))
        self.assertEqual(e2.canonical_name, dns.name.from_text(cname2))


class ResolverMiscTestCase(unittest.TestCase):
    if sys.platform != "win32":

        def test_read_nonexistent_config(self):
            res = dns.resolver.Resolver(configure=False)
            pathname = "/etc/nonexistent-resolv.conf"
            self.assertRaises(
                dns.resolver.NoResolverConfiguration,
                lambda: res.read_resolv_conf(pathname),
            )

    def test_compute_timeout(self):
        res = dns.resolver.Resolver(configure=False)
        now = time.time()
        self.assertRaises(
            dns.resolver.Timeout, lambda: res._compute_timeout(now + 10000)
        )
        self.assertRaises(dns.resolver.Timeout, lambda: res._compute_timeout(0))
        # not raising is the test
        res._compute_timeout(now + 0.5)

    if sys.platform == "win32":

        def test_configure_win32_domain(self):
            n = dns.name.from_text("home.")
            self.assertEqual(n, dns.win32util._config_domain("home"))
            self.assertEqual(n, dns.win32util._config_domain(".home"))

        def test_set_config_method(self):
            from dns.win32util import set_config_method, ConfigMethod
            self.assertNotEqual(dns.win32util._config_method, dns.win32util.ConfigMethod.Win32)
            dns.win32util.set_config_method(dns.win32util.ConfigMethod.Win32)
            self.assertEqual(dns.win32util._config_method, dns.win32util.ConfigMethod.Win32)

class ResolverNameserverValidTypeTestCase(unittest.TestCase):
    def test_set_nameservers_to_list(self):
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = ["1.2.3.4"]
        self.assertEqual(resolver.nameservers, ["1.2.3.4"])

    def test_set_namservers_to_empty_list(self):
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = []
        self.assertEqual(resolver.nameservers, [])

    def test_set_nameservers_invalid_type(self):
        resolver = dns.resolver.Resolver(configure=False)
        invalid_nameservers = [
            None,
            "1.2.3.4",
            1234,
            (1, 2, 3, 4),
            {"invalid": "nameserver"},
        ]
        for invalid_nameserver in invalid_nameservers:
            with self.assertRaises(ValueError):
                resolver.nameservers = invalid_nameserver


class NaptrNanoNameserver(Server):
    def handle(self, request):
        response = dns.message.make_response(request.message)
        response.set_rcode(dns.rcode.REFUSED)
        response.flags |= dns.flags.RA
        try:
            zero_subdomain = dns.e164.from_e164("0")
            if request.qname.is_subdomain(zero_subdomain):
                response.set_rcode(dns.rcode.NXDOMAIN)
                response.flags |= dns.flags.AA
            elif (
                request.qtype == dns.rdatatype.NAPTR
                and request.qclass == dns.rdataclass.IN
            ):
                rrs = dns.rrset.from_text(
                    request.qname, 300, "IN", "NAPTR", '0 0 "" "" "" .'
                )
                response.answer.append(rrs)
                response.set_rcode(dns.rcode.NOERROR)
                response.flags |= dns.flags.AA
        except Exception:
            pass
        return response


@unittest.skipIf(
    not (tests.util.is_internet_reachable() and _nanonameserver_available),
    "Internet and NanoAuth required",
)
class NanoTests(unittest.TestCase):
    def testE164Query(self):
        with NaptrNanoNameserver() as na:
            res = dns.resolver.Resolver(configure=False)
            res.port = na.udp_address[1]
            res.nameservers = [na.udp_address[0]]
            answer = dns.e164.query("1650551212", ["e164.arpa"], res)
            self.assertEqual(answer[0].order, 0)
            self.assertEqual(answer[0].preference, 0)
            self.assertEqual(answer[0].flags, b"")
            self.assertEqual(answer[0].service, b"")
            self.assertEqual(answer[0].regexp, b"")
            self.assertEqual(answer[0].replacement, dns.name.root)
            with self.assertRaises(dns.resolver.NXDOMAIN):
                dns.e164.query("0123456789", ["e164.arpa"], res)


class AlwaysType3NXDOMAINNanoNameserver(Server):
    def handle(self, request):
        response = dns.message.make_response(request.message)
        response.set_rcode(dns.rcode.NXDOMAIN)
        response.flags |= dns.flags.RA
        return response


class AlwaysNXDOMAINNanoNameserver(Server):
    def handle(self, request):
        response = dns.message.make_response(request.message)
        response.set_rcode(dns.rcode.NXDOMAIN)
        response.flags |= dns.flags.RA
        origin = dns.name.from_text("example.")
        soa_rrset = response.find_rrset(
            response.authority,
            origin,
            dns.rdataclass.IN,
            dns.rdatatype.SOA,
            create=True,
        )
        rdata = dns.rdata.from_text("IN", "SOA", "ns.example. root.example. 1 2 3 4 5")
        soa_rrset.add(rdata)
        soa_rrset.update_ttl(300)
        return response


class AlwaysNoErrorNoDataNanoNameserver(Server):
    def handle(self, request):
        response = dns.message.make_response(request.message)
        response.set_rcode(dns.rcode.NOERROR)
        response.flags |= dns.flags.RA
        origin = dns.name.from_text("example.")
        soa_rrset = response.find_rrset(
            response.authority,
            origin,
            dns.rdataclass.IN,
            dns.rdatatype.SOA,
            create=True,
        )
        rdata = dns.rdata.from_text("IN", "SOA", "ns.example. root.example. 1 2 3 4 5")
        soa_rrset.add(rdata)
        soa_rrset.update_ttl(300)
        return response


@unittest.skipIf(
    not (tests.util.is_internet_reachable() and _nanonameserver_available),
    "Internet and NanoAuth required",
)
class ZoneForNameTests(unittest.TestCase):
    def testNoRootSOA(self):
        with AlwaysType3NXDOMAINNanoNameserver() as na:
            res = dns.resolver.Resolver(configure=False)
            res.port = na.udp_address[1]
            res.nameservers = [na.udp_address[0]]
            with self.assertRaises(dns.resolver.NoRootSOA):
                dns.resolver.zone_for_name("www.foo.bar.", resolver=res)

    def testHelpfulNXDOMAIN(self):
        with AlwaysNXDOMAINNanoNameserver() as na:
            res = dns.resolver.Resolver(configure=False)
            res.port = na.udp_address[1]
            res.nameservers = [na.udp_address[0]]
            expected = dns.name.from_text("example.")
            name = dns.resolver.zone_for_name(
                "1.2.3.4.5.6.7.8.9.10.example.", resolver=res
            )
            self.assertEqual(name, expected)

    def testHelpfulNoErrorNoData(self):
        with AlwaysNoErrorNoDataNanoNameserver() as na:
            res = dns.resolver.Resolver(configure=False)
            res.port = na.udp_address[1]
            res.nameservers = [na.udp_address[0]]
            expected = dns.name.from_text("example.")
            name = dns.resolver.zone_for_name(
                "1.2.3.4.5.6.7.8.9.10.example.", resolver=res
            )
            self.assertEqual(name, expected)


class DroppingNanoNameserver(Server):
    def handle(self, request):
        return None


class FormErrNanoNameserver(Server):
    def handle(self, request):
        r = dns.message.make_response(request.message)
        r.set_rcode(dns.rcode.FORMERR)
        return r


# we use pytest for these so we can have a "slow" mark later if we want to
# (right now it's still fast enough we don't really need it)


@pytest.mark.skipif(
    not (tests.util.is_internet_reachable() and _nanonameserver_available),
    reason="Internet and NanoAuth required",
)
def testResolverTimeout():
    with DroppingNanoNameserver() as na:
        res = dns.resolver.Resolver(configure=False)
        res.port = na.udp_address[1]
        res.nameservers = [na.udp_address[0]]
        res.timeout = 0.2
        try:
            lifetime = 1.0
            a = res.resolve("www.dnspython.org", lifetime=lifetime)
            assert False  # should never happen
        except dns.resolver.LifetimeTimeout as e:
            assert e.kwargs["timeout"] >= lifetime
            # The length of errors can vary based on how slow things are,
            # but it ought to be > 1, so we assert that.
            errors = e.kwargs["errors"]
            assert len(errors) > 1
            for error in errors:
                assert str(error[0]) == f"Do53:{na.udp_address[0]}@{na.udp_address[1]}"
                assert not error[1]  # not TCP
                assert error[2] == na.udp_address[1]  # port
                assert isinstance(error[3], dns.exception.Timeout)  # exception


@pytest.mark.skipif(
    not (tests.util.is_internet_reachable() and _nanonameserver_available),
    reason="Internet and NanoAuth required",
)
def testResolverNoNameservers():
    with FormErrNanoNameserver() as na:
        res = dns.resolver.Resolver(configure=False)
        res.port = na.udp_address[1]
        res.nameservers = [na.udp_address[0]]
        try:
            a = res.resolve("www.dnspython.org")
            assert False  # should never happen
        except dns.resolver.NoNameservers as e:
            errors = e.kwargs["errors"]
            assert len(errors) == 1
            for error in errors:
                assert error[0] == f"Do53:{na.udp_address[0]}@{na.udp_address[1]}"
                assert not error[1]  # not TCP
                assert error[2] == na.udp_address[1]  # port
                assert error[3] == "FORMERR"


class SlowAlwaysType3NXDOMAINNanoNameserver(Server):
    def handle(self, request):
        response = dns.message.make_response(request.message)
        response.set_rcode(dns.rcode.NXDOMAIN)
        response.flags |= dns.flags.RA
        time.sleep(0.2)
        return response


@pytest.mark.skipif(
    not (tests.util.is_internet_reachable() and _nanonameserver_available),
    reason="Internet and NanoAuth required",
)
def testZoneForNameLifetimeTimeout():
    with SlowAlwaysType3NXDOMAINNanoNameserver() as na:
        res = dns.resolver.Resolver(configure=False)
        res.port = na.udp_address[1]
        res.nameservers = [na.udp_address[0]]
        with pytest.raises(dns.resolver.LifetimeTimeout):
            dns.resolver.zone_for_name(
                "1.2.3.4.5.6.7.8.9.10.example.", resolver=res, lifetime=1.0
            )


class _SplitUDPServer(threading.Thread):
    """A minimal in-process UDP DNS server for split-nameserver tests."""

    def __init__(self, handler):
        super().__init__(daemon=True)
        self.handler = handler
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.address = self.sock.getsockname()
        self.queries = []
        self._stop_event = threading.Event()

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self._stop_event.set()
        wake = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            wake.sendto(b"\x00", self.address)
        finally:
            wake.close()
        self.join(timeout=5)
        self.sock.close()

    def run(self):
        self.sock.settimeout(0.2)
        while not self._stop_event.is_set():
            try:
                wire, peer = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                request = dns.message.from_wire(wire)
            except Exception:
                continue
            self.queries.append(request)
            try:
                response = self.handler(request)
            except Exception:
                continue
            if response is None:
                continue
            try:
                self.sock.sendto(response.to_wire(), peer)
            except OSError:
                pass


class _SplitTestNameserver(dns.nameserver.Nameserver):
    """A plain UDP nameserver aimed at an in-process test server."""

    def __init__(self, address):
        super().__init__()
        self.address, self.port = address

    def __str__(self):
        return f"SplitTest:{self.address}@{self.port}"

    def kind(self):
        return "SplitTest"

    def is_always_max_size(self):
        return False

    def answer_nameserver(self):
        return self.address

    def answer_port(self):
        return self.port

    def query(
        self,
        request,
        timeout,
        source,
        source_port,
        max_size,
        one_rr_per_rrset=False,
        ignore_trailing=False,
    ):
        return dns.query.udp(
            request,
            self.address,
            timeout=timeout,
            port=self.port,
            source=source,
            source_port=source_port,
            raise_on_truncation=True,
            one_rr_per_rrset=one_rr_per_rrset,
            ignore_trailing=ignore_trailing,
            ignore_errors=True,
            ignore_unexpected=True,
        )

    async def async_query(
        self,
        request,
        timeout,
        source,
        source_port,
        max_size,
        backend,
        one_rr_per_rrset=False,
        ignore_trailing=False,
    ):
        return await dns.asyncquery.udp(
            request,
            self.address,
            timeout=timeout,
            port=self.port,
            source=source,
            source_port=source_port,
            raise_on_truncation=True,
            backend=backend,
            one_rr_per_rrset=one_rr_per_rrset,
            ignore_trailing=ignore_trailing,
            ignore_errors=True,
            ignore_unexpected=True,
        )


def _split_response(request, rcode=dns.rcode.NOERROR, records=(), authority=()):
    """Build a response to *request*.

    *records* and *authority* are (name_text, rdtype_text, ttl, rdata_text).
    """
    response = dns.message.make_response(request)
    response.set_rcode(rcode)
    response.flags |= dns.flags.RA
    for section, items in ((response.answer, records), (response.authority, authority)):
        for name_text, rdtype_text, ttl, rdata_text in items:
            rrset = response.find_rrset(
                section,
                dns.name.from_text(name_text),
                dns.rdataclass.IN,
                dns.rdatatype.from_text(rdtype_text),
                create=True,
            )
            rrset.add(
                dns.rdata.from_text(dns.rdataclass.IN, rdtype_text, rdata_text),
                ttl,
            )
    return response


class SplitNameserverTestCase(unittest.TestCase):
    def _server(self, handler):
        return _SplitUDPServer(handler)

    def _resolver(self, default_ns):
        res = dns.resolver.Resolver(configure=False)
        res.nameservers = [default_ns]
        res.timeout = 2.0
        res.lifetime = 10.0
        return res

    def _abs(self, text):
        return dns.name.from_text(text)

    #
    # Interface / validation
    #

    def test_set_split_nameservers_validation(self):
        res = dns.resolver.Resolver(configure=False)
        ns = _SplitTestNameserver(("127.0.0.1", 1))
        absolute = self._abs("internal.")
        relative = dns.name.from_text("internal", None)

        # Success returns None.
        self.assertIsNone(res.set_split_nameservers({absolute: (ns,)}))
        # An empty dict disables split resolution and returns None.
        self.assertIsNone(res.set_split_nameservers({}))
        self.assertEqual(res._split_nameservers, {})

        # routes must be a dict.
        for bad in (None, [], [(absolute, (ns,))], "x", 42):
            with self.assertRaises(ValueError):
                res.set_split_nameservers(bad)
        # keys must be absolute Names.
        for bad_key in (relative, "internal.", 42):
            with self.assertRaises(ValueError):
                res.set_split_nameservers({bad_key: (ns,)})
        # values must be non-empty tuples of Nameserver.
        for bad_value in ([], (), [ns], ("127.0.0.1",), (ns, "127.0.0.1")):
            with self.assertRaises(ValueError):
                res.set_split_nameservers({absolute: bad_value})

    def test_failed_validation_leaves_config_intact(self):
        res = dns.resolver.Resolver(configure=False)
        ns = _SplitTestNameserver(("127.0.0.1", 1))
        routes = {self._abs("internal."): (ns,)}
        res.set_split_nameservers(routes)
        before = res._split_nameservers
        version = res._split_nameservers_version
        with self.assertRaises(ValueError):
            res.set_split_nameservers({self._abs("internal."): ()})
        with self.assertRaises(ValueError):
            res.set_split_nameservers(
                {dns.name.from_text("other", None): (ns,)}
            )
        self.assertIs(res._split_nameservers, before)
        self.assertEqual(res._split_nameservers_version, version)

    def test_async_resolver_exposes_interface(self):
        res = dns.asyncresolver.Resolver(configure=False)
        ns = _SplitTestNameserver(("127.0.0.1", 1))
        self.assertIsNone(
            res.set_split_nameservers({self._abs("internal."): (ns,)})
        )

    #
    # Routing semantics
    #

    def test_longest_suffix_and_default_group(self):
        internal = self._server(
            lambda q: _split_response(
                q, records=(("host.internal.", "A", 100, "10.1.1.1"),)
            )
        )
        corp = self._server(
            lambda q: _split_response(
                q, records=(("host.sub.corp.", "A", 100, "10.2.2.2"),)
            )
        )
        public = self._server(
            lambda q: _split_response(
                q, records=(("example.com.", "A", 100, "203.0.113.7"),)
            )
        )
        with internal, corp, public:
            n_int = _SplitTestNameserver(internal.address)
            n_corp = _SplitTestNameserver(corp.address)
            n_pub = _SplitTestNameserver(public.address)
            res = self._resolver(n_pub)
            res.set_split_nameservers(
                {
                    self._abs("internal."): (n_int,),
                    self._abs("sub.corp."): (n_corp,),
                    self._abs("corp."): (n_pub,),
                }
            )
            ans = res.resolve("host.internal.", "A")
            self.assertEqual(ans[0].address, "10.1.1.1")
            self.assertEqual(
                [m.question[0].name for m in internal.queries],
                [self._abs("host.internal.")],
            )
            ans = res.resolve("host.sub.corp.", "A")
            self.assertEqual(ans[0].address, "10.2.2.2")
            self.assertEqual(
                [m.question[0].name for m in corp.queries],
                [self._abs("host.sub.corp.")],
            )
            ans = res.resolve("example.com.", "A")
            self.assertEqual(ans[0].address, "203.0.113.7")
            self.assertEqual(
                [m.question[0].name for m in public.queries],
                [self._abs("example.com.")],
            )

    def test_negative_and_failure_keep_the_selected_group(self):
        nx = self._server(
            lambda q: _split_response(q, rcode=dns.rcode.NXDOMAIN)
        )
        refused = self._server(
            lambda q: _split_response(q, rcode=dns.rcode.REFUSED)
        )
        public = self._server(
            lambda q: _split_response(
                q, records=(("x.internal.", "A", 100, "203.0.113.9"),)
            )
        )
        with nx, refused, public:
            n_nx = _SplitTestNameserver(nx.address)
            n_ref = _SplitTestNameserver(refused.address)
            n_pub = _SplitTestNameserver(public.address)
            # NXDOMAIN must not be retried against the default group.
            res = self._resolver(n_pub)
            res.set_split_nameservers(
                {self._abs("internal."): (n_nx,)}
            )
            with self.assertRaises(dns.resolver.NXDOMAIN):
                res.resolve("x.internal.", "A")
            self.assertEqual(public.queries, [])

            # REFUSED exhausts only the selected group -> NoNameservers.
            res2 = self._resolver(n_pub)
            res2.set_split_nameservers(
                {self._abs("internal."): (n_ref,)}
            )
            with self.assertRaises(dns.resolver.NoNameservers):
                res2.resolve("x.internal.", "A")
            self.assertEqual(public.queries, [])

    def test_cross_group_cname_trusts_only_owner_group_records(self):
        def internal_handler(q):
            name = q.question[0].name
            if name == self._abs("a.internal."):
                return _split_response(
                    q,
                    records=(
                        ("a.internal.", "CNAME", 30, "b.external."),
                        # Glue for the other group must be ignored.
                        ("b.external.", "A", 30, "198.51.100.1"),
                    ),
                )
            return _split_response(q, rcode=dns.rcode.REFUSED)

        def external_handler(q):
            self.assertEqual(q.question[0].name, self._abs("b.external."))
            return _split_response(
                q, records=(("b.external.", "A", 300, "198.51.100.77"),)
            )

        internal = self._server(internal_handler)
        external = self._server(external_handler)
        with internal, external:
            n_int = _SplitTestNameserver(internal.address)
            n_ext = _SplitTestNameserver(external.address)
            res = self._resolver(n_ext)
            res.set_split_nameservers(
                {
                    self._abs("internal."): (n_int,),
                    self._abs("external."): (n_ext,),
                }
            )
            ans = res.resolve("a.internal.", "A")
            self.assertEqual(ans.qname, self._abs("a.internal."))
            self.assertEqual(ans.canonical_name, self._abs("b.external."))
            self.assertEqual(ans.rrset.name, self._abs("b.external."))
            self.assertEqual(ans[0].address, "198.51.100.77")
            self.assertEqual(
                [m.question[0].name for m in internal.queries],
                [self._abs("a.internal.")],
            )
            self.assertEqual(
                [m.question[0].name for m in external.queries],
                [self._abs("b.external.")],
            )
            owners = sorted(r.name.to_text() for r in ans.response.answer)
            self.assertEqual(owners, ["a.internal.", "b.external."])
            for rrset in ans.response.answer:
                if rrset.rdtype == dns.rdatatype.A:
                    self.assertEqual([r.address for r in rrset], ["198.51.100.77"])

    def test_cname_chain_uses_original_type_and_class(self):
        internal = self._server(
            lambda q: _split_response(
                q, records=(("a.internal.", "CNAME", 30, "b.external."),)
            )
        )

        def external_handler(q):
            question = q.question[0]
            assert question.rdtype == dns.rdatatype.AAAA
            assert question.rdclass == dns.rdataclass.IN
            return _split_response(
                q, records=(("b.external.", "AAAA", 300, "2001:db8::1"),)
            )

        external = self._server(external_handler)
        with internal, external:
            n_int = _SplitTestNameserver(internal.address)
            n_ext = _SplitTestNameserver(external.address)
            res = self._resolver(n_ext)
            res.set_split_nameservers(
                {
                    self._abs("internal."): (n_int,),
                    self._abs("external."): (n_ext,),
                }
            )
            ans = res.resolve("a.internal.", "AAAA")
            self.assertEqual(str(ans[0]), "2001:db8::1")
            self.assertEqual(ans.rdtype, dns.rdatatype.AAAA)

    def test_repeated_name_raises_chain_too_long(self):
        def internal_handler(q):
            if q.question[0].name == self._abs("a.internal."):
                return _split_response(
                    q, records=(("a.internal.", "CNAME", 30, "b.external."),)
                )
            return _split_response(q, rcode=dns.rcode.REFUSED)

        external = self._server(
            lambda q: _split_response(
                q, records=(("b.external.", "CNAME", 30, "a.internal."),)
            )
        )
        internal = self._server(internal_handler)
        with internal, external:
            n_int = _SplitTestNameserver(internal.address)
            n_ext = _SplitTestNameserver(external.address)
            res = self._resolver(n_ext)
            res.set_split_nameservers(
                {
                    self._abs("internal."): (n_int,),
                    self._abs("external."): (n_ext,),
                }
            )
            with self.assertRaises(dns.message.ChainTooLong):
                res.resolve("a.internal.", "A")

    def test_nxdomain_moves_to_next_search_candidate(self):
        def internal_handler(q):
            if q.question[0].name == self._abs("host.internal."):
                return _split_response(q, rcode=dns.rcode.NXDOMAIN)
            return _split_response(q, rcode=dns.rcode.REFUSED)

        corp = self._server(
            lambda q: _split_response(
                q, records=(("host.corp.", "A", 100, "10.9.9.9"),)
            )
        )
        internal = self._server(internal_handler)
        with internal, corp:
            n_int = _SplitTestNameserver(internal.address)
            n_corp = _SplitTestNameserver(corp.address)
            res = self._resolver(n_corp)
            res.search = [self._abs("internal."), self._abs("corp.")]
            res.set_split_nameservers(
                {
                    self._abs("internal."): (n_int,),
                    self._abs("corp."): (n_corp,),
                }
            )
            ans = res.resolve("host", "A", search=True)
            self.assertEqual(ans.qname, self._abs("host.corp."))
            self.assertEqual(ans[0].address, "10.9.9.9")

    def test_expiration_is_min_reception_plus_ttl(self):
        internal = self._server(
            lambda q: _split_response(
                q, records=(("a.internal.", "CNAME", 10, "b.external."),)
            )
        )
        external = self._server(
            lambda q: _split_response(
                q, records=(("b.external.", "A", 300, "198.51.100.5"),)
            )
        )
        with internal, external:
            n_int = _SplitTestNameserver(internal.address)
            n_ext = _SplitTestNameserver(external.address)
            res = self._resolver(n_ext)
            res.set_split_nameservers(
                {
                    self._abs("internal."): (n_int,),
                    self._abs("external."): (n_ext,),
                }
            )
            before = time.time()
            ans = res.resolve("a.internal.", "A")
            self.assertLessEqual(ans.expiration, before + 10 + 1)
            self.assertGreater(ans.expiration, before + 5)

    def test_nodata_behavior(self):
        server = self._server(lambda q: _split_response(q))
        with server:
            ns = _SplitTestNameserver(server.address)
            res = self._resolver(ns)
            res.set_split_nameservers({self._abs("zone."): (ns,)})
            with self.assertRaises(dns.resolver.NoAnswer):
                res.resolve("host.zone.", "SRV")
            ans = res.resolve("host.zone.", "SRV", raise_on_no_answer=False)
            self.assertIsNone(ans.rrset)
            self.assertEqual(ans.qname, self._abs("host.zone."))

    #
    # Caching
    #

    def _chain_servers(self):
        internal = self._server(
            lambda q: _split_response(
                q, records=(("a.internal.", "CNAME", 30, "b.external."),)
            )
        )
        external = self._server(
            lambda q: _split_response(
                q, records=(("b.external.", "A", 300, "198.51.100.77"),)
            )
        )
        return internal, external

    def _chain_routes(self, res, internal, external):
        res.set_split_nameservers(
            {
                self._abs("internal."): (
                    _SplitTestNameserver(internal.address),
                ),
                self._abs("external."): (
                    _SplitTestNameserver(external.address),
                ),
            }
        )

    def test_cache_hit_within_same_resolver_and_version(self):
        internal, external = self._chain_servers()
        with internal, external:
            res = self._resolver(_SplitTestNameserver(external.address))
            res.cache = dns.resolver.Cache(cleaning_interval=100000)
            self._chain_routes(res, internal, external)
            ans1 = res.resolve("a.internal.", "A")
            n_int = len(internal.queries)
            n_ext = len(external.queries)
            ans2 = res.resolve("a.internal.", "A")
            self.assertIs(ans1, ans2)
            self.assertEqual(len(internal.queries), n_int)
            self.assertEqual(len(external.queries), n_ext)

    def test_terminal_lookup_hits_after_alias_expiry(self):
        internal, external = self._chain_servers()
        with internal, external:
            res = self._resolver(_SplitTestNameserver(external.address))
            res.cache = dns.resolver.Cache(cleaning_interval=100000)
            self._chain_routes(res, internal, external)
            chain = res.resolve("a.internal.", "A")
            self.assertEqual(chain[0].address, "198.51.100.77")
            # Expire the alias-bearing chain answer only.
            chain.expiration = time.time() - 1
            terminal = res.resolve("b.external.", "A")
            self.assertEqual(terminal[0].address, "198.51.100.77")
            self.assertEqual(len(external.queries), 1)

    def test_shared_cache_isolated_per_resolver(self):
        internal, external = self._chain_servers()
        with internal, external:
            shared = dns.resolver.Cache(cleaning_interval=100000)
            res1 = self._resolver(_SplitTestNameserver(external.address))
            res1.cache = shared
            self._chain_routes(res1, internal, external)
            ans1 = res1.resolve("a.internal.", "A")

            res2 = dns.resolver.Resolver(configure=False)
            res2.nameservers = [_SplitTestNameserver(external.address)]
            res2.timeout = 2.0
            res2.lifetime = 10.0
            res2.cache = shared
            # Different routing table -> distinct identity/version keying.
            res2.set_split_nameservers(
                {self._abs("other.internal."): (
                    _SplitTestNameserver(internal.address),
                )}
            )
            ans2 = res2.resolve("b.external.", "A")
            self.assertIsNot(ans1, ans2)
            self.assertEqual(ans2[0].address, "198.51.100.77")

    def test_route_update_invalidates_cached_answers(self):
        internal, external = self._chain_servers()
        with internal, external:
            res = self._resolver(_SplitTestNameserver(external.address))
            res.cache = dns.resolver.Cache(cleaning_interval=100000)
            self._chain_routes(res, internal, external)
            ans1 = res.resolve("a.internal.", "A")
            before = len(internal.queries)
            # Re-asserting the table (even identical) creates a new version.
            self._chain_routes(res, internal, external)
            ans2 = res.resolve("a.internal.", "A")
            self.assertIsNot(ans1, ans2)
            self.assertGreater(len(internal.queries), before)

    def test_lru_cache_variant(self):
        internal, external = self._chain_servers()
        with internal, external:
            res = self._resolver(_SplitTestNameserver(external.address))
            res.cache = dns.resolver.LRUCache(100)
            self._chain_routes(res, internal, external)
            ans1 = res.resolve("a.internal.", "A")
            n = len(internal.queries)
            ans2 = res.resolve("a.internal.", "A")
            self.assertIs(ans1, ans2)
            self.assertEqual(len(internal.queries), n)
            ans1.expiration = time.time() - 1
            terminal = res.resolve("b.external.", "A")
            self.assertEqual(terminal[0].address, "198.51.100.77")

    def test_cached_nodata_terminal_mid_chain(self):
        # A direct NODATA lookup of the terminal name is cached first; a
        # later chained resolution reaching that name must reuse it and
        # honor raise_on_no_answer without another wire query.
        internal = self._server(
            lambda q: _split_response(
                q, records=(("a.internal.", "CNAME", 30, "b.external."),)
            )
        )
        external = self._server(lambda q: _split_response(q))
        with internal, external:
            res = self._resolver(_SplitTestNameserver(external.address))
            res.cache = dns.resolver.Cache(cleaning_interval=100000)
            self._chain_routes(res, internal, external)
            nodata = res.resolve(
                "b.external.", "A", raise_on_no_answer=False
            )
            self.assertIsNone(nodata.rrset)
            self.assertEqual(len(external.queries), 1)
            with self.assertRaises(dns.resolver.NoAnswer):
                res.resolve("a.internal.", "A")
            # The terminal NODATA came from the cache, no extra query.
            self.assertEqual(len(external.queries), 1)
            self.assertEqual(
                [m.question[0].name for m in internal.queries],
                [self._abs("a.internal.")],
            )

    def test_cached_nxdomain_at_cname_target(self):
        internal = self._server(
            lambda q: _split_response(
                q, records=(("a.internal.", "CNAME", 30, "b.external."),)
            )
        )
        external = self._server(
            lambda q: _split_response(q, rcode=dns.rcode.NXDOMAIN)
        )
        with internal, external:
            res = self._resolver(_SplitTestNameserver(external.address))
            res.cache = dns.resolver.Cache(cleaning_interval=100000)
            self._chain_routes(res, internal, external)
            # Prime the cache with an NXDOMAIN for the target name.
            with self.assertRaises(dns.resolver.NXDOMAIN):
                res.resolve("b.external.", "A")
            self.assertEqual(len(external.queries), 1)
            # Chained resolution reaches the cached NXDOMAIN without
            # contacting the external group again.
            with self.assertRaises(dns.resolver.NXDOMAIN):
                res.resolve("a.internal.", "A")
            self.assertEqual(len(external.queries), 1)
            self.assertEqual(
                [m.question[0].name for m in internal.queries],
                [self._abs("a.internal.")],
            )
