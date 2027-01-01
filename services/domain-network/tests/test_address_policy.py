"""Exercise the base distribution without the ingress extra."""

from dataclasses import replace
from unittest import TestCase

from domain_network import dns, network

OWNER = dns.Authority("one.example.org", "tablet", "dynamic.example.org", "public.example.org")
DNS = """version = 2
zone = "one.example.org"
default_upstream = "primary"
forward_zone = "partner.one.example.org"
forward_upstream = "partner"
[roaming]
name = "device.one.example.org"
client = "tablet"
fallback = "vpn"
misses = 2
fresh_seconds = 60
[wan]
duckdns = "home.dynamic.example.org"
cloudflare = "edge.public.example.org"
[records]
""" + "".join(f'"host{i}.one.example.org" = "192.0.2.{i}"\n' for i in range(1, 13))

NETWORK = """version = 1
lan = "192.0.2.1/24"
wan = "203.0.113.1/24"
lan6 = "2001:db8:1::1/64"
wan6 = "2001:db8:2::1/64"
[reservation]
client = "tablet"
address = "192.0.2.22"
[forwarding]
lan_to_wan = false
vpn_echo_to_reservation = true
"""


class AddressPolicy(TestCase):
    def test_each_owner_selects_its_own_zone_and_client(self):
        other = replace(OWNER, zone="two.example.org", client="laptop")
        second = DNS.replace("one.example", "two.example").replace("tablet", "laptop")
        for source, owner, wrong in ((DNS, OWNER, other), (second, other, OWNER)):
            with self.subTest(zone=owner.zone):
                self.assertEqual(dns.policy(source, owner)["zone"], owner.zone)
                with self.assertRaises(ValueError):
                    dns.policy(source, wrong)
                with self.assertRaises(ValueError):
                    dns.policy(source, replace(owner, client=wrong.client))

    def test_no_zone_or_record_can_cross_authorities(self):
        for suffix in (
            "one.example.org",
            "example.org",
            "sub.one.example.org",
            "public.example.org",
        ):
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                replace(OWNER, duckdns_zone=suffix)
        for replacement in ("device", "partner", "host1.partner"):
            with self.subTest(label=replacement), self.assertRaises(ValueError):
                dns.policy(DNS.replace("host1.", replacement + "."), OWNER)
        with self.assertRaises(ValueError):
            dns.policy(DNS.replace("home.dynamic", "home.public"), OWNER)

    def test_network_uses_the_owners_client(self):
        self.assertEqual(network.policy(NETWORK, client_name="tablet")["version"], 1)
        with self.assertRaises(ValueError):
            network.policy(NETWORK, client_name="laptop")
        with self.assertRaises(ValueError):
            network.policy(NETWORK.replace("192.0.2.22", "203.0.113.22"), client_name="tablet")
