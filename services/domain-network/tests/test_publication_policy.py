"""Profile selection and the reviewed offer share one owner assignment."""

from dataclasses import replace
from ipaddress import IPv4Address
from unittest import TestCase
from uuid import uuid4

from domain_delegation import Caller, Route
from domain_delegation.schema import Refused, mapping

from domain_network.ingress.policy import Assignment, Placement, Service, policy

ORIGIN = IPv4Address("192.0.2.7")
SITE = Placement(
    "notifications",
    "mobile",
    "alerts.example.org",
    "service.example.org",
    IPv4Address("192.0.2.5"),
    443,
    ORIGIN,
    ORIGIN,
    19443,
)
SOURCE = """version = 1
[services.mobile]
name = "alerts.example.org"
identity = "service.example.org"
address = "192.0.2.7"
port = 443
upstream_port = 19443
exposure = "private"
lifetime = "durable"
"""


class PublicationPolicy(TestCase):
    def test_enrolled_target_and_origin_are_required(self):
        for other in ({}, {"mobile": replace(SITE, target="other")}, {"other": SITE}):
            with self.assertRaises(ValueError):
                policy(SOURCE, other)
        for original, replacement in (
            ("192.0.2.7", "192.0.2.8"),
            ("19443", "19444"),
            ("alerts", "other"),
            ("service.", "other."),
            ("private", "tunnel"),
        ):
            with self.subTest(field=original), self.assertRaises(ValueError):
                policy(SOURCE.replace(original, replacement), {"mobile": SITE})

    def test_offer_rechecks_assignment_and_includes_listener_and_role(self):
        record = mapping(mapping(policy(SOURCE, {"mobile": SITE})["services"])["mobile"])
        service = Service.parse(record)
        caller = Caller(Route(uuid4(), uuid4(), "ingress", SITE.target), uuid4())
        entry = Assignment(caller, uuid4(), uuid4(), uuid4(), uuid4(), uuid4(), service, SITE)
        offered = mapping(entry.offer().describe()["inputs"])
        self.assertEqual(mapping(offered["listener"])["value"], str(SITE.listener))
        self.assertEqual(mapping(offered["profile"])["value"], SITE.role)
        for invalid in (
            replace(entry, placement=replace(SITE, target="other")),
            replace(entry, service=replace(service, port=10443)),
            replace(entry, caller=replace(caller, route=replace(caller.route, resource="other"))),
        ):
            with self.assertRaises(Refused):
                invalid.offer()
