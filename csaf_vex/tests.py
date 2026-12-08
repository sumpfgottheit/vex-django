"""Tests für Parser und NEVRA-Zerlegung (ohne Datenbank)."""

from django.test import SimpleTestCase

from csaf_vex.importer import _is_stub, _resolve, _score, _text, _walk_products
from csaf_vex.management.commands.check_rpms import parse_nevra


def _new_format_doc():
    """Neues, flaches VEX-Format (GA seit Red Hat Summit 2026)."""
    return {
        "product_tree": {
            "branches": [
                {
                    "category": "vendor",
                    "name": "Red Hat",
                    "branches": [
                        {
                            "category": "product_name",
                            "name": "Red Hat Enterprise Linux 9.4 Extended Update Support",
                            "product": {
                                "name": "Red Hat Enterprise Linux 9.4 Extended Update Support",
                                "product_id": "rhel-9.4.z.eus::baseos",
                                "product_identification_helper": {
                                    "cpe": "cpe:/o:redhat:rhel_eus:9.4::baseos"
                                },
                            },
                            "branches": [
                                {
                                    "category": "product_version",
                                    "name": "kernel-0:5.14.0-503.el9_4.x86_64",
                                    "product": {
                                        "name": "kernel-0:5.14.0-503.el9_4.x86_64",
                                        "product_id": "kernel-0:5.14.0-503.el9_4.x86_64",
                                        "product_identification_helper": {
                                            "purl": "pkg:rpm/redhat/kernel@5.14.0-503.el9_4?arch=x86_64"
                                        },
                                    },
                                },
                            ],
                        },
                    ],
                }
            ]
        },
        "vulnerabilities": [
            {
                "cve": "CVE-2026-0001",
                "product_status": {
                    "fixed": ["kernel-0:5.14.0-503.el9_4.x86_64"]
                },
            }
        ],
    }


def _old_format_doc():
    """Altes, verschachteltes VEX-Format mit relationships."""
    return {
        "product_tree": {
            "branches": [
                {
                    "category": "vendor",
                    "name": "Red Hat",
                    "branches": [
                        {
                            "category": "product_name",
                            "name": "Red Hat Enterprise Linux 8",
                            "product": {
                                "name": "Red Hat Enterprise Linux 8",
                                "product_id": "rhel8",
                                "product_identification_helper": {
                                    "cpe": "cpe:/o:redhat:enterprise_linux:8"
                                },
                            },
                        },
                        {
                            "category": "architecture",
                            "name": "x86_64",
                            "branches": [
                                {
                                    "category": "product_version",
                                    "name": "kernel-el8",
                                    "product": {
                                        "name": "kernel-el8",
                                        "product_id": "kernel-el8",
                                        "product_identification_helper": {
                                            "purl": "pkg:rpm/redhat/kernel?arch=x86_64"
                                        },
                                    },
                                },
                            ],
                        },
                    ],
                }
            ],
            "relationships": [
                {
                    "category": "default_component_of",
                    "product_reference": "kernel-el8",
                    "relates_to_product_reference": "rhel8",
                }
            ],
        },
        "vulnerabilities": [
            {
                "cve": "CVE-2020-0001",
                "product_status": {"known_affected": ["kernel-el8"]},
            }
        ],
    }


class WalkProductsTest(SimpleTestCase):
    def test_new_flat_format_inherits_eus_release(self):
        products, groups, component_of = _walk_products(_new_format_doc())
        entry = products["kernel-0:5.14.0-503.el9_4.x86_64"]
        self.assertEqual(
            entry["release"],
            "Red Hat Enterprise Linux 9.4 Extended Update Support",
        )
        self.assertEqual(
            entry["release_cpe"], "cpe:/o:redhat:rhel_eus:9.4::baseos"
        )
        self.assertEqual(
            entry["purl"],
            "pkg:rpm/redhat/kernel@5.14.0-503.el9_4?arch=x86_64",
        )

    def test_old_format_relationships_fallback(self):
        products, groups, component_of = _walk_products(_old_format_doc())
        self.assertEqual(component_of["kernel-el8"], "rhel8")
        self.assertEqual(
            products["rhel8"]["name"], "Red Hat Enterprise Linux 8"
        )
        self.assertEqual(
            products["kernel-el8"]["purl"],
            "pkg:rpm/redhat/kernel?arch=x86_64",
        )

    def test_product_groups(self):
        doc = {
            "product_tree": {
                "branches": [],
                "product_groups": [
                    {"group_id": "grp-1", "product_ids": ["a", "b"]}
                ],
            },
            "vulnerabilities": [],
        }
        products, groups, _ = _walk_products(doc)
        self.assertEqual(_resolve("grp-1", products, groups), ["a", "b"])
        self.assertEqual(_resolve("a", {"a": 1}, {}), ["a"])
        self.assertEqual(_resolve("unbekannt", {}, {}), [])


class StubDetectionTest(SimpleTestCase):
    def test_stub_without_product_status(self):
        doc = {
            "document": {"tracking": {"id": "CVE-2026-9999"}},
            "vulnerabilities": [{"cve": "CVE-2026-9999"}],
        }
        self.assertTrue(_is_stub(doc))

    def test_evaluated_not_affected_is_no_stub(self):
        doc = _new_format_doc()
        self.assertFalse(_is_stub(doc))


class HelperTest(SimpleTestCase):
    def test_score(self):
        vuln = {
            "scores": [
                {"cvss_v3": {"baseScore": 7.5, "vectorString": "CVSS:3.1/AV:N"}}
            ]
        }
        self.assertEqual(_score(vuln), (7.5, "CVSS:3.1/AV:N"))
        self.assertEqual(_score({}), (None, ""))

    def test_text_prefers_english(self):
        entries = [
            {"lang": "de", "text": "deutsch"},
            {"lang": "en", "text": "english"},
        ]
        self.assertEqual(_text(entries), "english")
        self.assertEqual(_text([]), "")


class NevraTest(SimpleTestCase):
    def test_with_epoch(self):
        parsed = parse_nevra("kernel-0:5.14.0-503.el9_4.x86_64")
        self.assertEqual(parsed["name"], "kernel")
        self.assertEqual(parsed["epoch"], "0")
        self.assertEqual(parsed["version"], "5.14.0")
        self.assertEqual(parsed["release"], "503.el9_4")
        self.assertEqual(parsed["arch"], "x86_64")

    def test_without_epoch(self):
        parsed = parse_nevra("kernel-5.14.0-503.el9_4.x86_64")
        self.assertEqual(parsed["name"], "kernel")
        self.assertIsNone(parsed["epoch"])
        self.assertEqual(parsed["version"], "5.14.0")
        self.assertEqual(parsed["release"], "503.el9_4")
        self.assertEqual(parsed["arch"], "x86_64")

    def test_name_with_hyphens(self):
        parsed = parse_nevra("python3-pip-0:23.0.1-4.el9.noarch")
        self.assertEqual(parsed["name"], "python3-pip")
        self.assertEqual(parsed["version"], "23.0.1")

    def test_unparseable(self):
        self.assertIsNone(parse_nevra("not-a-package"))
        self.assertIsNone(parse_nevra(""))
