"""Tests für Parser und NEVRA-Zerlegung (ohne Datenbank)."""

from collections import defaultdict
from datetime import date

from django.test import SimpleTestCase, TestCase

from csaf_vex.importer import _is_stub, _resolve, _score, _text, _walk_products
from csaf_vex.management.commands.check_rpms import parse_nevra
from csaf_vex.management.commands.cve_stats import RELEASE_RE, _bucket, last_months
from csaf_vex.management.commands.import_investigations import parse_package_state
from csaf_vex.models import Investigation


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


class CveStatsTest(SimpleTestCase):
    def test_last_months_order(self):
        months = last_months(4, today=date(2026, 12, 8))
        self.assertEqual(
            months, [(2026, 9), (2026, 10), (2026, 11), (2026, 12)]
        )

    def test_last_months_cross_year(self):
        months = last_months(3, today=date(2027, 2, 1))
        self.assertEqual(months, [(2026, 12), (2027, 1), (2027, 2)])

    def test_bucket_dedups_per_release_stream(self):
        counts = defaultdict(int)
        seen = set()
        _bucket(counts, "CVE-1", date(2026, 10, 5), "9", seen)
        _bucket(counts, "CVE-1", date(2026, 10, 6), "9", seen)
        _bucket(counts, "CVE-1", date(2026, 10, 7), "8", seen)
        _bucket(counts, "CVE-2", date(2026, 11, 1), "9", seen)
        self.assertEqual(counts[(2026, 10, "9")], 1)
        self.assertEqual(counts[(2026, 10, "8")], 1)
        self.assertEqual(counts[(2026, 11, "9")], 1)

    def test_release_re(self):
        match = RELEASE_RE.search(
            "Red Hat Enterprise Linux 8.6.0 Extended Update Support"
        )
        self.assertEqual(match.group(1), "8")
        match = RELEASE_RE.search("Red Hat Enterprise Linux 9")
        self.assertEqual(match.group(1), "9")
        self.assertIsNone(RELEASE_RE.search("Red Hat OpenShift GitOps 1.20"))


class ParsePackageStateTest(SimpleTestCase):
    RECORD = {
        "CVE": "CVE-2026-1",
        "package_state": [
            {
                "product_name": "Red Hat Enterprise Linux 8",
                "fix_state": "Fix deferred",
                "package_name": "kernel",
                "cpe": "cpe:/o:redhat:enterprise_linux:8",
            },
            {
                "product_name": "Red Hat Enterprise Linux 9",
                "fix_state": "Under investigation",
                "package_name": "kernel",
                "cpe": "cpe:/o:redhat:enterprise_linux:9",
            },
            {
                "product_name": "Red Hat Enterprise Linux 9",
                "fix_state": "Not affected",
                "package_name": "kernel-rt",
                "cpe": "cpe:/o:redhat:enterprise_linux:9",
            },
            {
                "product_name": "Red Hat OpenShift Container Platform 4",
                "fix_state": "Affected",
                "package_name": "kernel",
                "cpe": "cpe:/o:redhat:enterprise_linux:9",
            },
        ],
    }

    def test_filters_majors_and_extracts_fields(self):
        rows = parse_package_state(self.RECORD, {"8", "9"})
        self.assertEqual(len(rows), 3)
        under = next(r for r in rows if r["fix_state"] == "Under investigation")
        self.assertEqual(under["package"], "kernel")
        self.assertEqual(under["release"], "Red Hat Enterprise Linux 9")
        self.assertEqual(under["cpe"], "cpe:/o:redhat:enterprise_linux:9")
        # OpenShift-Eintrag wird nicht mitgezählt, obwohl das CPE
        # 'enterprise_linux:9' enthält: nur der product_name entscheidet.
        self.assertNotIn(
            "Red Hat OpenShift Container Platform 4", [r["release"] for r in rows]
        )

    def test_single_major(self):
        rows = parse_package_state(self.RECORD, {"8"})
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["fix_state"], "Fix deferred")

    def test_empty_and_missing(self):
        self.assertEqual(parse_package_state({}, {"8", "9"}), [])
        self.assertEqual(
            parse_package_state({"package_state": None}, {"8", "9"}), []
        )


class InvestigationModelTest(TestCase):
    def test_roundtrip_and_unique_constraint(self):
        Investigation.objects.update_or_create(
            cve_id="CVE-2026-1",
            release="Red Hat Enterprise Linux 9",
            package="kernel",
            defaults={"fix_state": "Under investigation"},
        )
        # Zweiter Lauf: Status aktualisiert statt dupliziert.
        Investigation.objects.update_or_create(
            cve_id="CVE-2026-1",
            release="Red Hat Enterprise Linux 9",
            package="kernel",
            defaults={"fix_state": "Fix deferred"},
        )
        self.assertEqual(Investigation.objects.count(), 1)
        self.assertEqual(
            Investigation.objects.get().fix_state, "Fix deferred"
        )
