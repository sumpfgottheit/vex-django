"""Management-Command: Monatliche CVE-Summen für RHEL-Release-Ströme."""

import json
import re
from collections import defaultdict
from datetime import date
from urllib.parse import urlencode
from urllib.request import urlopen

from django.core.management.base import BaseCommand
from django.utils import timezone

from csaf_vex.models import Product

RELEASE_RE = re.compile(r"Enterprise Linux (\d+)")
API_URL = "https://access.redhat.com/hydra/rest/securitydata/cve.json"


def last_months(count, today=None):
    """Die letzten N Monate als (Jahr, Monat), ältester zuerst."""
    today = today or timezone.localtime().date()
    year, month = today.year, today.month
    months = []
    for _ in range(count):
        months.append((year, month))
        month -= 1
        if month == 0:
            month = 12
            year -= 1
    return list(reversed(months))


def _bucket(counts, cve_id, published, major, seen):
    """Zählt (cve_id, major) einmalig in den Monats-Bucket von published."""
    key = (cve_id, major)
    if key in seen:
        return
    seen.add(key)
    counts[(published.year, published.month, major)] += 1


def stats_from_db(months, products, status):
    """Aggregation über die eingespielte VEX-Datenbank.

    Ein CVE zählt pro Release-Strom genau einmal (Dedup über alle
    product_ids/EUS-Streams hinweg). status='known_affected' (Standard)
    zählt nur CVEs mit offenen Einträgen für den Strom; 'all' zählt
    jede Erwähnung des Stroms.
    """
    since = date(months[0][0], months[0][1], 1)
    rows = (
        Product.objects.filter(
            cve__published__gte=since,
            release__icontains="Enterprise Linux",
        )
        .values_list("cve__cve_id", "cve__published", "release", "status")
    )
    counts: dict = defaultdict(int)
    seen: set = set()
    for cve_id, published, release, row_status in rows:
        match = RELEASE_RE.search(release or "")
        if not match or match.group(1) not in products:
            continue
        if status != "all" and row_status != status:
            continue
        _bucket(counts, cve_id, published, match.group(1), seen)
    return counts


def stats_from_api(months, products):
    """Aggregation direkt über die Red Hat Security Data API.

    Ohne eingespielten Feed nutzbar. Der product-Filter der API greift
    etwas breiter als die Release-Filter der DB (enthält z. B. auf RHEL
    basierende Container-Produkte), die Zahlen beider Quellen können
    daher leicht voneinander abweichen.
    """
    counts: dict = defaultdict(int)
    seen: set = set()
    for major in products:
        product = f"Red Hat Enterprise Linux {major}"
        for year, month in months:
            after = f"{year:04d}-{month:02d}-01"
            next_year, next_month = (
                (year + 1, 1) if month == 12 else (year, month + 1)
            )
            before = f"{next_year:04d}-{next_month:02d}-01"
            page = 1
            while True:
                query = urlencode(
                    {
                        "product": product,
                        "after": after,
                        "before": before,
                        "per_page": 100,
                        "page": page,
                    }
                )
                with urlopen(f"{API_URL}?{query}", timeout=60) as response:
                    items = json.load(response)
                if not items:
                    break
                for item in items:
                    cve_id = item.get("CVE")
                    published = (item.get("public_date") or "")[:10]
                    if not cve_id or len(published) != 10:
                        continue
                    # Nach dem eigenen public_date bucketen, nicht nach
                    # dem Abfragefenster (inklusive before-Grenze).
                    published_date = date(
                        int(published[:4]), int(published[5:7]), int(published[8:10])
                    )
                    _bucket(counts, cve_id, published_date, major, seen)
                if len(items) < 100:
                    break
                page += 1
    return counts


class Command(BaseCommand):
    help = (
        "Summiert RHEL-CVEs der letzten N Monate pro Monat. Standard: "
        "RHEL 8 und 9, 24 Monate, nur known_affected, Quelle DB."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--months", type=int, default=24, help="Zeitraum in Monaten (Default 24)"
        )
        parser.add_argument(
            "--products",
            default="8,9",
            help="Release-Hauptversionen, Komma-getrennt (Default '8,9')",
        )
        parser.add_argument(
            "--status",
            default="known_affected",
            help="Nur DB-Modus: Status-Filter, 'all' für alle (Default "
            "'known_affected')",
        )
        parser.add_argument(
            "--source",
            choices=("db", "api"),
            default="db",
            help="Datenquelle: eingespielte VEX-DB oder Security Data API",
        )
        parser.add_argument(
            "--json",
            action="store_true",
            help="Maschinenlesbare JSON-Ausgabe statt Text",
        )

    def handle(self, *args, **opts):
        months = last_months(opts["months"])
        products = {p.strip() for p in opts["products"].split(",") if p.strip()}

        if opts["source"] == "api":
            counts = stats_from_api(months, products)
        else:
            counts = stats_from_db(months, products, opts["status"])

        table = []
        for year, month in months:
            row = {"month": f"{year:04d}-{month:02d}"}
            total = 0
            for major in sorted(products):
                value = counts.get((year, month, major), 0)
                row[f"rhel{major}"] = value
                total += value
            row["total"] = total
            table.append(row)

        if opts["json"]:
            self.stdout.write(json.dumps(table, indent=2))
        else:
            header = ["Monat"] + [f"RHEL {m}" for m in sorted(products)] + ["Gesamt"]
            self.stdout.write("  ".join(f"{h:>10}" for h in header))
            for row in table:
                cells = [row["month"]] + [
                    str(row[f"rhel{m}"]) for m in sorted(products)
                ] + [str(row["total"])]
                self.stdout.write("  ".join(f"{c:>10}" for c in cells))
            sums = {
                f"rhel{m}": sum(r[f"rhel{m}"] for r in table)
                for m in products
            }
            self.stdout.write(
                "Summe "
                + ", ".join(f"RHEL {m}: {sums[f'rhel{m}']}" for m in sorted(products))
                + f", Gesamt: {sum(r['total'] for r in table)}"
            )
