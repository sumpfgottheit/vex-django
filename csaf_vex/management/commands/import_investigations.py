"""Management-Command: Fix-Status (package_state) für noch nicht
evaluierte CVEs aus der Red Hat Security Data API importieren.

Der VEX-Feed kennt keinen 'Under investigation': Er enthält erst CVEs
mit abgeschlossener Bewertung (product_status). Die Security-Data-API
führt dagegen für jedes getrackte CVE pro Release-Strom einen fix_state
('Under investigation', 'Fix deferred', 'Out of support scope',
'Not affected', ...).

Ablauf:
  1. Jüngste CVEs pro Release-Strom über den Listen-Endpoint der API
     sammeln (--days, Standard 14).
  2. CVEs überspringen, die bereits als VEX-Dokument in der DB sind:
     sie sind evaluiert und über den Feed vollständig abgedeckt.
  3. Für die Restlichen das Detail-Record abrufen und dessen
     package_state-Zeilen in Investigation speichern. (Der
     Listen-Endpoint liefert package_state unzuverlässig, oft null,
     obwohl das Detail Daten trägt.)
  4. Zeilen entfernen, deren CVE inzwischen evaluiert wurde
     ('promoviert'): das VEX-Dokument hat sie ersetzt.
"""

import json
from collections import Counter
from datetime import timedelta
from urllib.parse import urlencode
from urllib.request import urlopen

from django.core.management.base import BaseCommand
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from csaf_vex.models import Cve, Investigation

from .cve_stats import RELEASE_RE

LIST_URL = "https://access.redhat.com/hydra/rest/securitydata/cve.json"
DETAIL_URL = "https://access.redhat.com/hydra/rest/securitydata/cve"


def parse_package_state(record, majors):
    """Extrahiert die package_state-Zeilen eines Detail-Records.

    Nur Einträge für die gesuchten Release-Hauptversionen. Rückgabe:
    Liste von dicts mit package, release, cpe und fix_state.
    """
    rows = []
    for entry in record.get("package_state") or []:
        release = entry.get("product_name") or ""
        match = RELEASE_RE.search(release)
        if not match or match.group(1) not in majors:
            continue
        rows.append(
            {
                "package": entry.get("package_name") or "",
                "release": release,
                "cpe": entry.get("cpe") or "",
                "fix_state": entry.get("fix_state") or "",
            }
        )
    return rows


def list_recent(product, days, per_page=100):
    """Listet (cve_id, public_date) der letzten N Tage für ein Produkt.

    Generator über alle Seiten des Listen-Endpoints; ohne obere Grenze,
    damit frisch publizierte CVEs des heutigen Tages enthalten sind.
    """
    after = (timezone.localtime().date() - timedelta(days=days)).isoformat()
    page = 1
    while True:
        query = urlencode(
            {
                "product": product,
                "after": after,
                "per_page": per_page,
                "page": page,
            }
        )
        with urlopen(f"{LIST_URL}?{query}", timeout=60) as response:
            items = json.load(response)
        if not items:
            return
        for item in items:
            cve_id = item.get("CVE")
            if cve_id:
                yield cve_id, (item.get("public_date") or "")[:10]
        if len(items) < per_page:
            return
        page += 1


class Command(BaseCommand):
    help = (
        "Importiert package_state-Fix-Status (z. B. 'Under investigation') "
        "aus der Security Data API für CVEs ohne VEX-Dokument in der DB."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--days",
            type=int,
            default=14,
            help="Lookback-Fenster des Listen-Endpoints in Tagen (Default 14)",
        )
        parser.add_argument(
            "--products",
            default="8,9",
            help="Release-Hauptversionen, Komma-getrennt (Default '8,9')",
        )
        parser.add_argument(
            "--max-details",
            type=int,
            default=200,
            help="Obergrenze der Einzelabrufe pro Lauf (Default 200)",
        )
        parser.add_argument(
            "--json",
            action="store_true",
            help="Maschinenlesbare JSON-Ausgabe statt Text",
        )

    def handle(self, *args, **opts):
        majors = {p.strip() for p in opts["products"].split(",") if p.strip()}
        evaluated = set(Cve.objects.values_list("cve_id", flat=True))

        # 1.+2. Kandidaten sammeln: jüngste CVEs ohne VEX-Dokument.
        candidates: dict = {}
        for major in sorted(majors):
            product = f"Red Hat Enterprise Linux {major}"
            for cve_id, public_date in list_recent(product, opts["days"]):
                if cve_id in candidates or cve_id in evaluated:
                    continue
                candidates[cve_id] = public_date

        capped = sorted(candidates)[: opts["max_details"]]

        # 3. Details abrufen und package_state-Zeilen speichern.
        rows_written = 0
        fetch_errors = 0
        per_state: dict = {}
        for cve_id in capped:
            record = self._fetch_detail(cve_id)
            if record is None:
                fetch_errors += 1
                continue
            published = parse_datetime(record.get("public_date") or "")
            for row in parse_package_state(record, majors):
                Investigation.objects.update_or_create(
                    cve_id=cve_id,
                    release=row["release"],
                    package=row["package"],
                    defaults={
                        "cpe": row["cpe"],
                        "fix_state": row["fix_state"],
                        "public_date": published,
                        "record": record,
                    },
                )
                per_state.setdefault(row["release"], Counter())
                per_state[row["release"]][row["fix_state"]] += 1
                rows_written += 1

        # 4. Promovieren: Zeilen entfernen, deren CVE jetzt evaluiert ist.
        stale = Investigation.objects.filter(cve_id__in=evaluated)
        promoted = stale.count()
        stale.delete()

        if opts["json"]:
            self.stdout.write(
                json.dumps(
                    {
                        "days": opts["days"],
                        "candidates": len(candidates),
                        "details_fetched": len(capped) - fetch_errors,
                        "fetch_errors": fetch_errors,
                        "rows_written": rows_written,
                        "promoted": promoted,
                        "by_release": {
                            release: dict(counter)
                            for release, counter in sorted(per_state.items())
                        },
                    },
                    indent=2,
                )
            )
            return

        self.stdout.write(
            f"Kandidaten ohne VEX-Dokument: {len(candidates)}, "
            f"Details abgerufen: {len(capped) - fetch_errors} "
            f"(Cap {opts['max_details']}, {fetch_errors} Fehler)"
        )
        for release, counter in sorted(per_state.items()):
            states = ", ".join(
                f"{state}: {count}" for state, count in counter.most_common()
            )
            self.stdout.write(f"  {release}: {states}")
        self.stdout.write(
            self.style.SUCCESS(
                f"{rows_written} Zeilen geschrieben, "
                f"{promoted} promoviert (inzwischen evaluiert)"
            )
        )

    def _fetch_detail(self, cve_id):
        """Ruft das Detail-Record eines CVE ab; None bei Fehler."""
        try:
            with urlopen(f"{DETAIL_URL}/{cve_id}.json", timeout=60) as response:
                return json.load(response)
        except Exception as exc:  # noqa: BLE001
            self.stderr.write(f"{cve_id}: {exc}")
            return None
