"""Management-Command: Prüft rpm -qa-Ausgaben gegen die VEX-Datenbank."""

import json
import re
import sys

from django.core.management.base import BaseCommand
from django.db.models import Q

from csaf_vex.models import Product

NEVRA_RE = re.compile(
    r"^(?P<name>.+)-(?P<epoch>\d+):(?P<version>[^-]+)"
    r"-(?P<release>.+)\.(?P<arch>[^.]+)$"
)
NVRA_RE = re.compile(
    r"^(?P<name>.+)-(?P<version>[^-]+)-(?P<release>.+)\.(?P<arch>[^.]+)$"
)


def parse_nevra(line):
    """Zerlegt eine rpm-qa-Zeile in name/epoch/version/release/arch.

    Unterstützt NEVRA mit Epoch ('kernel-0:5.14.0-503.el9_4.x86_64') und
    NVRA ohne ('kernel-5.14.0-503.el9_4.x86_64'). Rückgabe: dict oder
    None bei unparsebaren Zeilen.
    """
    match = NEVRA_RE.match(line)
    if match:
        return match.groupdict()
    match = NVRA_RE.match(line)
    if match:
        parsed = match.groupdict()
        parsed["epoch"] = None
        return parsed
    return None


class Command(BaseCommand):
    help = (
        "Prüft eine rpm -qa-Ausgabe gegen die VEX-Datenbank. "
        "Empfohlenes Erfassungsformat auf dem Host: "
        'rpm -qa --qf "%{NAME}-%{EPOCH}:%{VERSION}-%{RELEASE}.%{ARCH}\\n"'
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "rpm_list",
            help="Datei mit einer NEVRA/NVRA pro Zeile ('-' für stdin)",
        )
        parser.add_argument(
            "--release",
            help="Release-Filter als Substring, z. B. 'Enterprise Linux 9' "
            "oder 'Extended Update Support' für den EUS-Stream",
        )
        parser.add_argument(
            "--json",
            action="store_true",
            help="Maschinenlesbare JSON-Ausgabe statt Text",
        )

    def handle(self, *args, **opts):
        lines = self._read_lines(opts["rpm_list"])
        release_filter = opts["release"]

        results = []
        for line in lines:
            parsed = parse_nevra(line)
            if parsed is None:
                results.append({"rpm": line, "state": "unparseable"})
                continue
            results.append(self._classify(line, parsed, release_filter))

        summary = self._summary(results)
        if opts["json"]:
            self.stdout.write(
                json.dumps({"summary": summary, "results": results}, indent=2)
            )
        else:
            self._write_text(results, summary)

        # Exit-Code 1, wenn RPMs mit offenen CVEs gefunden wurden
        # (skripttauglich für den Daily-Check).
        if summary.get("affected", 0) > 0:
            sys.exit(1)

    def _read_lines(self, rpm_list):
        if rpm_list == "-":
            return [line.strip() for line in sys.stdin if line.strip()]
        with open(rpm_list) as fh:
            return [line.strip() for line in fh if line.strip()]

    def _classify(self, line, parsed, release_filter):
        """Klassifiziert ein installiertes RPM gegen die VEX-Daten.

        Reihenfolge: offene CVEs schlagen alles. Ein RPM kann nämlich
        gleichzeitig einige CVEs fixen (exakte NEVRA in 'fixed') und
        für andere noch offen sein ('known_affected' auf Komponenten-
        Ebene). Erst wenn nichts offen ist, gelten 'fixed' /
        'known_not_affected' als abschließende Aussage.
        """
        name = parsed["name"]
        scope = Q()
        if release_filter:
            scope &= Q(release__icontains=release_filter)

        fixed_cves = sorted(
            Product.objects.filter(
                scope, status__in=("fixed", "first_fixed")
            )
            .filter(self._fixed_filter(line, parsed))
            .values_list("cve__cve_id", flat=True)
            .distinct()
        )

        not_affected = (
            Product.objects.filter(scope, status="known_not_affected")
            .filter(Q(name=line) | Q(name=name))
            .exists()
        )

        open_cves = sorted(
            Product.objects.filter(
                scope, status="known_affected", name=name
            )
            .values_list("cve__cve_id", flat=True)
            .distinct()
        )

        if open_cves:
            state = "affected"
        elif fixed_cves:
            state = "fixed"
        elif not_affected:
            state = "not_affected"
        else:
            state = "no_statement"

        result = {"rpm": line, "state": state}
        if open_cves:
            result["open_cves"] = open_cves
        if fixed_cves:
            result["fixes_cves"] = fixed_cves
        return result

    def _fixed_filter(self, line, parsed):
        """Exakter NEVRA-Match; ohne Angabe der Epoch epoch-tolerant."""
        if parsed["epoch"]:
            return Q(name=line)
        pattern = (
            rf"^{re.escape(parsed['name'])}-\d+:"
            rf"{re.escape(parsed['version'])}-{re.escape(parsed['release'])}"
            rf"\.{re.escape(parsed['arch'])}$"
        )
        return Q(name=line) | Q(name__regex=pattern)

    def _summary(self, results):
        counts = {}
        for result in results:
            counts[result["state"]] = counts.get(result["state"], 0) + 1
        return counts

    def _write_text(self, results, summary):
        for result in results:
            parts = [f"{result['rpm']}: {result['state'].upper()}"]
            if result.get("open_cves"):
                parts.append("offen: " + ", ".join(result["open_cves"]))
            if result.get("fixes_cves"):
                parts.append("fixt: " + ", ".join(result["fixes_cves"]))
            self.stdout.write(" | ".join(parts))
        self.stdout.write("")
        self.stdout.write(
            "Zusammenfassung: "
            + ", ".join(f"{key}: {value}" for key, value in sorted(summary.items()))
        )
