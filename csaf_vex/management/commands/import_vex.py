"""Management-Command: Importiert Red-Hat-VEX-Dateien (binary RPM aware Feed)."""

from pathlib import Path

from django.core.management.base import BaseCommand

from csaf_vex.importer import (
    apply_deletions,
    import_from_changes,
    import_vex_dir,
    import_vex_file,
    purge_stubs,
)


class Command(BaseCommand):
    help = "Importiert Red-Hat-VEX-Dateien (binary RPM aware Feed)."

    def add_arguments(self, parser):
        parser.add_argument(
            "paths",
            nargs="*",
            help="Datei(en) oder Verzeichnis(se) mit VEX-JSONs",
        )
        parser.add_argument(
            "--changes",
            metavar="CSV",
            help="changes.csv: nur geänderte Dateien einspielen "
            "(Pfadargument = Feed-Wurzel)",
        )
        parser.add_argument(
            "--deletions",
            metavar="CSV",
            help="deletions.csv: zurückgezogene CVEs aus der DB entfernen",
        )
        parser.add_argument(
            "--force",
            action="store_true",
            help="Auch unveränderte Dateien (gleicher SHA-256) neu einspielen",
        )
        parser.add_argument(
            "--purge-stubs",
            action="store_true",
            help="Bereits importierte Stub-CVEs (ohne Product-Zuordnung) "
            "aus der DB entfernen",
        )

    def handle(self, *args, **opts):
        if not opts["paths"] and not (
            opts["changes"] or opts["deletions"] or opts["purge_stubs"]
        ):
            self.error(
                "Mindestens ein Pfad oder --changes/--deletions/--purge-stubs "
                "angeben."
            )
            return

        if opts["purge_stubs"]:
            removed = purge_stubs()
            self.stdout.write(self.style.SUCCESS(f"{removed} Stub-CVEs entfernt"))

        if opts["changes"]:
            root = opts["paths"][0] if opts["paths"] else "."
            res = import_from_changes(opts["changes"], root, force=opts["force"])
            self.stdout.write(
                self.style.SUCCESS(
                    f"Delta-Sync: {res['imported']} importiert, "
                    f"{res['skipped']} unverändert, "
                    f"{res['stubs']} Stubs übersprungen"
                )
            )
            for err in res["errors"]:
                self.stdout.write(self.style.ERROR(err))

        if opts["deletions"]:
            root = opts["paths"][0] if opts["paths"] else "."
            removed = apply_deletions(opts["deletions"], root)
            self.stdout.write(self.style.SUCCESS(f"{removed} Zeilen entfernt"))

        for raw_path in opts["paths"]:
            path = Path(raw_path)
            if path.is_dir():
                res = import_vex_dir(path, force=opts["force"])
                self.stdout.write(
                    self.style.SUCCESS(
                        f"{path}: {res['imported']} importiert, "
                        f"{res['skipped']} unverändert, "
                        f"{res['stubs']} Stubs übersprungen"
                    )
                )
                for err in res["errors"]:
                    self.stdout.write(self.style.ERROR(err))
            elif path.is_file():
                cve, imported = import_vex_file(path, force=opts["force"])
                if cve is None:
                    self.stdout.write("Stub übersprungen (kein product_status)")
                else:
                    state = "importiert" if imported else "unverändert (SHA-256)"
                    self.stdout.write(self.style.SUCCESS(f"{cve.cve_id}: {state}"))
