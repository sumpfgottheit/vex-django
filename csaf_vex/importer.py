"""Importer für den binary-RPM-aware VEX-Feed von Red Hat (vex-feed)."""

import csv
import hashlib
import json
from pathlib import Path

from django.db import transaction
from django.utils.dateparse import parse_datetime

from .models import Cve, Product


def _walk_products(doc):
    """product_tree parsen (altes und neues VEX-Format).

    RPM-Einträge erben ihr Release über den Kontext: jeder
    'product_name'-Zweig (z. B. 'Red Hat Enterprise Linux 9.4 Extended
    Update Support') definiert name/cpe; alles darunter Liegende wird
    mit diesem Release annotiert. Im alten Format lieferten zusätzlich
    die 'default_component_of' relationships dieses Mapping; sie werden
    als Fallback weiterhin ausgewertet.

    Rückgabe:
      products     : {product_id: {name, cpe, purl, release, release_cpe}}
      groups       : {group_id: [product_ids]}
      component_of : {product_id des RPM: product_id des Releases}
    """
    products, groups, component_of = {}, {}, {}
    tree = doc.get("product_tree") or {}

    for group in tree.get("product_groups") or []:
        if group.get("group_id"):
            groups[group["group_id"]] = list(group.get("product_ids") or [])

    def walk(branch, release_name="", release_cpe=""):
        product = branch.get("product") or {}
        if branch.get("category") == "product_name" and product.get("product_id"):
            release_name = product.get("name", "") or release_name
            release_cpe = (
                (product.get("product_identification_helper") or {}).get("cpe", "")
                or release_cpe
            )

        def register(fp):
            pid = fp.get("product_id")
            if not pid:
                return
            helper = fp.get("product_identification_helper") or {}
            products[pid] = {
                "name": fp.get("name", ""),
                "cpe": helper.get("cpe", ""),
                "purl": helper.get("purl", ""),
                "release": release_name,
                "release_cpe": release_cpe,
            }

        # CSAF 2.0: jede Branch trägt ihr Produkt in 'product' (Typ
        # full_product_name_t). 'full_product_names'-Arrays sind in
        # product_tree nicht vorgesehen, werden aber defensiv mitgelesen.
        register(product)
        for fp in branch.get("full_product_names") or []:
            register(fp)
        for child in branch.get("branches") or []:
            walk(child, release_name, release_cpe)

    walk(tree)

    for rel in tree.get("relationships") or []:
        if rel.get("category") == "default_component_of":
            component_of[rel.get("product_reference")] = rel.get(
                "relates_to_product_reference"
            )

    return products, groups, component_of


def _resolve(pid, products, groups):
    """product_id oder group_id -> Liste konkreter product_ids."""
    if pid in products:
        return [pid]
    return groups.get(pid, [])


def _score(vuln):
    """Ersten CVSS-v3-Score aus vulnerabilities[].scores ziehen."""
    for entry in vuln.get("scores") or []:
        cvss3 = entry.get("cvss_v3") or {}
        if "baseScore" in cvss3:
            return cvss3["baseScore"], cvss3.get("vectorString", "")
    return None, ""


def _text(entries, lang="en"):
    """Sprachliste ({lang, text}) -> Text, bevorzugt in der Wunschsprache."""
    entries = entries or []
    for e in entries:
        if (e.get("lang") or "").lower().startswith(lang):
            return e.get("text", "")
    return entries[0].get("text", "") if entries else ""


def _is_stub(doc):
    """Erkennt automatisch generierte 'not affected'-Stub-Dateien.

    Solche Dateien wurden allein aus den öffentlichen Daten des
    CVE-Programms erzeugt: Beschreibung, Referenzen und eine pauschale
    (nicht evaluierte) Aussage, dass Red-Hat-Produkte nicht betroffen
    sind. Sie enthalten weder product_tree-Einträge noch product_status.
    Red Hat entfernt sie seit Juni 2026 laufend aus dem Feed
    (protokolliert in deletions.csv). Echte, evaluierte
    'known_not_affected'-Aussagen haben stets product_status und bleiben
    von dieser Erkennung unberührt.
    """
    tree = doc.get("product_tree") or {}
    has_products = bool(tree.get("branches")) or bool(
        tree.get("product_groups")
    )
    has_status = any(
        (v or {}).get("product_status") for v in doc.get("vulnerabilities") or []
    )
    return not has_products and not has_status


def import_vex_file(path, *, force=False, skip_stubs=True):
    """Spielt eine VEX-JSON-Datei ein. Rückgabe: (cve, wurde_importiert).

    Stub-Dateien (siehe _is_stub) werden bei skip_stubs=True (Standard)
    gar nicht erst importiert; Rückgabe ist dann (None, False).

    Bereits bekannte CVEs mit identischem SHA-256 werden übersprungen
    (idempotent). Geänderte Dokumente (neue Version) werden überschrieben:
    abgeleitete Product-Zeilen werden zuerst verworfen, dann neu aufgebaut.
    """
    raw = Path(path).read_bytes()
    doc = json.loads(raw)
    document = doc.get("document") or {}
    tracking = document.get("tracking") or {}
    cve_id = tracking.get("id") or Path(path).stem
    digest = hashlib.sha256(raw).hexdigest()

    if skip_stubs and _is_stub(doc):
        return None, False

    existing = Cve.objects.filter(cve_id=cve_id).first()
    if existing and existing.sha256 == digest and not force:
        return existing, False

    vulns = doc.get("vulnerabilities") or []
    vuln = next((v for v in vulns if v.get("cve") == cve_id), vulns[0] if vulns else {})
    score, vector = _score(vuln)

    with transaction.atomic():
        cve, _ = Cve.objects.update_or_create(
            cve_id=cve_id,
            defaults={
                "title": vuln.get("title", ""),
                "description": _text(vuln.get("description")),
                "severity": (document.get("aggregate_severity") or {}).get("text", ""),
                "cvss3_score": score,
                "cvss3_vector": vector,
                "published": parse_datetime(tracking.get("initial_release_date", "")),
                "updated": parse_datetime(tracking.get("current_release_date", "")),
                "version": tracking.get("version", ""),
                "sha256": digest,
                "document": doc,
            },
        )
        # Abgeleitete Zeilen eines Re-Imports verwerfen.
        cve.products.all().delete()

        products, groups, component_of = _walk_products(doc)

        rows = []
        for status_name, pids in (vuln.get("product_status") or {}).items():
            for pid in pids or []:
                for resolved in _resolve(pid, products, groups):
                    info = products.get(resolved)
                    if info is None:
                        continue
                    # Release: primär über den product_name-Kontext des
                    # neuen Formats, Fallback über relationships.
                    release_pid = component_of.get(resolved, "")
                    release_info = products.get(release_pid, {})
                    rows.append(
                        Product(
                            cve=cve,
                            product_id=resolved,
                            name=info["name"],
                            release=info["release"]
                            or release_info.get("name", ""),
                            cpe=info["release_cpe"]
                            or release_info.get("release_cpe", "")
                            or release_info.get("cpe", ""),
                            purl=info["purl"],
                            status=status_name,
                        )
                    )
        if rows:
            Product.objects.bulk_create(
                rows, ignore_conflicts=True, batch_size=2000
            )

    return cve, True


def import_vex_dir(path, *, force=False):
    """Importiert alle *.json unterhalb eines Verzeichnisses (rekursiv).

    Der Feed ist nach Jahren verschachtelt (2023/cve-2023-20593.json),
    deshalb rglob. provider-metadata.json ist kein VEX-Dokument.
    """
    results = {"imported": 0, "skipped": 0, "stubs": 0, "errors": []}
    for p in sorted(Path(path).rglob("*.json")):
        if p.name == "provider-metadata.json":
            continue
        try:
            cve, imported = import_vex_file(p, force=force)
            if cve is None:
                results["stubs"] += 1
            elif imported:
                results["imported"] += 1
            else:
                results["skipped"] += 1
        except Exception as exc:  # noqa: BLE001
            results["errors"].append(f"{p.name}: {exc}")
    return results


def import_from_changes(changes_csv, feed_root, *, force=False):
    """Delta-Sync: nur die in changes.csv gelisteten Dateien einspielen.

    Das Format der CSV wird defensiv gelesen: jede Zelle, die auf '.json'
    endet, wird als Pfad interpretiert (relativ zum feed_root oder absolut).
    """
    root = Path(feed_root)
    results = {"imported": 0, "skipped": 0, "stubs": 0, "errors": []}
    with open(changes_csv, newline="") as fh:
        for row in csv.reader(fh):
            for cell in row:
                cell = cell.strip()
                if not cell.endswith(".json"):
                    continue
                p = Path(cell) if Path(cell).is_absolute() else root / cell
                if not p.is_file():
                    results["errors"].append(f"fehlt: {p}")
                    continue
                try:
                    cve, imported = import_vex_file(p, force=force)
                    if cve is None:
                        results["stubs"] += 1
                    elif imported:
                        results["imported"] += 1
                    else:
                        results["skipped"] += 1
                except Exception as exc:  # noqa: BLE001
                    results["errors"].append(f"{p.name}: {exc}")
    return results


def apply_deletions(deletions_csv, feed_root):
    """Entfernt CVEs, deren VEX-Dateien der Feed zurückgezogen hat.

    Liest defensiv alle '.json'-Zellen der deletions.csv und leitet aus
    dem Dateinamen (cve-YYYY-NNNNN.json) die CVE-ID ab.
    """
    root = Path(feed_root)
    removed = 0
    with open(deletions_csv, newline="") as fh:
        for row in csv.reader(fh):
            for cell in row:
                cell = cell.strip()
                if not cell.endswith(".json"):
                    continue
                stem = Path(cell).stem
                cve_id = stem.upper() if stem.lower().startswith("cve-") else ""
                if cve_id:
                    deleted, _ = Cve.objects.filter(cve_id=cve_id).delete()
                    removed += deleted
    return removed


def purge_stubs():
    """Entfernt bereits importierte Stub-CVEs aus der Datenbank.

    Heuristik: Stub-Dateien erzeugen Cve-Zeilen ohne einzige Product-
    Zuordnung. Evaluierte CVEs haben mindestens einen product_status-
    Eintrag (auch 'known_not_affected'), also mindestens eine Product-
    Zeile. Nützlich, wenn der Feed-Voll-Snapshot vor der Stub-Entfernung
    durch Red Hat (seit Juni 2026, protokolliert in deletions.csv)
    eingespielt wurde.
    """
    deleted, _ = Cve.objects.filter(products__isnull=True).delete()
    return deleted
