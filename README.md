# vex-django

Django-App, die den **binary RPM aware CSAF/VEX-Feed** von Red Hat in eine
relationale Datenbank importiert: eine VEX-Datei pro CVE, Fix-Status pro
Binär-RPM. Gedacht für CVE-Abgleiche gegen installierte RPMs, inklusive
Airgap-Setups.

**Feed-Quelle:** <https://security.access.redhat.com/data/csaf/v2/vex-feed/>

- Jahresverzeichnisse mit per-CVE-JSON-Dateien
- `changes.csv` (mehrfach täglich): geänderte Dateien für Delta-Syncs
- `deletions.csv`: vom Feed zurückgezogene Dateien
- Täglicher Voll-Snapshot `csaf_vex_YYYY-MM-DD.tar.zst` inkl. GPG-Signatur

## Datenmodell

| Modell   | Inhalt |
| -------- | ------ |
| `Cve`    | Ein VEX-Dokument: CVE-ID (Natural Key), CVSS3, Severity, Metadaten, SHA-256 und das komplette Roh-JSON (`document` JSONField) |
| `Product`| Ein `product_id` des Dokuments mit Fix-Status (`known_affected`, `fixed`, `first_fixed`, `known_not_affected`, `recommended`), NEVRA (`name`), PURL, Release-Name und Release-CPE |

Bei `fixed`/`first_fixed` enthält `Product.name` die volle NEVRA des Binär-RPM
(inkl. Epoch), bei `known_affected` den nackten Komponentennamen.

## Installation

```bash
pip install -r requirements.txt
```

`settings.py`:

```python
INSTALLED_APPS = [
    # ...
    "csaf_vex",
]
```

```bash
python manage.py migrate
```

## Verwendung

```bash
# Erstimport: entpackter tar.zst-Snapshot (oder Feed-Ordner)
python manage.py import_vex /pfad/zum/feed/

# Einmalig danach: importierte Stub-CVEs entfernen
python manage.py import_vex --purge-stubs

# Täglicher Delta-Sync im Airgap
python manage.py import_vex /pfad/zum/feed \
    --changes changes.csv --deletions deletions.csv
```

Der Import ist idempotent: Bereits bekannte CVEs mit identischem SHA-256
werden übersprungen; geänderte Dokumente werden atomar neu aufgebaut.

## Besonderheiten

- **Binary RPM aware:** Status pro Binär-RPM statt pro Source-RPM. Binär-RPMs
  ohne verwundbaren Code werden explizit als `known_not_affected` markiert
  (z. B. `vim-minimal`, obwohl der `vim`-SRPM betroffen ist).
- **Epoch beachten:** VEX-NEVRAs enthalten die Epoch; `rpm -qa` liefert sie
  standardmäßig nicht. Passendes Format:
  `rpm -qa --qf "%{NAME}-%{EPOCH}:%{VERSION}-%{RELEASE}.%{ARCH}\n"`
- **EUS/AUS/TUS/E4S:** Jeder Support-Stream ist ein eigener `product_name`
  im Feed (z. B. `Red Hat Enterprise Linux 9.4 Extended Update Support`,
  CPE `cpe:/o:redhat:rhel_eus:9.4::baseos`). Der Importer löst das Release
  über den product_name-Kontext (neues Format) bzw. die relationships
  (altes Format) auf. Fürs Host-Matching: `repository-to-cpe.json` aus dem
  Red Hat Security-Data-Portal verwenden, nicht die NEVRA.
- **Stubs:** Nicht evaluierte "not affected"-Dateien aus den öffentlichen
  CVE-Programm-Daten (ohne `product_status`) werden übersprungen; Red Hat
  entfernt sie seit Juni 2026 laufend (protokolliert in `deletions.csv`).
- **Formatwechsel:** Seit der GA auf der Red Hat Summit 2026 ist das
  vereinfachte VEX-Format (kein `product_family`/`architecture`-Nesting,
  standardisierte product_ids) aktiv. Der Parser verarbeitet beide
  Baumformen.

## Beispiel-Queries

```python
from csaf_vex.models import Cve, Product

# Ist ein konkretes installiertes RPM bereits gefixt?
Product.objects.filter(
    name="kernel-0:5.14.0-503.el9.x86_64", status="fixed"
).exists()

# Alle offenen (ungefixten) CVEs für ein Paket auf RHEL 9:
(Product.objects
    .filter(name="kernel",
            release__icontains="Enterprise Linux 9",
            status="known_affected")
    .values_list("cve__cve_id", flat=True)
    .distinct())

# Explizit nicht betroffene Binär-RPMs:
Product.objects.filter(
    status="known_not_affected", name__startswith="vim-minimal"
).values("cve__cve_id", "name")

# Offene CVEs im EUS-Stream:
Product.objects.filter(
    release__contains="Extended Update Support",
    status="known_affected",
    name="kernel",
).values("cve__cve_id", "release")
```
