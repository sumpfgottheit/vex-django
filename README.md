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

## Feed-Import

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

## Host-Abgleich: rpm -qa gegen die Datenbank

Auf dem Host die installierten RPMs erfassen (Epoch nicht vergessen, die
VEX-NEVRAs enthalten sie):

```bash
rpm -qa --qf "%{NAME}-%{EPOCH}:%{VERSION}-%{RELEASE}.%{ARCH}\n" > /tmp/rpms.txt
```

Dann gegen die Datenbank prüfen:

```bash
python manage.py check_rpms /tmp/rpms.txt --release "Enterprise Linux 9"
# oder für einen EUS-Host:
python manage.py check_rpms /tmp/rpms.txt --release "Extended Update Support"
# maschinenlesbar:
python manage.py check_rpms /tmp/rpms.txt --release "Enterprise Linux 9" --json
```

Klassifizierung pro RPM:

- `affected`: für den Stream liegen offene CVEs vor (`known_affected` auf
  Komponentenebene). Offene CVEs schlagen alles: ein RPM kann gleichzeitig
  einige CVEs fixen und für andere noch offen sein.
- `fixed`: exakte NEVRA als Fix geführt (die Ausgabe listet die gefixten CVEs)
- `not_affected`: explizit als `known_not_affected` markiert
- `no_statement`: keine Aussage in der Datenbank

Der Exit-Code ist `1`, wenn RPMs mit offenen CVEs gefunden wurden, sonst `0`
(skripttauglich für Daily-Checks). NVRA-Eingaben ohne Epoch werden über einen
epoch-toleranten Regex ebenfalls korrekt gegen die Fix-NEVRAs gematcht.

## Monatliche CVE-Statistik

```bash
# Standard: RHEL 8 und 9, letzte 24 Monate, nur known_affected, aus der DB
python manage.py cve_stats

# Varianten
python manage.py cve_stats --months 12 --products 9
python manage.py cve_stats --status all        # jede Erwähnung zählen
python manage.py cve_stats --source api        # direkt gegen die Security Data API
python manage.py cve_stats --json
```

Ein CVE zählt pro Release-Strom genau einmal (Dedup über EUS-Streams und
product_ids hinweg), gebucketet nach dem public_date des CVE. Der API-Modus
funktioniert ohne eingespielten Feed, filtert aber etwas breiter (u. a. auf
RHEL basierende Container-Produkte), weshalb DB- und API-Zahlen leicht
voneinander abweichen können.

## Under investigation: Fix-Status vor der VEX-Evaluation

Der VEX-Feed enthält erst CVEs mit abgeschlossener Bewertung. Die Security
Data API führt dagegen pro Release-Strom einen `fix_state` (`Under
investigation`, `Fix deferred`, `Out of support scope`, `Not affected`,
...). `import_investigations` macht diese Lücke sichtbar:

```bash
# Standard: letzte 14 Tage, RHEL 8 und 9
python manage.py import_investigations

# Varianten
python manage.py import_investigations --days 30 --products 9
python manage.py import_investigations --max-details 500   # Einzelabrufe begrenzen
python manage.py import_investigations --json
```

Ablauf: jüngste CVEs über den Listen-Endpoint sammeln, alle überspringen,
die bereits als VEX-Dokument in der DB sind, für den Rest das Detail-Record
abrufen und dessen `package_state`-Zeilen in `Investigation` speichern. Sobald
Red Hat evaluiert hat, entfernt der nächste Lauf die Zeilen (promoviert):
das VEX-Dokument ersetzt sie.

Hinweis: `package_state` ist im Listen-Endpoint der API unzuverlässig (oft
`null`, obwohl das Detail-Record Daten trägt), deshalb fragt das Command
jedes CVE einzeln ab. `--max-details` (Standard 200) begrenzt die Abrufe,
auch an Bulk-Tagen.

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

## Entwicklung

```bash
pip install -r requirements.txt ruff
PYTHONPATH=. django-admin makemigrations csaf_vex --settings=ci_settings
PYTHONPATH=. django-admin migrate --settings=ci_settings
PYTHONPATH=. django-admin test csaf_vex --settings=ci_settings
ruff check csaf_vex
```

CI läuft über GitHub Actions (`.github/workflows/ci.yml`): Ruff-Lint plus
Model-Validierung und Testlauf gegen SQLite mit den `ci_settings`.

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
