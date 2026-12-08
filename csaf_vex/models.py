"""Django-Modelle für per-CVE VEX-Dokumente (Red Hat binary RPM aware Feed)."""

from django.db import models


class Cve(models.Model):
    """Ein per-CVE VEX-Dokument (document.tracking.id == CVE-Nummer)."""

    cve_id = models.CharField(max_length=20, unique=True)
    title = models.CharField(max_length=512, blank=True)
    description = models.TextField(blank=True)
    severity = models.CharField(max_length=16, blank=True)  # aggregate_severity
    cvss3_score = models.FloatField(null=True, blank=True)
    cvss3_vector = models.CharField(max_length=255, blank=True)
    published = models.DateTimeField(null=True, blank=True)
    updated = models.DateTimeField(null=True, blank=True)
    version = models.CharField(max_length=32, blank=True)
    sha256 = models.CharField(max_length=64, unique=True)
    document = models.JSONField()

    class Meta:
        ordering = ["-updated"]

    def __str__(self):
        return self.cve_id


class Product(models.Model):
    """Ein product_id aus dem VEX-Dokument mit seinem Fix-Status.

    Bei 'fixed'/'first_fixed' ist `name` die NEVRA des Binär-RPM
    (inkl. Epoch, z. B. 'kernel-0:5.14.0-503.el9.x86_64').
    Bei 'known_affected' ist es der nackte Komponentenname
    (z. B. 'kernel'), weil das Paket noch ungefixt ist.
    `release` ist das zugehörige Produkt (z. B. 'Red Hat Enterprise
    Linux 9'), aufgelöst über die relationships des product_tree.
    """

    STATUS = [
        ("known_affected", "known_affected"),
        ("fixed", "fixed"),
        ("first_fixed", "first_fixed"),
        ("known_not_affected", "known_not_affected"),
        ("recommended", "recommended"),
    ]

    cve = models.ForeignKey(
        Cve, on_delete=models.CASCADE, related_name="products"
    )
    product_id = models.CharField(max_length=255)
    name = models.CharField(max_length=512, blank=True)
    release = models.CharField(max_length=255, blank=True)
    cpe = models.CharField(max_length=255, blank=True)    # CPE des Releases
    purl = models.CharField(max_length=512, blank=True)   # PURL des RPM
    status = models.CharField(max_length=20, choices=STATUS, db_index=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["cve", "product_id", "status"],
                name="uniq_vex_status",
            ),
        ]
        indexes = [
            models.Index(fields=["status", "name"]),
            models.Index(fields=["release", "status"]),
        ]

    def __str__(self):
        return f"{self.cve.cve_id}: {self.name} ({self.status})"


class Investigation(models.Model):
    """Ein package_state-Eintrag der Security-Data-API (Fix-Status).

    Genau die CVEs, die noch kein evaluiertes VEX-Dokument haben: Der
    VEX-Feed kennt keinen 'Under investigation'; erst mit abgeschlossener
    Bewertung erscheint das Dokument (product_status). Dieses Modell
    füllt die Lücke mit den fix_state-Aussagen der API ('Under
    investigation', 'Fix deferred', 'Out of support scope', 'Not
    affected', ...). Sobald das zugehörige VEX-Dokument importiert
    wurde, entfernt import_investigations die Zeilen ('promoviert').
    """

    cve_id = models.CharField(max_length=20, db_index=True)
    package = models.CharField(max_length=255)
    release = models.CharField(max_length=255)
    cpe = models.CharField(max_length=255, blank=True)
    fix_state = models.CharField(max_length=32)
    public_date = models.DateTimeField(null=True, blank=True)
    record = models.JSONField(default=dict, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["cve_id", "release", "package"],
                name="uniq_investigation",
            ),
        ]
        indexes = [
            models.Index(fields=["release", "fix_state"]),
            models.Index(fields=["package", "fix_state"]),
        ]

    def __str__(self):
        return f"{self.cve_id}: {self.package} ({self.fix_state})"
