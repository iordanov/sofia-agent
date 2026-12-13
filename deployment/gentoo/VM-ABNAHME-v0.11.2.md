# Ergänzung zur VM-Abnahme v0.11.2

Status: Offline-Referenz, keine Live-Freigabe. Der Plan v0.11.1 bleibt gültig.

## Stufe A – Nicht privilegierte Offline-Prüfung

- Nur temporäre Testverzeichnisse in einer Wegwerf-VM, keine Host-Home-Mounts, keine echten Geheimnisse.
- Kernel mit `openat2`, `memfd_create`, `MFD_NOEXEC_SEAL` (Linux >= 6.3), procfs und Datei-xattr-Abfrage. Kein Fallback ohne Seals. Linux x86_64/aarch64; Referenztest auf x86_64.
- `python -m pytest -q tests/security/test_sealed_materialization.py` als normaler Benutzer. Erwartet: 82 bestanden, keine produktiven Prozesse.
- `PYTHONPATH=src python -m sofia.integration preflight` muss `execution_enabled: false` melden.
- Alle 13 PDF-Prüfsummen validieren. Die Hauptdatenbank bleibt Schema 5; das separate Worker-Ledger migriert beim expliziten Öffnen auf Schema 2. Vor Migration in der VM einen kontrollierten Inspektionsstand sichern; niemals einen alten Ledger produktiv reaktivieren.

## Stufe B – Vorbereitete physische Inventare (kein Prozessstart)

- Admin/provisioner stellt einen dedizierten, bereinigten, eigenständigen Test-Rootfs bereit. Keine Kopie von `/` oder `/home`, keine laufenden Host-Mounts. Nur reguläre Dateien und Verzeichnisse, keine Symlinks, Hardlinks, xattrs, special modes, Devices oder Mount-Übergänge. Rootfs muss für die spätere separate UID geeignet sein. Inventarlimit 4096 Einträge, 64 MiB pro Datei, 256 MiB pro Baum, Tiefe 32. Falls das gewählte Rootfs diese Grenzen nicht erfüllt, STOP; keine stillschweigende Lockerung.
- Vertrauenswürdig registrierte root FDs öffnen. Inventare und Digests vor einem etwaigen Freigabeschritt prüfen. Aufgenommene memfd-Payloads während der Prüfung offen halten. Aufnahme ohne erwarteten Digest ist nur Inventarisierung, keine Autorisierung.
- Für den Job `physical_toolchain` aus dem vollständigen Rootfs und exakten registrierten argv erstellen. Der zusätzliche Launcher-Baum enthält genau `bwrap` und `python3`; er bindet deren Bytes, nicht die hostseitigen dynamischen Loader/Bibliotheken. Mountpoint-Verzeichnisse `input`, `work`, `proc`, `dev` müssen leer sein. Rootfs enthält erforderlichen Tool-Pfad, `usr/bin/python3` und `opt/sofia/worker_entry.py`.
- `prepare_review` erzeugt eine kanonische NICHT ausführbare Konfigurationsreview. Der lokale vertrauenswürdige Provisionierer verifiziert beide Digests unabhängig und speichert sie über `AdmissionLedger.provision_physical`. Prüftest: `verify_physical_current` mit geänderten Bytes oder Limits verweigert; nach einem Fence-Widerruf verweigert; nach Neustart unveränderter Nachweis erneut prüfbar. Legacy-Grants sind nicht physisch attestiert.
- `export_tree` schreibt nur einen neuen Baum unter privatem Verzeichnis-FD 0700 und verifiziert den Inhalt erneut. Die Read-only-Modi sind kein Schutz gegen den Besitzer. Die exportierten Dateien dürfen NICHT als bereits sicher einbindbares Live-Rootfs betrachtet werden. Fehlerhafte Exporte bleiben in der privaten Quarantäne; nur der Admin räumt auf.

## Stufe C – Offene Abnahme vor irgendeinem echten Sandbox-Start

1. Tatsächlich unveränderliche Mount-Quellen mit privilegiengetrennter, vertrauenswürdiger Provisionierung (z. B. read-only verifizierte Images; Verfahren noch festzulegen), Prüfung des gesamten Host-Launcher-Laufzeitumfelds, vollständiger ausführbarer Rootfs mit Abhängigkeiten, Prüfung vor Mount/Exec und Schutz bis zum Ende des Jobs.
2. Authentifizierte menschliche Gesamtfreigabe, verbindliche Synchronisation Agent-Fence -> Worker-Fence, ACK und Recheck am Start, Stop laufender Jobs bei Widerruf, Recovery/Anti-Rollback-Konzept.
3. Erst nach separater Zustimmung echte Live-VM-Probes und später inert/harmloser Referenzbuild; Netzwerk-, Secret-, Dateisystem-, Prozess-, RAM-, CPU-, pids-, Disk-, Timeout- und Cleanup-Nachweise. Die bestehende SandboxWorker.run-Schnittstelle ist nicht an PhysicalReview gebunden und darf nicht als produktiver Ausführungspfad verwendet werden.

NO-GO solange FR04, FR05, NFR04 sowie die übrigen verpflichtenden Teilnachweise offen bleiben. Keine Dienstinstallation auf dem Gentoo-Game-Server und keine API- oder Worker-Ausführung.
