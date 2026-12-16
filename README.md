# Sofia Agent

## v0.11.8-r7 RC1 · 16.12.2026

[Prüfbericht](docs/releases/v0.11.8-r7/Sofia-Agent-r7-RC1.pdf) · [Prüfanleitung](docs/validation/v0.11.8-r7/RC1.md)

Der isolierte synthetische Make-Lauf und die vier Grenztests auf tron waren erfolgreich.
Die externe RC1-Prüfung startet keine VM. Produktivbetrieb bleibt gesperrt.


Gentoo Remote Development and Administration System

## v0.11.8-r6 · RC1

[Diagnose und Offline-Abnahme](docs/validation/v0.11.8-r6/RC1.md) · [PDF](docs/releases/v0.11.8-r6/Offline-RC1.pdf)

Der Diagnoseboot auf tron bestand alle fünf Gruppen. Die Anwendung startet keine VM. Die unabhängige Sicherheitsprüfung und die Produktionsfreigabe bleiben offen.

## v0.11.8-r5 · Kontrollierte Gastdiagnose (Offline-Entwurf)

[Prüfplan und Grenzen](docs/validation/v0.11.8-r5/Offline.md). Der Diagnose-Init bleibt vom r4-Basisarchiv getrennt. Kein VM-Start oder automatischer Betrieb.

## v0.11.8-r4 · Offline-RC1

[Prüfanleitung](docs/validation/v0.11.8-r4/Offline.md) · [Technischer Bericht D5](docs/releases/v0.11.8-r4/Offline.pdf)

Der neue Prüfer liest die externe v4-Inbox. Der Entwurf enthält getrennte Diagnosequellen und keinen neuen Startpfad. r3 ist der technische Ausgangspunkt. Eine Freigabe als Baseline ist separat zu entscheiden.

## Bisheriger Stand v0.11.8-r3 · Offline-Releasekandidat RC1

Stand 15.12.2026. Profil v4 mit 641 Dateien und 86 ELF-Objekten. Auf Gentoo bestanden nach der Testkorrektur 1.864 Tests, 19 wurden übersprungen. r2 bleibt die genehmigte Offline-Baseline. Keine Start- oder Betriebsfreigabe.

[Abnahmebericht RC1](docs/releases/v0.11.8-r3/Offline-RC1.pdf) · [Testprotokoll](docs/validation/v0.11.8-r3/Testbericht.txt)

Die Paketversion bleibt wie im geprüften Stand bei `0.11.8.dev3`. RC1 bezeichnet den Prüfstand der Revision r3.

KI-gestützte, kontrollierte Softwareentwicklung und Systemanalyse unter Linux. Der Agent soll mit einem separaten, unprivilegierten Benutzerkonto arbeiten. Ausführung erfolgt nur innerhalb autorisierter Grenzen und einer technisch erzwungenen Isolation.

Die Anforderungs- und Architekturphase sind als Entwurf dokumentiert. Das Domain Model v0.3.0 ist als Entwicklungsbaseline freigegeben. Der Application Core implementiert Use-Cases, Ports, Freigaben, Orchestrierung und Recovery mit rein simulierten Adaptern. Keine produktive Ausführung, kein echter Modellaufruf und keine Serverinstallation. v0.4.0 ist als Entwicklungsbaseline freigegeben. Die Security Engine v0.5.0 ergänzt projektbezogene Rollen, Payload-Allowlisting, einen Authentifizierungsvertrag und Kontextfilter. Nur die strikte Test-Komposition `compose_secure_for_tests` nutzt diese Regeln vollständig; kein produktiver Startpfad. v0.5.0 wurde als Entwicklungsbaseline freigegeben. v0.6.0 ergänzt Linux-Primitiven und einen experimentellen, nicht produktiv verdrahteten Worker. Keine Serverinstallation oder produktive Ausführung; die Live-Isolationsabnahme steht aus.

v0.6.0 ist als Entwicklungsbaseline freigegeben, nicht für den produktiven Worker-Betrieb. v0.7.0 ergänzt einen kontrollierten OpenAI-Responses-Adapter, einen alternativen Backend-Vertrag, strukturierte Aktionsvorlagen, Token-/Kostenschätzung und atomaren prozesslokalen Versand-Replay-Schutz. Kein produktiver Composition Root, kein echter API-Aufruf, keine Serverinstallation. Der Live-Transport ist standardmäßig deaktiviert.

v0.7.0 wurde als Entwicklungsbaseline freigegeben, ausdrücklich ohne produktive API- oder Worker-Freigabe. v0.8.0 ergänzt SQLite-Repositories, zwei überprüfte Schema-Migrationen, transaktionale Budget-/Versandbindung, persistente Intents und Beobachtungen, Projektwissen, Audit-Ereignisse und lokale prozessübergreifende Sperren mit Fencing-Token. Recovery bewahrt offene Intents und sperrt ungeklärte Budgets. Backups und Restores sind nur zur Inspektion freigegeben; kein Wiederaufleben alter Freigaben. Kein produktiver Composition Root oder Dienststart.

v0.8.0 ist als Entwicklungsbaseline freigegeben, nicht für produktive API- oder Worker-Ausführung. v0.9.0 ergänzt einen ausschließlich virtuellen SQLite-Workspace (Schema v3), digestgebundene Datei-Replacements, Snapshots, projektbezogene Pins, Restore, Build-/Test-/Git-Vorschauen und unveränderliche Ergebnisprotokolle. Die tatsächlichen virtuellen Effekte und Beobachtungen werden atomar gespeichert. Build, Test und Git-Commit bleiben SKIP; kein Host-Schreibzugriff, kein Prozessstart, kein echter Git-Commit und keine produktive Komposition.

v0.9.0 ist als Entwicklungsbaseline freigegeben, nicht für produktive API- oder Worker-Ausführung. v0.10.0 integriert eine lokale Offline-CLI, einen strikten SQLite-Composition-Root (Schema v4), UID-gebundene Unix-RPC, die persistente Konfigurationsbindung und die getrennte Worker-Health-IPC. Virtuelle Aktionen bleiben menschlich autorisiert, Build/Test/Git-Vorschauen bleiben SKIP. Kein Live-API-Backend, kein Worker-Job-Protokoll, keine Serverinstallation. systemd-Definitionen sind statische, standardmäßig nicht gestartete Entwürfe. Der produktive Betrieb ist nicht freigegeben.

v0.10.0 ist als Entwicklungsbaseline freigegeben, ausdrücklich ohne produktive API- oder Worker-Ausführung. v0.11.0 ergänzt dauerhafte RPC-Änderungsansprüche (SQLite v5), strengere JSON- und Socket-Pfadvalidierung, Architektur- und CLI-/Health-Tests sowie eine vollständige Zuordnung der ursprünglichen 35 Anforderungen, 15 Use-Cases und 15 Sicherheitspositionen. Die Nachweise beziehen sich auf das Offline-System; reale Builds, Git, API und Sandbox-Abnahme bleiben offen. **Kein Go für einen produktiven v1.0.0-Release nach der ursprünglichen SRS.**

v0.11.0 ist als Entwicklungsbaseline freigegeben, ausdrücklich ohne produktive API- oder Worker-Ausführung. v0.11.1 ergänzt ein separat testbares Job-Zulassungsprotokoll mit SO_PEERCRED, vollständigem kanonischem Job-Digest, unabhängiger lokaler Gesamtfreigabe und persistenter Worker-Fencing-Datenbank. Eine Zulassung ist keine Ausführung, kein Build-Erfolg und kein Live-Isolationsnachweis. Der produktive Composition Root, die Health-IPC und das Hauptschema v5 bleiben unverändert. Kein automatischer Job-Dispatch; kein produktiver Release.

v0.11.1 ist als Entwicklungsbaseline freigegeben, ausdrücklich ohne produktive API-/Worker-Ausführung. v0.11.2 ergänzt vollständige kanonische Datei- und Verzeichnisinventare, Linux-memfd-Seals, FD-basierte Erfassung ohne Symlink-/Mount-Ausbruch, verifizierten Export in private neue Staging-Verzeichnisse und eine separat digestgebundene physische Sandbox-Review. Atomare physische Review-Registrierung im separaten Worker-Ledger Schema v2, mit Migration bestehender v1-Claims ohne implizite Aufwertung. Keine Änderung der Live-Launcher, keine Produktionsfreigabe. Die versiegelten Bytes sind unveränderlich; die exportierten Pfade sind es gegenüber ihrem Eigentümer nicht.

v0.11.2 ist als Entwicklungsbaseline freigegeben, ausdrücklich ohne produktive API-/Worker-Ausführung. v0.11.3 ergänzt einen expliziten Offline-FenceCoordinator unter dem tatsächlichen SQLite-Projektguard, dauerhafte ACKs und Einmal-Dispatch-Claims (Agent-Schema v6), getrennte Worker-Synchronisation und eine unabhängige menschliche Gesamtfreigabe über registrierte Nicht-Root-UIDs (Worker-Schema v3). Der kombinierte historische Zulassungsnachweis bindet Job, Fence-ACK, physische Review und Operator-ACK; er ist kein Ausführungsergebnis. Nur für ausdrücklich registrierte Projekte gilt das neue Protokoll; die bisherige Offline-Komposition bleibt unverändert. Versiegelte deterministische Archive bereiten die spätere Image-Erstellung vor, sind aber keine mountbaren Abbilder. Kein produktiver Start, kein globaler Live-Lease, keine automatisch synchronisierten Offline-Operationen.

- [Fence-Synchronisation und Gesamtfreigabe v0.11.3 (PDF)](docs/releases/v0.11.3/Fence-Synchronisation-Gesamtfreigabe.pdf)
- [Editierbare Dokumentation](docs/validation/v0.11.3/Fence-Synchronisation-Gesamtfreigabe.md)
- [Testbericht](docs/validation/v0.11.3/Testbericht.txt)
- [VM-Abnahmeplan](deployment/gentoo/VM-ABNAHME-v0.11.3.md)

- [Sichere Materialisierung v0.11.2 (PDF)](docs/releases/v0.11.2/Sichere-Materialisierung.pdf)
- [Editierbare Dokumentation](docs/validation/v0.11.2/Sichere-Materialisierung.md)
- [Testbericht](docs/validation/v0.11.2/Testbericht.txt)

- [Worker-Zulassung und Fencing v0.11.1 (PDF)](docs/releases/v0.11.1/Worker-Zulassung-Fencing.pdf)
- [Editierbare Dokumentation](docs/validation/v0.11.1/Worker-Zulassung-Fencing.md)
- [Testbericht](docs/validation/v0.11.1/Testbericht.txt)
- [Abnahmeplan für isolierte Test-VM](deployment/gentoo/VM-ABNAHME-v0.11.1.md)

- [Validierung und Sicherheitsabnahme v0.11.0 (PDF)](docs/releases/v0.11.0/Validierung-Sicherheitsabnahme.pdf)
- [Editierbarer Abnahmebericht](docs/validation/v0.11.0/Validierung-Sicherheitsabnahme.md)
- [Testbericht](docs/validation/v0.11.0/Testbericht.txt)

- [Systemintegration v0.10.0 (PDF)](docs/releases/v0.10.0/Systemintegration.pdf)
- [Editierbare Integrationsdokumentation](docs/integration/v0.10.0/Systemintegration.md)
- [Testbericht](docs/integration/v0.10.0/Testbericht.txt)
- [Offline-CLI und Provisionierungsvertrag](deployment/gentoo/systemd/README.md)
- Read-only: `PYTHONPATH=src python -m sofia.integration preflight`.

- [Development Engine v0.9.0 (PDF)](docs/releases/v0.9.0/Development-Engine.pdf)
- [Editierbare Entwicklungsdokumentation](docs/development/v0.9.0/Development-Engine.md)
- [Testbericht](docs/development/v0.9.0/Testbericht.txt)

- [Persistent Memory v0.8.0 (PDF)](docs/releases/v0.8.0/Persistent-Memory.pdf)
- [Editierbare Persistenzdokumentation](docs/persistence/v0.8.0/Persistent-Memory.md)
- [Testbericht](docs/persistence/v0.8.0/Testbericht.txt)

- [KI-Integration v0.7.0 (PDF)](docs/releases/v0.7.0/KI-Integration.pdf)
- [Editierbare KI-Dokumentation](docs/model/v0.7.0/KI-Integration.md)
- [Testbericht](docs/model/v0.7.0/Testbericht.txt)

- [Linux Infrastructure v0.6.0 (PDF)](docs/releases/v0.6.0/Linux-Infrastructure.pdf)
- [Editierbare Linux-Dokumentation](docs/linux/v0.6.0/Linux-Infrastructure.md)
- [Testbericht](docs/linux/v0.6.0/Testbericht.txt)
- [Gentoo-Provisionierungsvertrag](deployment/gentoo/README.md)
- Read-only Preflight: `PYTHONPATH=src python -m sofia.infrastructure.linux`.

- [Security Engine v0.5.0 (PDF)](docs/releases/v0.5.0/Security-Engine.pdf)
- [Editierbare Security-Dokumentation](docs/security/v0.5.0/Security-Engine.md)
- [Lokaler Sicherheitstestbericht](docs/security/v0.5.0/Testbericht.txt)

- [Application Core v0.4.0 (PDF)](docs/releases/v0.4.0/Application-Core.pdf)
- [Editierbare Application-Dokumentation](docs/application/v0.4.0/Application-Core.md)
- [Lokaler Testbericht](docs/application/v0.4.0/Testbericht.txt)

- [Domain Model v0.3.0 (PDF)](docs/releases/v0.3.0/Domain-Modell.pdf)
- [Editierbare Domain-Dokumentation](docs/domain/v0.3.0/Domain-Modell.md)
- Lokale Tests: `python -m pytest -q` (pytest erforderlich, Python >= 3.11).

- [Architekturentwurf v0.2.0 (PDF)](docs/releases/v0.2.0/Architekturentwurf.pdf)
- [Editierbarer Architekturentwurf](docs/architecture/v0.2.0/Architekturentwurf.md)

- [Anforderungsspezifikation v0.1.0 (PDF)](docs/releases/v0.1.0/Anforderungsspezifikation.pdf)
- [Änderungshistorie](CHANGELOG.md)
- [Sicherheitsgrundsätze](SECURITY.md)
- [Architekturentscheidungen](docs/adr/README.md)

## Versionsverwaltung

`main`: dokumentierte Meilensteine mit gekennzeichnetem Freigabestatus; `develop`: Arbeitsstand; `feature/*`: einzelne Änderungen. Der initiale Tag `v0.1.0-draft` kennzeichnet den Entwurf, nicht eine formell abgenommene Version. Der Tag `v0.1.0` bleibt der tatsächlichen Freigabe vorbehalten.

## Lizenz

Noch nicht festgelegt. Dieses Repository soll zunächst privat bleiben. Keine Veröffentlichung oder Weitergabe ohne Entscheidung des Projektinhabers.

## v0.11.4 – Verifizierte unveränderliche Images (Entwurf)

v0.11.3 ist ausschließlich als Entwicklungsbaseline freigegeben. Der Offline-ROMFS-Builder erzeugt echte, deterministische Dateisystem-Format-Bytes aus SealedTree-Inventaren. Ein eigenständiger Parser verifiziert sämtliche Einträge, Links, Modi, Inhalte, Prüfsummen und Padding. Die versiegelten Image-FDs sind weder Mount- noch Ausführungsberechtigungen. Worker-Schema v4 erlaubt eine einmalige Imagepflicht bei neuer synchronisierter Projektregistrierung. Der genaue Image-Nachweis wird Teil der durch den separaten Operator genehmigten physischen Review; der lokale Worker kann nach erneuter Prüfung und aktuellem Fence drei Read-only-FDs pinnen. Der Standard-Offline-Dienst bleibt unverändert. Kein Host-Mount, kein produktiver Job/API-Aufruf. ROMFS ist ein begrenztes Referenzformat, kein vollständiges Gentoo-Rootfs oder Live-Integritätsnachweis.

- [Verifizierte Images v0.11.4 (PDF)](docs/releases/v0.11.4/Verifizierte-Images.pdf)
- [Editierbare Dokumentation](docs/validation/v0.11.4/Verifizierte-Images.md)
- [Testbericht](docs/validation/v0.11.4/Testbericht.txt)
- [VM-Abnahmeplan](deployment/gentoo/VM-ABNAHME-v0.11.4.md)

### v0.11.5-draft

Die v0.11.4-Baseline ist freigegeben, nicht für produktive API-/Worker-Ausführung. Der neue lokale Mount-Inspektionsvertrag bindet die drei Image-Rollen an eine kanonische Review, prüft aktuelle unabhängige Freigabe und Fence vor und nach der Inspektion, validiert Mount-Namespace, FD-/Block-/Backing-Inode-Identität, VFS-Flags und vollständige sichtbare Bäume. Er konfiguriert keine Geräte und mountet nicht. Ein strikt getrennter, standardmäßig gesperrter synthetischer VM-Harness implementiert Namespace-/Loop-/Mount- und Cleanup-Operationen für eine spätere separate Abnahme. Sein privilegierter Pfad wurde nicht ausgeführt. Kein neuer CLI-/RPC-/systemd-Ausführungspfad und keine Schemaänderung. [VM-Abnahmeplan](deployment/gentoo/VM-ABNAHME-v0.11.5.md).

## v0.11.6 – Offline-FD-Übergabe

Getrennter Nicht-Root-Empfänger, genau drei versiegelte ROMFS-Image-FDs, aktuelle Worker-Gesamtfreigabe und unabhängiger Plan. Watchdog und exklusives fsync-Journal erkennen unterbrochene Sitzungen. Keine neue RPC-/CLI-Route, keine systemd-Installation, keine Kopplung an den privilegierten VM-Harness. Siehe `deployment/gentoo/VM-ABNAHME-v0.11.6.md`.

## v0.11.7 – Privilegierte Provisioner-Integration (synthetische Referenz)

v0.11.6 ist ausschließlich als Entwicklungsbaseline freigegeben. Ein separat gesperrter VM-Harness verbindet authentifizierten SCM_RIGHTS-Transport mit der vorbereiteten Mount-Grenze. Er akzeptiert ausschließlich unabhängig regenerierte inerte Referenzbilder, ein lokal root-provisioniertes Ticket und eine vorab verbundene Unix-Verbindung. Keine allgemeine Root-RPC-Route, kein Produktions-Worker, keine frei wählbaren Mount-Pfade oder Befehle. Exklusiver kooperativer Gast-Lock, einmaliges fsync-Journal, atomare Loop-Konfiguration, Namespace- und Baumprüfung, Cleanup und externer Dispositionsvertrag. Reale Root/Nicht-Root-IPC geprüft, Mount- und Loop-Syscalls nur simuliert; der externe VM-Launcher und Live-Watchdog sind noch nicht implementiert. Keine Host-Mounts oder produktive Ausführung.

- [Privilegierte Provisioner-Integration v0.11.7 (PDF)](docs/releases/v0.11.7/Privilegierte-Provisioner-Integration.pdf)
- [Editierbarer Bericht](docs/validation/v0.11.7/Privilegierte-Provisioner-Integration.md)
- [Testbericht](docs/validation/v0.11.7/Testbericht.txt)
- [VM-Abnahmeplan](deployment/gentoo/VM-ABNAHME-v0.11.7.md)
- [Roadmap bis v1.0.0](docs/validation/v0.11.7/Roadmap-v1.0.0.md)

## v0.11.8 – isolierte VM-Abnahme vorbereitet, nicht durchgeführt

Die v0.11.7-Entwicklungsbaseline ist freigegeben. Der neue externe VM-Vertrag bindet ein frisches synthetisches Ticket, vier feste Szenarien, Boot-Asset-Digests und das QEMU-Profil. Der deterministische newc-Quellcode-Overlay wird unabhängig geparst und geprüft; die vollständige bootfähige Basis (Kernel, Python-Runtime und /init) muss separat bereitgestellt und abgenommen werden. Kernel/Initrd werden in versiegelten Read-only-FDs gepinnt. QEMU-Startadapter und Gast-Launcher sind im Code hart deaktiviert. Der externe pidfd-Watchdog wurde nur mit inerten Kindprozessen geprüft; ein unabhängiger Host-Dienst/Cgroup und tatsächlicher VM-Vernichtungsnachweis bleiben offen. Persistente Controller-Journale und serielle Evidenz sind ausschließlich simuliert und keine Ausführungsberechtigung.

- [VM-Abnahme v0.11.8 (PDF)](docs/releases/v0.11.8/Isolierte-VM-Sicherheitsabnahme.pdf)
- [Editierbare Dokumentation](docs/validation/v0.11.8/Isolierte-VM-Sicherheitsabnahme.md)
- [Testbericht](docs/validation/v0.11.8/Testbericht.txt)
- [VM-Abnahmeplan](deployment/gentoo/VM-ABNAHME-v0.11.8.md)
- [Anforderungen an Boot-Runtime](deployment/gentoo/VM-RUNTIME-v0.11.8.md)
- [Roadmap bis v1.0.0](docs/validation/v0.11.8/Roadmap-v1.0.0.md)

Offline: `PYTHONPATH=src python deployment/gentoo/offline_vm_acceptance_probe.py`. Kein QEMU-Start, kein Host-Mount, keine produktive API/Worker-Ausführung.

## v0.11.8-r1 – Runtime und unabhängiger VM-Watchdog

Die bestätigte Offline-Baseline v0.11.8 wird um ein Gastkernel-Konfigurationsfragment, kanonischen newc-Basisbuilder mit inertem init, FD-basierte Manifestprüfung, lesende Host-Diagnose und cgroup-v2-Watchdog-Plan mit unabhängigem Vorab-/Binding-Journal ergänzt. Keine realen Boot-Assets, kein ausführbares systemd-Unit, kein VM-Start oder Host-Mount. Beide Live-Gates bleiben gesperrt.

- [Runtime und unabhängiger Watchdog (PDF)](docs/releases/v0.11.8-r1/Boot-Runtime-VM-Watchdog.pdf)
- [Kernel- und Initramfs-Plan](deployment/gentoo/VM-RUNTIME-v0.11.8-r1.md)
- [Watchdog-Vertrag](deployment/gentoo/VM-WATCHDOG-v0.11.8-r1.md)
- [Testbericht](docs/validation/v0.11.8-r1/Testbericht.txt)
- [Roadmap](docs/validation/v0.11.8-r1/Roadmap-v1.0.0.md)

Lesend: `PYTHONPATH=src python deployment/gentoo/offline_vm_runtime_probe.py`. Keine Freigabe für Live-Tests.


## v0.11.8-r2 – Offline-Provisionierung

v0.11.8-r1 einschließlich Testfix als Offline-Entwicklungsbaseline freigegeben. r2 ergänzt die Paketierung explizit geprüfter Runtime-Dateien, statische ELF64-DT_NEEDED-Graphprüfung, Gastkernel-Repeat-Byte-/Headerprüfung, lesenden Systemd-Busadapter, persistente authentifizierte Offline-Pre-Exec-Barriere und gebundene Watchdog-Entscheidung. Die Gleitkomma-Assertion im Controller-Journaltest wurde korrigiert und deterministisch getestet. Die tatsächlichen Gast-Builds, vollständige Loader-Closure und reale Systemd-/VM-Abnahme bleiben offen. Live-Gates geschlossen; keine Host-Mounts oder produktive Ausführung.

- [Runtime-Provisionierungsplan](deployment/gentoo/VM-RUNTIME-v0.11.8-r2.md)
- [Lesender Manager und Offline-Barriere](deployment/gentoo/VM-MANAGER-v0.11.8-r2.md)
- [Validierung](docs/validation/v0.11.8-r2/Runtime-Provisionierung.md)
- [Testbericht](docs/validation/v0.11.8-r2/Testbericht.txt)
- [Roadmap](docs/validation/v0.11.8-r2/Roadmap-v1.0.0.md)
- [PDF](docs/releases/v0.11.8-r2/Runtime-Provisionierung.pdf)

## v0.11.8-r3 – Gastprofil v4

r2 als Offline-Entwicklungsbaseline freigegeben. Fester reproduzierbarer Kernel-Buildplan mit Fragment-Digest, explizite Paketdateizuordnung, Kandidateninventar, digestgebundene FD-basierte Staging-Materialisierung und statische ELF-/Basisarchivprüfung. Keine automatischen Paketinstallationen oder Kernelbuilds, keine VM, kein Host-Mount; der externe Kandidat v4 ist statisch geprüft. Vollständige Closure, Manager-/Watchdog-Live-Anbindung und H01–H08/C01–C10 bleiben offen.

- [Offline-Status v4](docs/validation/v0.11.8-r3/Offline-v4.md) und [Eingangsdaten](docs/validation/v0.11.8-r3/v4-inputs.json)
- [Praktische Gast-Asset-Anleitung](deployment/gentoo/VM-GAST-ASSETS-v0.11.8-r3.md)
- [Validierung](docs/validation/v0.11.8-r3/Reale-Gast-Assets.md)
- [Testbericht](docs/validation/v0.11.8-r3/Testbericht.txt)
- [Roadmap](docs/validation/v0.11.8-r3/Roadmap-v1.0.0.md)
- [Technischer Hintergrund vor RC1](docs/releases/v0.11.8-r3/Reale-Gast-Assets.pdf)
