# src

`sofia.domain`: unveränderliches Fachmodell ohne I/O. `sofia.application`: Use-Cases, Services und Port-Verträge. `sofia.application.security`: strikte Regeln, Rollen, Gateway, Kontextfilter und Security-Audit-Verträge. `sofia.adapters.outbound.fakes`: ausschließlich simulierte Adapter. `sofia.bootstrap`: ausschließlich Test-Composition-Roots. `compose_for_tests` dient nur der v0.4-Regression; `compose_secure_for_tests` bindet die v0.5-Regeln an die Fakes. Kein produktiver Startpfad.

`sofia.infrastructure.linux`: Kernel- und Worker-Primitiven ohne Kernimporte. `sofia.adapters.inbound.unix_peer`: UID-Mapping; `sofia.adapters.outbound.linux`: experimentelle Ausführungsgrenze. Nicht produktiv verdrahtet; keine aktive Serverkomposition.

`sofia.adapters.outbound.model`: Provider-neutraler Backend-Vertrag, lokaler Parser, kontrollierter Provider und OpenAI-Responses-Transport. Kein produktiver Startpfad. Die Application-Ports und PlanningService unterscheiden bekannte abgelehnte Nutzung von unbekanntem Verbrauch; Versandfreigabe ist transaktional und zunächst nur In-Memory.

`sofia.adapters.outbound.storage`: SQLite-UnitOfWork, Domain-JSON-Codec, Migrationen und Repositories. `SQLiteUnitOfWork(directory)` erwartet ein geschütztes lokales Verzeichnis; Registrierung nur über vertrauenswürdigen Code. Keine produktive Composition Root. Die Model- und Linux-Adapter können persistente Einmal-Ansprüche nutzen; Fakes bleiben für Regressionen erhalten.

## v0.9.0 Development Engine

`sofia.adapters.outbound.development`: kanonische Workspace-/Patch-Formate (`manifest`), SQLite-Workspace (`workspace`), offline ExecutionPort (`engine`). Schema-Migration 3 erweitert den bestehenden SQLite-Adapter. Keine produktive Komposition oder neue öffentlich erreichbare Schnittstelle.

- v0.10.0: `sofia.integration` ist der lokale Offline-Composition-Root mit explizitem Unix-RPC und getrenntem Worker-Health-Protokoll; keine Live-Ausführung.

- v0.11.0: `sofia.integration.replay.RpcReplayGuard` und Schema v5 für persistente Offline-RPC-Claims; striktere Protokollgrenzen. Kein produktiver Startpfad für API oder Worker.

- v0.11.1: `sofia.integration.job_contract`, `job_ledger`, `job_ipc` sind separat testbare Offline-Job-Zulassungsgrenzen. Kein Import in den produktiven oder bisherigen Offline-Composition-Root; keine Sandbox- oder API-Ausführung.

v0.11.2: infrastructure/linux/sealed_tree.py enthält die reine Linux-Erfassung, memfd-Seals und den Offline-Export. integration/materialization.py verbindet physische Inventare mit JobBinding und einer separat zu genehmigenden PhysicalReview. Lokale Registrierung im AdmissionLedger Schema 2; keine Ausführung oder RPC-Route.


v0.11.3: `integration/fence_sync.py` enthält den Offline-FenceCoordinator und WorkerFenceService (Agent-Schema v6, Worker-Schema v3); `fence_ipc.py` ist der getrennte UID-authentifizierte Kanal, `fence_operator.py` das manuelle Review-CLI. `infrastructure/linux/mount_sources.py` und `integration/mount_contract.py` erzeugen versiegelte, nicht mountbare Archivkandidaten. Kein Import in die Standardkomposition und kein Live-Launcher.

### v0.11.4: Offline-Dateisystem-Images

`infrastructure/linux/romfs_image.py` erzeugt und versiegelt ROMFS-Format-Bytes, `romfs_verify.py` verifiziert unabhängig die vollständige kanonische Verzeichnisstruktur und alle Dateiinhalte. `integration/image_contract.py` bindet drei Image-Nachweise an die PhysicalReview. `WorkerFenceService.register_project(..., require_images=True)` registriert ein neues Imagepflicht-Projekt; `stage_physical(..., images=...)` bindet den Nachweis, `pin_approved_images(...)` prüft die aktuelle unabhängige Freigabe und hält read-only FDs. Keine neuen RPC-Ausführungsrouten; kein Mount oder produktiver Job. Agent-Schema v6 unverändert, Worker-Schema v4.

- v0.11.5: `infrastructure/linux/mount_inspection.py` liest Kernel-FD-, Namespace-, Block- und Baum-Nachweise; `integration/mount_provisioner.py` bindet diese an die exakte aktuelle unabhängige Image-Freigabe. Kein Mount-Syscall oder Job-Start im Softwarekern.

### v0.11.6

`infrastructure/linux/fd_transport.py` kapselt Unix-Sequenced-Packet-Transport. `integration/fd_handoff.py` bindet Worker-Gesamtfreigabe, lokalen Mount-Plan, Challenge und vollständige Image-Prüfung. `handoff_journal.py` und `handoff_watchdog.py` verwalten Offline-Recovery. Nicht in die Standardkomposition oder den privilegierten VM-Harness eingebunden.

### v0.11.7

`integration/vm_provisioning.py`: ausschließlich synthetischer Root/Nicht-Root-FD-Vertrag, unabhängige Fixture-Regeneration, Ticket und Cleanup-Receipt, reine externe Dispositionsfunktion. `integration/vm_provisioning_journal.py`: privater Root-Gast-Lock, Ticketdatei und einmaliges fsync-Journal, keine Wiederaufnahme. Privilegierte Systemaufrufe bleiben ausschließlich in `deployment/gentoo/vm_provisioner_probe.py` und dem bereits getrennten `vm_mount_probe.py`. Keine neue normale RPC-, CLI- oder systemd-Route; Agent-Schema v6 und Worker-Schema v4 unverändert.

### v0.11.8

`integration/vm_acceptance.py`: kanonischer VM-Vertrag, versiegelte Boot-FDs, fester QEMU-Startadapter (hart gesperrt), Gast-Evidenzprüfung und externer pidfd-Kindprozess-Watchdog. `vm_initramfs.py`: deterministischer newc-Quellcode-Overlay, unabhängiger Parser mit kanonischer Rekonstruktion. `vm_controller.py`: ausschließlich simulierte One-Shot-Orchestrierung mit exklusivem Host-Journal, separatem seriellen Capture und lesender Recovery. Kein produktiver Composition Root oder neues DB-Schema.

### v0.11.8-r1

`integration/vm_runtime.py` prüft das Gastkernel-Profil, normalisiert einen explizit inventarisierten Basis-newc-Archivbestand und verifiziert kanonische Bytes und Staging-FDs. `integration/vm_cgroup.py` stellt lesende cgroup-v2-Beobachtung, festen Manager-/Slice-Plan, Watchdog-Entscheidungsfunktion und exklusives fsync-Claim-/Binding-Journal bereit. Keine Verbindung zu einem live systemd-Manager, kein Start, keine Schemaänderung.

### v0.11.8-r2

`integration/vm_elf.py`: konservativer ELF64/x86_64-Parser und statische Abhängigkeitsgraphprüfung. `vm_provision_runtime.py`: kanonisches Runtime-Manifest, Kernel-Header-/Repeat-Byte- und Staging-Bindung. `vm_systemd_read.py`: fester read-only Busctl-Adapter, PID1-Busidentität und ausgewählte bestehende Unit-/Slice-Properties. `vm_manager.py`: normalisierte Snapshots, persistente Offline-Barriere, authentifizierter Null-FD-Challenge-Austausch und reine Watchdog-Entscheidung. Keine neue Ausführungsroute oder Datenbankschemaänderung; reale Assets, Loader-/Host-Closure und aktive Manager-/VM-Abnahme offen.

### v0.11.8-r3

`integration/vm_guest_assets.py`: deterministischer deklarativer Kernel-Buildplan, kanonische Paketdateizuordnung, Kandidateninventarisierung, unabhängige Digestbindung und exklusives FD-basiertes Runtime-Staging mit statischer Graphprüfung und erneuter r1-Basisprüfung. Keine tatsächliche Boot- oder Live-Freigabe.
