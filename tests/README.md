# tests

## r6 RC1

Die Prüffälle in `security/test_vm_review_r6.py` verwenden synthetische Meldungen. `offline/r6_process.c` und `offline/r6_rng.c` testen ohne VM und ohne Root. Siehe [RC1](../docs/validation/v0.11.8-r6/RC1.md).

`python -m pytest -q` aus dem Repository-Stamm. `unit/` enthält Domain-, Application- und reine Security-Prüfungen. `integration/` verbindet die Anwendung mit transaktionalen In-Memory-Adaptern und dem strikten Security-Gateway. Keine echte Shell und kein Netzwerk. `security/test_linux_infrastructure.py` prüft echte lokale Kernel-Primitiven sowie kontrollierte synthetische Prozesse; keine echte Worker-Isolation. Drei VM-Tests sind standardmäßig übersprungen (siehe deployment/gentoo/README.md). Optional: `python -m coverage run --branch --source=sofia -m pytest -q` und `python -m coverage report -m`.

`unit/test_model_contracts.py` und `integration/test_model_provider.py` testen den KI-Provider mit simuliertem Transport; keine echten Schlüssel, keine realen Modellaufrufe und keine API-Kosten. HTTPSConnection wird in Transporttests ersetzt. Die drei Live-VM-Tests bleiben standardmäßig deaktiviert.

## v0.8.0

`tests/integration/test_sqlite_storage.py`: temporäre reale SQLite-Datenbanken, kanonischer Codec, Migrationen, atomare Freigaben/Budget, Replay, lokales Fencing, Prozessabsturz, Recovery, Backup-Quarantäne, projektgebundenes Wissen und simulierte Provider-Integration. Kein API-Schlüssel und keine Live-Sandbox erforderlich. Als normaler Benutzer ausführen: `python -m pytest -q`. Die drei optionalen Live-VM-Tests bleiben standardmäßig deaktiviert.

## v0.9.0 Development Engine

`tests/unit/test_development_manifest.py` prüft kanonische Datenformate und Pfad-/Kapazitätsgrenzen. `tests/integration/test_development_engine.py` verwendet reale temporäre SQLite-Datenbanken und den vorhandenen strikten Application Core. Es gibt keine API-, Worker- oder Git-Aufrufe; drei Live-VM-Tests bleiben standardmäßig deaktiviert. `python -m pytest -q` führt die gesamte Testsuite aus.


## v0.10.0

`python -m pytest -q` als normaler Nicht-Root-Benutzer mit Nicht-Root-GID: 650 passed, 8 skipped in der Referenzumgebung. Die 5 Root-Harness-Fälle und 3 Live-VM-Fälle werden übersprungen. Root-Harness ausschließlich in isolierter Entwicklungsumgebung: Die Tests starten separate Dienst- und Clientprozesse mit nichtprivilegierten numerischen UIDs, ohne Accounts zu verändern; keine Worker-Jobs oder Netzwerkzugriffe. Kein sudo auf dem produktiven Gameserver für die Tests. Die Live-VM-Suite bleibt unverändert deaktiviert.

## v0.11.0 – Validierung

Als normaler Nicht-Root-Benutzer mit Nicht-Root-GID: `python -m pytest -q` (Referenz: 717 passed, 9 skipped). Sechs UID-Harness-Fälle wurden getrennt in einer isolierten Entwicklungsumgebung durchgeführt; drei Live-Sandbox-Prüfungen bleiben offen. Kein sudo für die Tests am Gameserver. `tests/security/test_validation_hardening.py` prüft Replay, Migration, konkurrierende Claims, Fail-closed-Dispatch, Parser und Pfade. `tests/unit/test_validation_architecture.py` prüft statische Importgrenzen sowie CLI und Health (teils simulierte Identitäten). Der neue echte Neustart-Replay-Test liegt in `tests/integration/test_system_integration.py`.

## v0.11.1

`tests/integration/test_worker_jobs.py` prüft kanonische Job-Bindung, Eingabemanifeste, separate SQLite-Grants/Claims, Fence-Widerruf, Ablauf, Replay, Rollback, Konkurrenz, Empfangsprotokoll und Receipt-Validierung. `test_pending_job_full_binding` prüft den realen SQLite-Agenten-Intent. Normaler Lauf: 784 passed, 11 skipped (Linux mit geeigneten Kernelfunktionen). Acht ergänzende UID-Harness-Fälle nur in isolierter Testumgebung; nicht mit sudo auf dem Gameserver. Drei opt-in Live-Sandbox-Tests bleiben offen.

v0.11.2: tests/security/test_sealed_materialization.py prüft tatsächliche Linux-FDs, memfd-Seals, Inhalts- und Metadatenintegrität, Export und physische Review. Alle Daten werden in temporären Verzeichnissen erzeugt; keine Sandbox, kein API-Aufruf, keine Tool-Ausführung. Linux openat2 und MFD_NOEXEC_SEAL (Kernel >= 6.3) erforderlich.


v0.11.3: `tests/integration/test_fence_coordinator.py` und `tests/security/test_fence_synchronization.py` prüfen Outbox/ACKs, Guard und Intent, persistente Einmal-Claims, Antwortverlust, Widerruf, Operator-Identität, Gesamtfreigabe, kombinierte Receipts und versiegelte Archive. Referenz-Standardlauf als Nicht-Root: 930 passed, 12 skipped. Neun separate UID-Harness-Fälle (inkl. neuem Drei-UID-Test) und drei Live-Sandbox-Fälle werden im Standardlauf übersprungen. Nur in einer isolierten Testumgebung dürfen UID-Harness-Fälle mit administrativer Privilegienabgabe an Nicht-Root-Kinder geprüft werden; kein sudo auf dem Gameserver. Keine echten Worker-Jobs, kein API-Aufruf.

### v0.11.4 – Verified Images

`python -m pytest -q tests/security/test_verified_images.py` prüft echte Linux-Seals, ROMFS-Builder, unabhängigen Parser, vollständige Baumgleichheit, Imageaustausch, Review, Migration und Pinning. Keine Mounts oder echten Build-Befehle. Der Drei-UID-Test `test_real_three_uid_sync_end_to_end[verified-images]` gehört ausschließlich in die isolierte Referenz-Harness/VM mit Privilege Drop; auf dem Gaming-Server als normaler Benutzer testen. Die drei Live-Sandbox-Tests bleiben deaktiviert.

## v0.11.5

`tests/security/test_mount_inspection.py` und `test_vm_mount_probe.py`: 122 Standardfälle. Echte Kernel-FD-/Seal-/Dateibaum-Prüfungen sowie ausdrücklich simulierte Loop-, Mount- und privilegierte Cleanup-Pfade. Standardlauf unter Nicht-Root: 1124 passed, 13 skipped. Zehn UID-Harness-Regressionen separat in der isolierten Referenzumgebung bestanden. Der neue privilegierte VM-Harness wird in keinem Test ausgeführt. Kein sudo auf monix oder tron.

### v0.11.6

`python -m pytest -v tests/security/test_fd_handoff.py`: 57 Standardfälle, ein opt-in UID-Harness-Skip als Nicht-Root. Der bestehende Image-End-to-End-Harness wurde um einen vierten getrennten Empfänger erweitert. Gesamtlauf 1181 passed, 14 skipped; 11 UID-Harness-Fälle separat bestanden. Live-Sandbox-Tests nicht aktiviert. Auf anderen Kerneln kann der SO_PASSPIDFD-Test mangels Unterstützung zusätzlich übersprungen werden.

### v0.11.7

`python -m pytest -v tests/security/test_vm_provisioning.py`: 95 Standardfälle, zwei Root-Harness-Skips. Standardregression 1276 passed, 16 skipped. 13 UID-/Root-Harness-Fälle separat in der isolierten Referenzumgebung bestanden. Die neue reale Root/Nicht-Root-IPC benutzt ausschließlich einen simulierten Mount-Callback; die neue Root-Journal-/Lock-Prüfung verwendet temporäre Verzeichnisse. Keine Loop-Konfiguration, kein unshare oder mount in Tests. Nicht mit sudo auf tron/monix ausführen. Live-Mount- und Sandbox-Abnahme bleiben offen.

## v0.11.8

`tests/security/test_vm_acceptance.py`: Referenz 142 passed, 2 skipped als Nicht-Root. Zwei separate reale Root/Nicht-Root-Gast-IPC-Fälle mit simuliertem Mount-Callback bzw. Disconnect; keine Host-Mounts, kein QEMU-Start. Reale pidfd-Tests ausschließlich mit inerten Kindprozessen. Vollständiger Lauf: 1418 passed, 18 skipped (15 UID-/Root-Harness, 3 Live-Sandbox-Tests); bei fehlendem geeigneten root-eigenen ausführbaren Referenzprogramm oder Kernel-Primitiven sind weitere Skips möglich und zu prüfen. Niemals sudo auf tron/monix für diese Tests.

### v0.11.8-r1

`tests/security/test_vm_runtime.py` enthält Kernel-Profil-, Base-Archiv-, Staging-, read-only cgroup-, Watchdog- und Journaltests. Die Standardregression ist ohne sudo auszuführen. Keine neuen privilegierten Live-Tests; die bisherigen 15 UID-/Root-Harness-Fälle bleiben separate Referenzprüfungen, die drei Live-Sandbox-Tests bleiben deaktiviert.

Referenz r1: 206 neue Standardtests, 1624 passed / 18 skipped; alle 15 bisherigen UID-/Root-Harness-Fälle separat erneut bestanden. Gesamtcoverage 90 %.

### v0.11.8-r2

Gezielt: `python -m pytest -v tests/security/test_vm_runtime_provision.py tests/security/test_vm_systemd_read.py tests/security/test_vm_acceptance.py`. Referenz 307 passed, 3 skipped. Standardregression ohne sudo: 1790 passed, 19 skipped (16 UID-/Root-Harness-Fälle und 3 deaktivierte Live-Sandbox-Tests); separat alle 16 UID-/Root-Harness-Fälle in der Referenzumgebung bestanden. 165 neue Standardfälle und ein neuer UID-Harness-Fall gegenüber r1 inklusive Testfix. Optionale reale lokale ELF-Fixtures können auf inkompatiblen Hosts zusätzlich skippen; Prüfung bleibt verpflichtend. Keine VM, kein Host-Mount, keine produktive Ausführung. Journaltest enthält reproduzierbaren Rundungsgrenzfall und abgelaufene Deadline. Keine Aussage über die Ursache des einmaligen historischen Fehlers ohne Traceback.

### v0.11.8-r3

`tests/security/test_vm_guest_assets.py` prüft Buildpläne, kanonische Zuordnungen, Kandidateninventar, Digest- und Pfadbindung, Metadaten, Symlink/Hardlink/FIFO-Abwehr, Wiederholbarkeit, CLI und vollständigen synthetischen Staging-/r2-Packer-Roundtrip. Keine realen Gast-Builds, VM-Starts oder privilegierten Mounts.
