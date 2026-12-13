# VM-Abnahme v0.11.6 – getrennte Gates

**Status: NO-GO für produktive API-/Worker-Ausführung und Host-Mounts.**

## A. Offline-Abnahme auf Gentoo (monix oder tron)

- Ausgangscommit `8ee7d26193a9576ee2969f69d643e9a4105c4259` mit dem Python-3.14-Testfix prüfen; sauberer Arbeitsbaum.
- Git-Patch prüfen, anwenden, SHA256 aller Release-PDFs und Git-Diff prüfen.
- Als normaler Benutzer `python -m pytest -v tests/security/test_fd_handoff.py` (57 passed, 1 skipped), dann `python -m coverage run --branch --source=sofia -m pytest` (1181 passed, 14 skipped). Keine Root-Ausführung. Bei fehlendem SO_PASSPIDFD kann ein weiterer expliziter Skip auftreten; sonstige Abweichungen untersuchen.
- `PYTHONPATH=src python -m sofia.integration preflight`: execution_enabled muss false sein. Vorhandener `offline_mount_probe.py` bleibt nicht mountend.
- Keine Installation/Start neuer Dienste oder Änderung der produktiven Datenbanken.

## B. Separat zu genehmigende Wegwerf-VM

Vorbedingung: neu erstellter, isolierter Gast mit Snapshot/Rollback, keine Host-Dateifreigaben, keine echten Schlüssel/API-Credentials, keine durchgereichten Blockgeräte, kein Zugriff auf produktive Netze oder Zustandsdaten. Der Operator muss die Gastgrenze selbst bestätigen; weder das Opt-in-Flag noch eine Namespace-ID beweisen, dass ein Prozess in einer sicheren Wegwerf-VM läuft.

B1: Linux-ABI, ROMFS, Loop-Control, memfd-Seals, openat2, SOCK_SEQPACKET, SCM_CREDENTIALS, pidfd und private Mount-Namespaces im Gast inventarisieren. Separat genehmigter Root-Harness darf ausschließlich die fest eingebauten inerten Testimages aus `vm_mount_probe.py` verwenden. Dieser privilegierte Pfad wurde in v0.11.6 nicht ausgeführt. Vor dem Test Gast-Snapshot und externen Abbruch/Power-off festlegen.

B2: Realen FD-Transport mit getrennten Nicht-Root-UIDs, geschütztem Socket-Verzeichnis, explizitem Peer-UID-Allowlisting, unabhängig bereitgestelltem Plan und drei verifizierten ROMFS-Images wiederholen. Keine Block-/Namespace-/Root-FDs über das neue Protokoll. Prüfen: CLOEXEC, FD-Leaks bei Truncation, ungültigen Credentials, falschen Images, Antwortverlust und Peer-Absturz. Nur synthetische Daten.

B3: Für den eigenständigen Offline-Kindprozess Watchdog mit vorab generierter Challenge, Plan-Digest und privatem frischem Journal bereitstellen. Normale Freigabe, EOF, Timeout, SIGKILL, zerstörtes/fehlendes Journal und veraltete Journale prüfen. Nicht bestätigte Zustände in Quarantäne; keine automatischen Neustarts/Replay. PIDFD-Signal nur an eigenes Kind. Externer Gast-Watchdog muss auch bei uninterruptible sleep einen Gastabbruch ermöglichen.

## C. Noch nicht implementierte Integrations- und Live-Gates

- Separaten minimal privilegierten Provisioner mit eigener vertrauenswürdiger Konfiguration und authentifizierter FD-Übergabe an die Mount-Grenze entwickeln. v0.11.6 empfängt nur als Nicht-Root und reicht keine FDs an den Root-Harness weiter. Keine allgemeinen Mount-Kommandos, keine frei wählbaren Pfade, keine Root-RPC-Route.
- Vollständige Kernel-Mount-Kompatibilität für genehmigte Images in privatem Namespace; erneute Block- und Baumverifikation. Nachweis der Herkunft des Origin-Namespace-FDs und des exklusiven Loop-Eigentums.
- Prozessabbruch, Loop-/Mount-Leaks und Gast-Watchdog real validieren. Journaleintrag belegt nur lokale FD-Schließung, keine globale Bereinigung. Bei unklarer Mount-/Loop-Zuordnung Gast verwerfen, niemals fremde Geräte detach'en oder Host-Ressourcen bereinigen.
- Durchgängige Live-Fence-/Lease-Kontrolle und Abbruch laufender Prozesse, dauerhafte Start- und Ergebnisbindung, reale cgroup-Limits, Host-Loader-/Bibliotheksintegrität, reproduzierbarer Build mit inerten Testartefakten. Erst nach separater Sicherheitsfreigabe API und echte Build-Jobs prüfen.

Diese Checkliste ist eine Vorbereitung, kein Abnahmeprotokoll eines durchgeführten VM-Mounts.
