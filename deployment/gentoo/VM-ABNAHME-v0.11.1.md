# Sofia Agent v0.11.1 – isolierte Test-VM-Abnahme (Plan)

**Status: vorbereitet, nicht ausgeführt. Keine Freigabe für echte API- oder Worker-Ausführung.**

## Stufe A – Offline-Referenz und getrennte Identitäten

1. Ausschließlich eine disposable Gentoo-VM verwenden, vorher Snapshot erstellen. Keine produktiven Projekte, SSH/GPG/API-Schlüssel, Host-Mounts, freigegebenen Ordner oder Host-Agent-Sockets. Netz für die Abnahme deaktivieren. VM-Konsole als Rückfallweg erhalten.
2. Release-Archiv/Commit und alle zwölf Dokumentationsprüfsummen prüfen. Code administrativ schreibgeschützt bereitstellen. Python 3.14.11 und pytest auf der VM prüfen. Read-only `PYTHONPATH=src python -m sofia.integration preflight` ausführen; `execution_enabled` muss false sein. Vorhandene Namespaces, Bubblewrap und cgroups v2 sind nur Voraussetzungen.
3. Unter einem normalen Benutzer `python -m pytest -q` ausführen. Referenz: 784 passed, 11 skipped. Keine API-Schlüssel erforderlich.
4. **Nur nach separater administrativer Freigabe innerhalb der disposable VM**, nicht auf dem Gameserver: vorhandene Root-Harness-Fälle prüfen, die mit getrennten Nicht-Root-UIDs und temporären synthetischen Daten arbeiten. Der Harness benötigt Root ausschließlich zum Privilegienabwurf; kein Worker-Dienst läuft als Root. Testdatei `tests/integration/test_worker_jobs.py`, Fälle `test_real_uid_job_protocol` und `test_reject_unsafe_root`. Protokolltest mit fremder UID, falscher Server-UID, unzulässigem execute, persistiertem Admit, Replay, Fence-Widerruf und Neustart. Keine reale Shell-/Build-Ausführung durch den Worker. Ergänzend sechs bestehende UID-Fälle in `tests/integration/test_system_integration.py` (siehe Testbericht). Keine systemd-Installation notwendig.
5. Nachweise sichern: Python-/SQLite-/Kernel-Version, Exitcodes, Testprotokoll, Commit-ID und SHA256. Kein Export der Datenbank oder Quellcodeinhalte an externe Dienste.

## Stufe B – getrennte reale Sandbox-Abnahme (noch nicht freigegeben)

Vor einem Live-Probe müssen Administrator und Projektinhaber den vollständigen Prüfaufbau separat freigeben. Provisionierung nach `deployment/gentoo/README.md`: root-eigenes minimales, unveränderliches Rootfs; synthetischer Input ausschließlich `worker_probe.py`; separate Nicht-Root-UIDs; geschützte Elternverzeichnisse; delegierte cgroups-v2-Controller; keine Host-Geheimnisse oder Netzwerkfreigabe. Die drei bestehenden opt-in Tests in `tests/security/test_live_worker.py` prüfen Sichtbarkeit, Timeout/Nachkommen und Ausgabebegrenzung. Sie bleiben standardmäßig deaktiviert. `SOFIA_ISOLATION_VM=1` nicht auf dem Gameserver setzen. Kein automatisches Provisionieren und keine Änderungen an sysctl, Portage oder systemd.

## Stufe C – erst nach zusätzlichen Implementierungen

| Gate | Erforderlicher Nachweis |
|---|---|
| G1 | Reale Materialisierung: Snapshot-Bytes in unveränderlichem, geprüftem Input-Tree; Rootfs-/Toolchain-Binärdateien und vollständige Sandbox-Konfiguration attestieren, TOCTOU verhindern. |
| G2 | Menschliche Gesamtfreigabe als kontrollierter Dienstvorgang; atomare Agent-Intent-/Dispatch-/Fence-Bindung und unabhängig überprüfbarer Worker-Grant. |
| G3 | Agent-Fence-Wechsel synchronisieren; Widerrufs-ACK vor weiterer Dispatch-Freigabe; beim Start erneut Fence prüfen, laufende alte Jobs zuverlässig stoppen, keine überlappenden Wirkungen. |
| G4 | Genau beobachtete Job-Ergebnisse, überprüfbare Prozess-/cgroup-Bereinigung, sichere Artefaktübernahme, Recovery bei Verbindungsverlust. Kein PASS aus Admission. |
| G5 | Reproduzierbarer Z80-Referenzbuild und echte PASS/FAIL/SKIP-Testfälle, Git lokal und kontrolliert; anschließend echte API-Tests nur nach separater Freigabe. |
| G6 | Gentoo/systemd-Laufzeitabnahme, unabhängiger Sicherheitsreview, vollständige SRS-Nachweise und formale Freigabe. |

**Abbruchkriterien:** fremde UID akzeptiert, alter oder nicht genehmigter Job angenommen, Root-Ausführung, echte Kommandos im Admission-Kanal, Host-Datei/Secret sichtbar, Netzwerkzugriff, unbestätigte Cleanup- oder Fence-Situation, Datenbankverlust, unklare Kosten oder fehlende Prüfnachweise. VM stoppen, Nachweise sichern, keine Wiederholung ohne Ursachenklärung. VM-Snapshot zurücksetzen ist nur für isolierte synthetische Testdaten zulässig, nie zum Wiederherstellen eines aktiven produktiven Fencing-Ledgers.
