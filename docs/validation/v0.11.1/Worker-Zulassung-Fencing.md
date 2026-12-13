# Sofia Agent – Worker-Zulassung und Fencing
**SA-VAL-0111 | v0.11.1-draft | 13.12.2026**

## 1 | Auftrag und Ergebnis

v0.11.0 ist als Entwicklungsbaseline freigegeben, ausdrücklich nicht für produktive API- oder Worker-Ausführung. develop wurde lesend über GitHub geprüft; alle 20 Dateien des Baseline-Commits stimmen mit dem rekonstruierten Archiv überein. Alle elf früheren PDF-Prüfsummen wurden validiert. Der ursprüngliche produktive No-Go-Beschluss bleibt bestehen.

Ziel dieser Teilversion ist die kontrollierte Zulassungsgrenze zwischen Agent und getrenntem Worker. Es wird kein Prozess, kein Build, kein API-Aufruf und kein Git-Commit durch die neue Komponente ausgelöst. Die bestehende Offline-Komposition und das Hauptschema v5 bleiben unverändert.

| Komponente | Implementierung und Nachweis |
| --- | --- |
| job_contract.py | Kanonisches JobBinding, vollständige fachliche und deklarative technische Bindung, Prüfung tatsächlicher virtueller Snapshot-Bytes; Agent-Intent-Anbindung. |
| job_ledger.py | Unabhängige Worker-SQLite-Datenbank, Schema 1; Grant, Fence, Claim und historisches Receipt. |
| job_ipc.py | Separate authentifizierte Unix-Zulassung, Inspektion und Fence-Widerruf; keine Ausführungsoperation. |
| Test-VM-Plan | deployment/gentoo/VM-ABNAHME-v0.11.1.md. Synthetische Daten, unabhängige Freigabestufen, Abbruchbedingungen. |
| Tests | 784 Standardtests + 8 gesonderte UID-Fälle = 792 unterschiedliche bestandene Tests; 3 Live-Sandbox-Tests nicht ausgeführt. |

## 2 | Architektur und Vertrauensgrenzen

Agent-Seite: bind_pending_job() verlangt den realen SQLite-VirtualWorkspace, AuthorizedAction, vorhandenen Projekt-Guard, RUNNING-Task, passenden committed Intent, aktuelle Policy, verbrauchte und gültige fachliche Freigabe und unveränderten Workspace-Pin. Es rekonstruiert kanonische Snapshot-Bytes. Der existierende BoundaryAuthorizer prüft das Aktionsprofil und die Ressourcen. Keine Dispatch-Claim-Erzeugung, kein Senden durch diese Funktion.

Worker-Seite: ein vertrauenswürdiger lokaler Provisionierer prüft unabhängig den vollständigen Job-Digest und stellt die geprüften Eingabebytes bereit. Dieser zusätzliche Freigabeschritt ist erforderlich, weil der bestehende Domain-Approval-Digest nicht alle technischen Parameter enthält. Er ist derzeit eine lokale Programmierschnittstelle; keine menschliche Signatur, keine fertige Freigabe-UI. Die bloße Kenntnis des Digests erlaubt dem Agenten keine Provisionierung.

Der Kernel liefert die Peer-UIDs auf beiden Seiten des Unix-Sockets. Agent und Worker benötigen verschiedene Nicht-Root-UIDs; geschützte Socket-Elternverzeichnisse und Worker-Dateirechte sind Voraussetzung. Der Worker akzeptiert nur die gebundene Agent-UID. Keine Übernahme von UID-Angaben aus JSON. Root, Code unter der Worker-UID und die lokale Provisionierung bleiben vertrauenswürdig.

| Schritt | Entscheidung |
| --- | --- |
| 1. Agent | Intent, Freigabe, Guard und Pin prüfen; JobBinding erstellen. |
| 2. Unabhängige Freigabe | Vollständigen SHA256-Digest und synthetische Eingabebytes lokal am Worker genehmigen. |
| 3. Worker-Fence | Provisionierung mit höherem Token atomar speichern. Frühere Fence-Zulassungen verlieren ihre Gültigkeit. |
| 4. Unix-IPC | Authentifizierte Anfrage admit_offline; Ledger prüft exakten Grant, Epoch, Fence und Ablauf. |
| 5. Receipt | ADMITTED_OFFLINE, execution_enabled=false; keine Übertragung als ExecutionResult/PASS. |
| 6. Widerruf/Recovery | revoke_fence_offline hebt Fence an; inspect_offline liest ausschließlich historischen Nachweis. |

## 3 | Kanonisches Job- und Eingabeformat

JobBinding speichert unveränderliche kanonische JSON-Bytes. Parser und bestehendes RPC-Protokoll begrenzen Größe, Typen, Verschachtelung und Ganzzahlen. Aktion und Befehlsprofil werden aus typisierten Domain-Objekten rekonstruiert. SHA256 des gesamten Job-Dokuments bindet auch die technischen Ergänzungen; unvollständige oder zusätzliche Felder werden verweigert.

Das Toolchain-Manifest ist ein deklarativer Vertrag mit exaktem argv, Digest eines vorgesehenen Rootfs-Abbilds und Digest des vorgesehenen Executables. Das Sandbox-Manifest bindet feste Schutzmerkmale (kein Netz/Host-Secret, Read-only Rootfs/Input, privater Work-Bereich, no_new_privs) und sämtliche sechs Ressourcenlimits. Die tatsächliche Rootfs-Dateibaumprüfung, Materialisierung der virtuellen Snapshot-Bytes und Kernel-Attestation sind NICHT implementiert. Diese Deskriptoren werden erst nach weiterer Abnahme als Laufzeitvoraussetzungen verwendet.

| Feldgruppe | Bindung und Prüfung |
| --- | --- |
| Identität und Scope | version, epoch, actor, project, task, action. Kanonische UUIDs, getrennte Epoch der Worker-Datenbank. |
| Fachlicher Auftrag | kind (BUILD/TEST), profile, profile_digest, argv, dependencies, action_digest. Registriertes Profil und Domain-Digest rekonstruiert; kein freies Kommando. |
| Autorisierung | policy, approval, approval_record, authorization, expires. Bestehender Intent-Proof rekonstruiert; Ablauf und unabhängige Gesamtfreigabe geprüft. |
| Daten und Umgebung | snapshot, revision, toolchain, sandbox. Exakte Byte-Digests und kanonische virtuelle Snapshot-Validierung; Deskriptoren statt Laufzeitattestation. |
| Fencing / Ressourcen | fence, limits. Monotoner positiver Fence; Timeout, RAM, CPU, Ausgabe, Prozesse und Disk; lokale Obergrenzen. |
| Maximalwerte | 300 s, 1024 MiB RAM, 100 % CPU, 1 MiB Ausgabe, 64 Prozesse, 1 GiB Disk. Zusätzlich gelten die strengeren Agent-Policy-Grenzen. |

## 4 | Separates Ledger und IPC

Worker-Ledger admission.sqlite3 liegt in einem eigenen lokalen Verzeichnis 0700, Datei 0600, eigener Nicht-Root-UID. Initialisierung ist explizit/exklusiv; normales Öffnen erzeugt bei Verlust keine neue Datei. SQLite application_id, user_version=1 und Konfigurationsdigest binden Epoch und UIDs. BEGIN IMMEDIATE, foreign_keys=ON, synchronous=FULL, journal_mode=DELETE; Integritätsprüfung beim Öffnen. Das Agent-Hauptschema bleibt 5.

Provisionierung speichert einen neueren Projekt-Fence und den einmaligen Grant in derselben Transaktion. Action- und Approval-ID sind auch bei einem späteren Widerruf nicht wiederverwendbar. Zulassung prüft die exakte aktuelle Fence-/Grant-Zuordnung, Ablauf (max. 900 s) und erzeugt einen einmaligen Claim plus Receipt in einer Transaktion. Maximal 64 Projekte und 4096 Grants/Claims; keine automatische Löschung. Die Limits sind ein Verfügbarkeits-Tradeoff.

Fence-Widerruf über authentifizierte Agent-IPC ist ausschließlich für bekannte Projekte möglich, nur mit höherem Token und ohne Erteilung einer Berechtigung. Der neue Token darf nicht erneut provisioniert werden; ein neuer Grant benötigt einen weiteren höheren Token. Ein nur im Agenten erhöhter Fence ist dem Worker nicht automatisch bekannt. Für echten Start ist eine verbindliche Synchronisation mit ACK und Abbruchsemantik noch erforderlich.

| Tabelle / Operation | Verantwortlichkeit |
| --- | --- |
| binding | Persistente Epoch-/UID-Konfigurationsbindung. |
| fences | Aktueller Token und autorisierter Job-Digest je Projekt oder NULL nach Widerruf. |
| grants | Einmalige Action-/Approval-ID, Job-Digest, Projekt und Token; keine Löschung. |
| claims | Einmalige Zulassung mit Zeitpunkt und Digest des historischen Receipts. |
| admit_offline | Zulassung, kein Prozessstart. Zweite Zulassung mit gleicher Aktion oder Freigabe verweigert. |
| inspect_offline | Exakte historische Abfrage, auch nach Fence-Widerruf. Keine erneute Autorisierung. |
| revoke_fence_offline | Monotoner Widerruf bekannter Projekte. Alle übrigen Operationen: EXECUTION_DISABLED. |

## 5 | Testnachweise und Sicherheitsreview

Referenzumgebung: Linux, Python 3.13.5, SQLite 3.46.1, pytest 9.0.2, Coverage.py 7.13.3. Baseline: 717 bestanden, 9 skipped. Finaler Coverage-Lauf als nobody: 784 bestanden, 11 skipped in 11,16 s. Acht ergänzende UID-Harness-Fälle separat bestanden (6 Regressionen + 2 neu). Nur die drei Live-Sandbox-Probes wurden in keinem Lauf ausgeführt. Insgesamt 792 unterschiedliche bestandene Fälle; 69 neu. systemd-analyze verify der beiden unveränderten Dienstdefinitionen: Exit 0.

Coverage (kombinierte Statements und Branches): Gesamtkern 90 %, JobBinding 87 %, JobLedger 89 %, JobIPC 86 %. Separat gestartete UID-Prozesse werden nicht vollständig instrumentiert; die IPC-Vertragstests nutzen zusätzlich simulierte Credentials. Coverage ist kein Sicherheitsbeweis.

| Prüfbereich | Ergebnis / Nachweis |
| --- | --- |
| Agent-Intent | Realer SQLite-Intent, konsumierte Freigabe, aktueller Pin und Fence; erstellter Job exakt gebunden. Test-Runner meldet SKIP, kein Build. |
| Negative Bindungen | Manipulierte Identitäten, Digests, Profil/argv, Grenzen, Abhängigkeiten, nichtkanonische JSON- und Manifest-Daten verweigert. |
| Worker-Ledger | Fehlender Grant, stale/future Fence, falsche Epoch, Ablauf, Reprovisionierung und Replay abgewiesen; projektgetrennte Fences und Quoten. |
| Konkurrenz und Crash | Zwei konkurrierende Claims: nur einer erfolgreich. SQL-Triggerfehler und os._exit() vor Commit: Rollback nachgewiesen. |
| Reale Unix-Peers | Getrennte UIDs, falsche Server-UID, fremde Client-UID, execute und wiederholte Requests abgewiesen; historisches Receipt über Neustart. |
| Recovery und Audit | Receipt bleibt nach Widerruf historisch lesbar; kein PASS, keine Job-Replay-Freigabe. Kein kryptographisch externer Audit-Speicher. |
| Offene Tests | Python 3.14.11 auf Gentoo, drei echte Sandbox-Probes, durchgängiger Job-Start und Live-Fencing nicht getestet. |

## 6 | Abnahme-Gates und Test-VM

Die ausführliche Vorbereitung liegt in deployment/gentoo/VM-ABNAHME-v0.11.1.md. Ausschließlich Wegwerf-VM, isolierte synthetische Daten, keine produktiven Secrets oder Host-Mounts. Standardtests unprivilegiert. Root-Harness nur nach separater administrativer Freigabe in der VM, ausschließlich zum Privilegienabwurf. Keine Installation oder Aktivierung von Diensten, keine Live-API. Die drei vorhandenen Live-Probes werden erst nach eigener Freigabe und manueller Provisionierung aktiviert.

FR04 (autorisierte Ausführung), FR05 (reale Builds) und NFR04 (technisch nachgewiesene Isolation) bleiben offen. Die ursprüngliche SRS-Abnahmematrix aus v0.11.0 gilt weiter; der neue Nachweis verbessert Teilnachweise, aber schließt keine produktive MUSS-Anforderung vollständig.

| Gate | Noch notwendiger Nachweis |
| --- | --- |
| G1 – Materialisierung | Unveränderliche tatsächliche Input- und Rootfs-/Toolchain-Binärdateien; TOCTOU-sichere Bindung, vollständige Runtime-Konfiguration. |
| G2 – Freigabe | Unabhängig authentifizierte menschliche Gesamtfreigabe, atomare Agent-Intent-/Dispatch-/Fence-Übergabe; keine lokale Testprovisionierung als Ersatz. |
| G3 – Live-Fencing | Agent-Wechsel zuverlässig mit Worker synchronisieren; ACK vor neuer Ausführung, Recheck unmittelbar vor Start, Stop laufender alter Jobs und Cleanup. |
| G4 – Resultat | Echte beobachtete Prozess-/cgroup-Ergebnisse, Artefakte und Recovery. Keine PASS-Auswertung aus Admission. |
| G5 – Funktionsabnahme | Reproduzierbarer Z80-Referenzbuild, reale Tests und Git; echte API nur nach separater Genehmigung. |
| G6 – Zielsystem | Gentoo/systemd-Laufzeitabnahme, Live-Sandbox, unabhängiger Sicherheitsaudit und formale SRS-Freigabe. |

## 7 | Freigabe und Betriebshinweise

Ausgangscommit: 47894478e1f8760810b01d31a0ef177093265119. Nur auf sauberem develop und genau dieser Basis: git apply --check ~/Downloads/sofia-agent-v0.11.1-draft.patch; danach git apply --index mit demselben Pfad. Anschließend jede Datei docs/releases/*/SHA256SUMS mit sha256sum -c prüfen und git diff --cached --check ausführen.

Als normaler Nicht-Root-Benutzer im Repository: python -m pytest -q. Erwartetes Ergebnis 784 passed, 11 skipped. Optional: python -m coverage run --branch --source=sofia -m pytest; python -m coverage report -m. Read-only Preflight: PYTHONPATH=src python -m sofia.integration preflight. execution_enabled muss false bleiben. Keine API-Schlüssel, kein sudo auf dem Gameserver, kein Dienststart.

Nach erfolgreicher Gentoo-Prüfung: git commit -S -m "feat: add v0.11.1 offline worker admission and fencing"; git verify-commit HEAD; git push origin develop. GitHub wurde ausschließlich gelesen; keine Remote-Änderungen, kein Tag. Hauptdatenbank bleibt Schema v5; es gibt keinen automatischen Start oder Upgrade des separaten Ledgers.

Entwurfsgrenzen: Offline-Zulassung allein ist kein produktiver Ausführungsnachweis. Ein vertrauenswürdiger Provisionierer kann einen Digest bestätigen; menschliche Identität und Signatur sind nicht technisch durch diese lokale Methode nachgewiesen. Root oder kompromittierte Dienst-UID können Datenbank und Code manipulieren. Kein Schutz gegen absichtlichen Rollback des gesamten Worker-Ledgers, keine garantierte monotone Wanduhr über Neustarts, keine automatische Claim-Bereinigung. Hashes dienen der Bindung und Integritätsprüfung unter dem dokumentierten Vertrauensmodell, nicht als digitale Signaturen.

Entscheidung: v0.11.1 bleibt Entwicklungsentwurf. Produktives Go weiterhin verweigert. Als nächster Schritt sollte die isolierte Test-VM vorbereitet, die tatsächliche Snapshot-/Toolchain-Materialisierung geprüft und der Live-Fencing-Übergang separat entworfen werden. Keine automatische produktive Aktivierung.
