# Sofia Agent – Fence-Synchronisation und Gesamtfreigabe
**SA-VAL-0113 | v0.11.3-draft | 13.12.2026**

## 1 | Auftrag, Umfang und Ausgangsbasis

Die freigegebene v0.11.2-Basis wird zur Entwicklung von v0.11.3 verwendet; der Auftrag schließt produktive API- und Worker-Ausführung ausdrücklich aus. GitHub develop wurde lesend geprüft. Der Commit d37ff62518102f6c43116b85ccdbbeb7eb2d3424 trägt die Nachricht feat: add v0.11.2 secure materialization. Alle 16 Dateien dieses Commits sowie drei weitere jetzt geänderte Basisdateien haben identische GitHub-Blob-IDs. Grundlage ist das rekonstruierte vollständige v0.11.2-ZIP, kein vollständiger Remote-Klon. Alle 13 bisherigen PDF-Prüfsummen sind gültig.

Das neue Protokoll synchronisiert explizit den aktuellen Agent-Fence unter seinem echten Projektguard mit dem separaten Worker-Ledger. Die unabhängige Freigabe-UID bestätigt einen Digest über Job, physische Review und Fence-ACK. Ein dauerhaft gespeicherter Einmal-Dispatch-Claim und kombinierter Receipt sichern die Offline-Zulassung. Antwortverlust wird ohne erneute Ausführung aufgeklärt. Die bisherige Standard-Offlineschnittstelle bleibt unverändert; die neuen Komponenten sind nicht in einen Live-Runner verdrahtet.

| Komponente | Aufgabe / Status |
| --- | --- |
| fence_sync.py | Agent-FenceCoordinator, WorkerFenceService, kanonische ACK-, Proposal- und Receipt-Verträge; Offline getestet. |
| fence_ipc.py | Separater lokaler SO_PEERCRED-Kanal. Agent- und Operator-Routen strikt getrennt, kein Provisioning oder Execute. |
| fence_operator.py | Manuelle vollständige Review und Eingabe des exakten Proposal-Digests in einem TTY; UID-Authentifizierung, kein Anwesenheitsbeweis. |
| job_ledger.py / schema.py | Worker v3, Agent v6, atomare Nachweise, Migration und Sperre der Legacy-Zulassung für synchronisierte Projekte. |
| mount_sources.py / mount_contract.py | Versiegelte deterministische Archive und Review-Bindung als Vorstufe echter Images; nicht mountbar. |
| Tests / VM-Abnahme | 64 zusätzliche Standardfälle und 1 neuer echter Drei-UID-Harness. Keine Live-Sandbox oder API; Gentoo-Abnahme offen. |

## 2 | Architektur, Identitäten und Ablauf

Vertrauensgrenze: Linux-Kernel authentifiziert die Gegenstelle am verbundenen AF_UNIX-Stream; der Client pinnt die Worker-UID vor dem Senden. Agent-UID, Worker-UID und projektbezogene Operator-UID müssen verschieden und unprivilegiert sein. Ausschließlich ein vertrauenswürdiger lokaler Worker-Provisionierer darf Projekte registrieren und physische Proposals vorbereiten. Kein Client-JSON kann seine UID ersetzen. Fremde Peers werden vor dem Frame-Lesen abgewiesen. Root sowie andere Prozesse derselben vertrauenswürdigen UID sind keine von diesem Entwurf kontrollierbaren Angreifer.

Ablauf: (1) tatsächlicher Agent-Guard erzeugt monotonen Fence, (2) Agent speichert Pending-Anfrage, (3) Worker speichert neuen Fence und ACK in einer Transaktion und hebt alten Grant auf, (4) Agent prüft ACK und speichert ihn unter demselben Guard, (5) Worker-Provisionierer erfasst die physische Review, (6) Operator prüft und bestätigt gemeinsamen Proposal-Digest, (7) Agent rebindet Intent/Freigabe/Pin, frischt ACK auf, beansprucht Dispatch dauerhaft und sendet Zulassungsanfrage, (8) Worker prüft aktuellen Fence und unabhängige Freigabe und speichert kombinierten Receipt. Kein Schritt startet eine Sandbox oder meldet PASS.

| RPC-Operation | Erlaubte authentifizierte Rolle / Wirkung |
| --- | --- |
| sync_fence_offline | Agent. Höherer Token widerruft alten Grant. Identische aktuelle Anfrage liefert den gespeicherten ACK. |
| review_proposal_offline | Registrierter Operator des Projekts. Vollständiges JobBinding, physische Review und Proposal-Digest. |
| approve_proposal_offline | Registrierter Operator. Exakter aktueller Digest; atomarer Grant und Approval-ACK. |
| admit_synced_offline | Agent. Einmalige Offline-Zulassung mit kombiniertem Nachweis, kein Ausführungsresultat. |
| inspect_synced_offline | Agent. Exakter historischer kombinierter Receipt; kein erneuter Grant. |
| execute / mount / provision | Nicht zugelassen. Nicht im Standarddienst oder systemd installiert. |

## 3 | Agent-Outbox und verbindlicher Offline-Fence

FenceCoordinator erwartet exakt SQLiteUnitOfWork, einen Nicht-Root-Agenten, eine fest konfigurierte getrennte Worker-UID und Epoch. Alle Sync- und Zulassungsschritte benötigen den tatsächlichen aktuellen Projektguard; der Guard erhöht den Token und hält die prozessübergreifende Dateisperre. Die Outbox bindet Projekt, Token, Epoch, Worker-UID und eine zufällige 128-Bit request_id. Ein persistierter Pending-Eintrag geht dem I/O voraus. Kein Socket-I/O findet in einer SQLite-Transaktion statt. Die Antwort muss strukturell und kanonisch zum erwarteten ACK passen. Ein erneuter lokaler Guard erfordert stets einen neuen Token und einen neuen ACK.

Vor der Zulassung wird bind_pending_job anhand des real persistierten Intents und der konsumierten gültigen fachlichen Freigabe, aktuellen Policy, Limits, Snapshot-Revision und exakten Toolchain wiederholt. Nach dem frischen Worker-ACK beansprucht der BoundaryAuthorizer den regulären einmaligen dispatch_claims-Eintrag in derselben Transaktion wie fence_admissions. Ein bereits beanspruchter Intent kann nicht erneut gesendet werden. Kombinierte Worker-Antwort und lokaler Nachweis werden erneut validiert; ohne gültige Antwort bleibt die Admission pending. Kein ExecutionResult wird vom Coordinator erzeugt.

| Agent-Schema v6 | Bindung und Persistenz |
| --- | --- |
| fence_sync | PK(project, token); epoch, worker_uid, eindeutige request_id, optionaler ACK-BLOB <= 4096 Bytes. 4096 Zeilen pro Projekt. |
| fence_admissions | PK action -> dispatch_claims; FK(project, token) -> fence_sync; eindeutiger Job-Digest; optionaler Receipt-BLOB <= 4096 Bytes. |
| Migration 5 -> 6 | Neue Tabellen mit bestehender Migrationshistorie; frühere RPC-Claims bleiben erhalten, keine erfundenen ACKs. |
| Transaktionsfehler | Kein ACK bei fehlgeschlagenem Update; derselbe aktuelle Sync kann explizit wiederholt werden. Claim bleibt nach unklarer Zulassungsantwort gespeichert. |
| Recovery | Nach Guard-Verlust neuen Guard synchronisieren. Für zuvor beanspruchten Job nur historical_receipt; niemals Zulassung erneut senden. |

## 4 | Worker-Ledger und menschliche Gesamtfreigabe

Das Worker-Ledger migriert von v2 auf v3. Frühere Grants/Claims und physische Reviews bleiben historisch erhalten; eine Migration erzeugt keine neuen Projektregistrierungen oder Approval-ACKs. Die lokale Registrierung einer getrennten Operator-UID für ein Projekt schaltet Legacy-Provisionierung, -Zulassung und -Widerruf für dieses Projekt ab und hebt dessen bisherigen aktuellen Grant auf. Die neue Synchronisation kann nur registrierte Projekte betreffen. Ein höherer Token wird atomar mit dem ACK gespeichert, ohne einen neuen Grant zu erteilen; die exakt gleiche aktuelle Anfrage ist idempotent, gleiches Token mit anderer ID und ältere Tokens werden abgewiesen.

Worker-lokales stage_physical prüft und bindet alle versiegelten Eingaben, tatsächliche Worker-Identität und exakte konfigurierte Sandbox. Es erzeugt noch keine Autorität. Proposal-Digest = SHA256(kanonisches JSON mit version=1, job, physical_review, fence_ack, execution_enabled=false). Der registrierte unabhängige Operator erhält die Review und bestätigt genau diesen Digest. Das CLI verlangt bei --approve ein interaktives Terminal; die Autorität ist die konfigurierte UID, nicht ein kryptografischer Beweis für eine bestimmte Person. Wiederholung desselben genehmigten aktuellen Proposals liefert den bestehenden ACK, nicht einen neuen Grant.

| Worker-Schema v3 | Neue Tabellen |
| --- | --- |
| sync_projects | Projekt -> registrierte unabhängige human_uid. Lokale einmalige Konfiguration, maximal 64 Projekte. |
| sync_acks | PK(project, token), eindeutige request_id, gespeicherter kanonischer ACK. Maximal 4096 ACKs global. |
| sync_proposals | FK zum Sync-ACK; Job-Bytes, Review-Bytes, eindeutiger gemeinsamer Digest. Keine nachträgliche Ersetzung. |
| sync_approvals | FK zum Proposal; human_uid, Digest, Zeitpunkt und kanonischer Approval-ACK. Grant/Review/ACK/Fence atomar. |
| sync_receipts | PK action -> claims; eindeutiger Digest und kombinierter Nachweis. Atomar mit tatsächlicher Offline-Zulassung. Kein PASS. |

## 5 | ACK-Nachweise, Widerruf und Recovery

Fence-ACK: FENCE_SYNCED_OFFLINE, Epoch, Projekt, Token, request_id, execution_enabled=false und SHA256 über alle übrigen kanonischen Felder. Approval-ACK: APPROVED_OFFLINE, Projekt, Token, human_uid, Proposal-Digest, Zeitpunkt und kanonischer Receipt. Beide sind über authentifizierte Unix-Verbindungen transportiert, nicht digital signiert; die Prüfsumme bindet die Felder, schützt nicht vor einem kompromittierten berechtigten Prozess.

Der kombinierte ADMITTED_SYNCED_OFFLINE-Nachweis bindet Job-Digest, Epoch, Token, Fence-ACK, Approval-ACK, physische Review-Digest und den bisherigen ADMITTED_OFFLINE-Claim. Worker speichert ihn atomar mit dem Claim; Agent validiert insbesondere beide ACKs, den aus Job/Review/Fence berechneten Proposal-Digest, die getrennte Operator-UID und die Zeitordnung Approval <= Admission < Ablauf. Die Agent-DB speichert den Receipt bzw. hält die Admission pending. Historische Inspektion erfordert exakten zuvor beanspruchten Job und ACK, liest nur Nachweise und reaktiviert niemals einen Grant.

| Szenario | Fail-closed-Reaktion |
| --- | --- |
| Sync verloren / ACK verloren | Pending bleibt gespeichert. Im gleichen aktiven Guard nur exakt dieselbe aktuelle request_id wiederholen; Worker liefert denselben ACK. Nach Neustart neuen höheren Fence verwenden. |
| Zulassungsantwort verloren | Einmaliger Dispatch-Claim bleibt bestehen. Kein erneuter Admit. Exakte historische Inspektion; fehlender Nachweis bleibt unbekannt. |
| Widerruf | FenceCoordinator.revoke erhält neuen Guard und synchronisiert höheren Token. Worker löscht alte Job-Bindung atomar. Alte Proposals/Grants/Receipts bleiben historisch. |
| Verbindungsabbruch beim Widerruf | Kein bestätigter aktueller ACK, daher keine neue Coordinator-Zulassung. Ein nicht erreichbarer Worker kennt den neuen Agent-Token noch nicht. |
| Offene Sicherheitsgrenze | Keine automatische globale Kopplung aller normalen Offline-Operationen, keine laufende Lease, kein Stop laufender Jobs, keine Anti-Rollback-Garantie bei Wiederherstellung ganzer Ledger. |

## 6 | Vorbereitung unveränderlicher Mount-Quellen

Aus den bereits geprüften SealedTree-Objekten werden zwei normalisierte deterministische PAX-Archive (Snapshot und Rootfs) in anonymen Linux-memfd-Objekten erzeugt. Die Archive enthalten alle erfassten Einträge einschließlich leerer Verzeichnisse, normalisierte Modi und exakte Dateibytes; uid/gid/mtime sind 0. Es werden keine Quellpfade erneut geöffnet und keine Archive extrahiert. F_SEAL_WRITE/GROW/SHRINK/SEAL/EXEC und MFD_NOEXEC_SEAL werden verlangt. SealedArchive hält die geprüften Bytes offen, prüft die Seals, Länge und den vollständigen SHA256; duplicate gibt einen eigenständigen read-only Descriptor zurück.

prepare_mount_sources rekonstruiert zuerst die genehmigte PhysicalReview, erstellt beide Archivkandidaten und bindet ihre Deskriptoren an Job und Review. Der Record ist kanonisch und enthält mountable=false, execution_enabled=false und live_image_attested=false. Keine dieser vorbereiteten Quellen ist bereits ein mountbares Dateisystem. Die Archivgröße ist je Baum auf MAX_TOTAL + MAX_ENTRIES * 4096 + 65536 Bytes begrenzt; das bestehende Inventar bleibt auf 4096 Einträge, 64 MiB je Datei und 256 MiB Nutzdaten je Baum beschränkt.

| Vorbereiteter Nachweis | Noch notwendiger Live-Schritt |
| --- | --- |
| Deterministisches Archiv | Archivhash und vollständiges Manifest bestätigen; künftig tatsächliches read-only Image erzeugen, dessen vollständigen abgebildeten Baum unabhängig verifizieren. |
| Versiegelte FD-Bytes | Eigentümer kann Bytes nicht ändern; kein Schutz eines später aus ihnen geschriebenen Dateibaums. Geschützte Image-/Mount-Quelle und FD-Bindung bis Exec/Exit fehlen. |
| Sandbox-Konfiguration | PhysicalReview bindet geplante Konfiguration, nicht tatsächliche Mounts, Host-Loader/Bibliotheken oder ausgeführte Prozesse. |
| Abnahme | Geeignete separate Provisionierung, neue Image-/Runtime-Freigabe und echte Isolationstests in der Wegwerf-VM erforderlich. Kein Image wurde gebaut oder gemountet. |

## 7 | Testnachweise und Sicherheitsanalyse

Referenzumgebung Linux 6.18.64 x86_64, Python 3.13.5, SQLite 3.46.1, pytest 9.0.2 und Coverage.py 7.13.3. Baseline 866 Standardtests bestanden, 11 Skips. Finaler unprivilegierter Coverage-Lauf: 930 bestanden, 12 Skips in 13,42 s; 64 neue Standardtests. Acht frühere UID-Harness-Fälle getrennt bestanden; ein neuer Drei-UID-End-to-End-Test in 14,82 s bestanden. Insgesamt 939 unterschiedliche erfolgreiche Fälle; 65 neue Tests. Drei Live-Sandbox-Tests wurden in keinem Lauf ausgeführt. Root wurde nur zum Start nichtprivilegierter Testkinder mit unterschiedlichen numerischen UIDs verwendet; keine Konten oder Serverdienste geändert.

Kombinierte Statement-/Branch-Coverage: Gesamtkern 90 %, fence_sync.py 85 %, fence_ipc.py 81 %, fence_operator.py 95 %, mount_sources.py 92 %, mount_contract.py 100 %, job_ledger.py 92 %, materialization.py 98 %. Die separate Prozessharness ist nicht vollständig in der Coverage erfasst. systemd-analyze verify: Exit 0; keine Dienstinstallation. Vollständige Protokolle im Testbericht.

| Prüfbereich | Ergebnis |
| --- | --- |
| Agent / Recovery | Tatsächliche SQLite-Guards, Intent-Revalidierung, Pending-ACK, fehlender/mutierter ACK, DB-Rollback, Neustart, unveränderte request_id, neuer Fence und persistenter Einmal-Claim. |
| Worker / Rollen | Falsche UID, fremdes Projekt, alte/falsche Fence-Tokens, falscher Digest, geänderte Review, Ablauf, Legacy-Bypass, Quoten und wiederverwendete IDs verweigert. |
| Transaktionen / Receipts | Injizierte SQL-Triggerfehler rollen ACK, Grant/Review oder Claim/Receipt vollständig zurück. Manipulierte gespeicherte Nachweise verweigert. |
| Drei echte UIDs | Tatsächliche Agent-DB mit pending Intent, Worker-DB, unabhängiger Operator. Injizierter Antwortverlust nach realer IPC, historischer Receipt nach Neustart und Widerruf. Keine Ausführung. |
| Archive | Deterministische Bytes, SHA256, Kernel-Seals, Dateimodi, leere Verzeichnisse, falsche Review, fehlende/geschlossene Handles und Quoten geprüft. |

## 8 | Gentoo-Integration und produktive Abnahme-Gates

Nur bei sauberem develop und Ausgangscommit d37ff62518102f6c43116b85ccdbbeb7eb2d3424: git apply --check ~/Downloads/sofia-agent-v0.11.3-draft.patch; danach git apply --index mit demselben Pfad. Alle 14 PDF-Prüfsummen (docs/releases/*/SHA256SUMS) mit sha256sum -c prüfen. git diff --cached --check. Normaler Nicht-Root-Benutzer: python -m pytest -q (930 passed, 12 skipped), optional Coverage. PYTHONPATH=src python -m sofia.integration preflight muss execution_enabled=false melden. Kein sudo für Tests auf dem Game-Server.

VM-Abnahmeplan deployment/gentoo/VM-ABNAHME-v0.11.3.md enthält die reproduzierbare Drei-UID-Prüfung, sichere Provisionierung, Migration, Recovery und Image-Vorbereitung. Keine VM wurde eingerichtet; Bubblewrap ist in der Referenzumgebung nicht vorhanden. Python 3.14.11 unter Gentoo bleibt zu bestätigen. GitHub wurde nur gelesen, kein Commit/Push durch den Agenten. Die ursprüngliche SRS-Matrix v0.11.0 bleibt maßgeblich; FR04, FR05, NFR04 sind weiterhin offen. Keine Produktivfreigabe v1.0.0.

| Gate | Noch notwendiger Nachweis |
| --- | --- |
| G1 – Physische Runtime | Tatsächliche unveränderliche Images, vollständiges Loader-/Bibliotheksumfeld, FD-/Mount- und TOCTOU-Schutz bis Exec und Exit. |
| G2 – Freigabe | Authentifizierte Offline-Gesamtfreigabe nachgewiesen; Live-Freigabe bindet zusätzlich tatsächliche Images und Runtime. Schutz der vertrauenswürdigen UIDs. |
| G3 – Live-Fencing | Durchgängige globale Kopplung der Agent-Zustandsänderungen, Laufzeit-Lease, Stop/Cleanup bei Widerruf, Anti-Rollback und Quoten-Lebenszyklus. |
| G4 – Live-Isolation | Dateisystem, Netz, Secrets, Prozesse, Limits, Timeout, Cleanup und belastbare Resultate. Separate Zustimmung erforderlich. |
| G5 – Funktions-/Zielsystem | Realer Referenzbuild, reale Tests und Git, separat autorisierte API, Gentoo/systemd-Laufzeitabnahme und unabhängiges Security Review. |
