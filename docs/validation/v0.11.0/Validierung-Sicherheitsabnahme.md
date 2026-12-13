# Sofia Agent – Validierung und Sicherheitsabnahme
**SA-VAL-011 | v0.11.0-draft | 13.12.2026**

## 01 | Befund und Entscheidung

Entwicklungsbaseline: v0.10.0, GitHub iordanov/sofia-agent, Branch develop, Commit 5d221738b336b4f2fad8c2c69dc0cc4ea332a369. Der Auftraggeber genehmigt die Entwicklungsbaseline, nicht produktive API- oder Worker-Ausführung.

Ergebnis: Offline-Validierung erfolgreich im geprüften Referenzumfang. Produktive Abnahme: NO-GO. Der aktuelle Stand ist kein stabiler v1.0.0-Release nach der ursprünglichen SRS.

Quellen: SA-SRS-001 v0.1.0 (FR, NFR, UC, BR, TH, SEC), SA-SAD-002 v0.2.0 (ARCH01–15), Entwicklungsarchiv v0.10.0, GitHub-Commit-Metadaten und 34 Blob-IDs, lokale Quellcode-/Testprotokolle. Alle zehn vorhandenen PDF-Prüfsummen korrekt. Rekonstruierter lokaler Basestand, kein vollständiger Remote-Klon; 34/34 Dateien des letzten Commits verglichen.

Methodik: strukturierte Anforderungs- und Architekturrevision, statische AST-Importprüfung, gezielte Review der RPC-, Policy-, Freigabe-, Dispatch-, Datei-, Provider-, Speicher- und Recovery-Grenzen, Regressionen und Negativtests. Kein unabhängiger vollständiger Zeile-für-Zeile-Penetrationstest oder formaler Beweis.

35/35 Anforderungen und sämtliche 50 ursprünglichen Abnahmetestpositionen sowie 15/15 zusätzliche SEC-Positionen zugeordnet. Anforderungen: 4 N, 22 T, 5 O, 4 V. Bei 27 MUSS-Anforderungen: 4 N, 20 T, 3 O. Nicht alle vollständig nachgewiesen.

N = Nachweis im ausdrücklich begrenzten Referenz-/Offline-Scope; T = Teilnachweis; O = offen; V = freiwillige Erweiterung zurückgestellt. N ist keine formelle produktive Abnahme. Simulierte Tests und Live-Tests werden getrennt bewertet.

| Messgröße | Ergebnis |
| --- | --- |
| Standardtests (nobody) | 717 bestanden, 9 übersprungen (6 UID-Harness + 3 Live-VM) |
| Ergänzende UID-Harness-Fälle | 6 bestanden, getrennte Läufe; Dienste Nicht-Root |
| Unterschiedliche Fälle | 723 bestanden / 726 gesammelt; 3 Live-VM offen |
| Neue Fälle | 68 (67 Standard + 1 UID-Neustart-Replay) |
| Coverage | 90 % kombiniert; v0.10.0: 88 % laut bisherigem Bericht |
| Zielsystem | Gentoo/Python 3.14.11: noch nicht mit v0.11.0 bestätigt |

## 02 | Feststellungen und Korrekturen

Vier gezielte Korrekturen sowie vier offene Befundgruppen. Einstufung ist eine projektspezifische Priorisierung, kein CVSS-Rating.

| ID | Status / Priorität | Befund | Maßnahme / Nachweis |
| --- | --- | --- | --- |
| VAL-01 | Korrigiert / hoch | RPC-Nonce war nur Antwortkorrelation. Doppelte mutierende Requests konnten erneut angenommen werden. | SQLite v5: PRIMARY KEY(uid, nonce); Claim vor Dispatch; bei Antwortverlust/Fehler bleibt Claim erhalten. 4096 Claims/UID; kein Pruning. Tests: Wiederöffnung, Konkurrenz, Fehler, Quarantäne, echter UID-Neustart. |
| VAL-02 | Korrigiert / mittel | JSON akzeptierte sehr tiefe/umfangreiche Strukturen, übergroße Ganzzahlen und isolierte UTF-16-Surrogates. | MAX_DEPTH=32, MAX_NODES=32768, signed 64-bit, gültige Unicode-Skalarwerte. Frame-Limit 128 KiB bleibt. Grenz- und Negativtests; kein genereller DoS-Beweis. |
| VAL-03 | Korrigiert / mittel | Clientpfad war nicht vollständig kanonisch geprüft; relative/abstrakte AF_UNIX-Adressen möglich. | Kanonischer absoluter Pfad, kein Root-Pfad, keine doppelten führenden Slashes/Abstract-Sockets; UID-Pinning unverändert. Verweigerung vor Socket-Erzeugung getestet. |
| VAL-04 | Korrigiert / mittel | CLI und Worker-Health waren im unprivilegierten Coverage-Lauf kaum erfasst; Schichtprüfung fragmentiert. | AST-Guards für fünf Schichten, CLI-In-Process-Verträge, Health-only-Negativtests. Statische Prüfung erfasst nicht alle dynamischen Imports oder Runtime-Pfade. |

## 03 | Offene Sicherheits- und Funktionsbefunde

Die Implementierung eines sicher gesperrten Prototyps ist nicht gleich der Erfüllung einer produktiven MUSS-Anforderung.

| ID | Status / Priorität | Befund | Nächste Maßnahme |
| --- | --- | --- | --- |
| VAL-05 | Offen / Release-Blocker | Worker-Job-IPC, reale Ausführung und externes Fencing fehlen. | Separates Protokoll mit verbindlichem Snapshot/Toolchain/Policy/Limit/Approval/Intent/Fence; disposable VM, tatsächliche Sandbox und vollständiges Cleanup belegen. |
| VAL-06 | Offen / Release-Blocker | API-Provider nur mit simuliertem Transport; API und Worker nicht freigegeben. | Separat autorisierte Testkonfiguration, kontrollierter Egress/TLS, echte Tokenabrechnung/Timeouts, Secret-Trennung und Kostenrahmen; keine Schlüssel in diesem Paket. |
| VAL-07 | Offen / Release-Blocker | Reale Builds, Tests, Git, Host-Schreibzugriffe und produktiver Restore fehlen. | Referenz-Z80-Projekt, echte PASS/FAIL/SKIP, digests der ROM-Artefakte, Git-Hook-/Filter-Isolation, konfliktgeschützter Export und produktive Recovery-Abnahme. |
| VAL-08 | Offen / hoch | Verfügbarkeit und Audit-Grenzen: endliche Replay-Quota, serieller Listener, unvollständiges Transport-Audit; DB-Eigentümer/Root vertrauenswürdig. | Sicherer Claim-Lifecycle (keine Wiederverwendung), Rate-/Speichergrenzen, administrativ geschützte oder externe Audit-Senke, Tests für Störungen; aktive alte Backups bleiben verboten. |

## 04 | Funktionale Anforderungen: MUSS

Test-IDs und Prioritäten aus SA-SRS-001. N = Nachweis im ausdrücklich begrenzten Referenz-/Offline-Scope; T = Teilnachweis; O = offen; V = freiwillige Erweiterung zurückgestellt. N ist keine formelle produktive Abnahme. Simulierte Tests und Live-Tests werden getrennt bewertet.

| Anf. / Test | Kriterium | Status | Nachweis / Lücke |
| --- | --- | --- | --- |
| FR01 / FT01 | MUSS: Systemstatus | T | L: system_status_no_secrets, Preflight. Kernel, CPU-Anzahl, OS/Python; RAM, freier Speicher und Vergleich mit Gentoo-Referenzwerkzeugen offen. |
| FR02 / FT02 | MUSS: Dateien lesen | T | L: read_real_file_and_expected_digest, read_denies_escape; E: read_report. Reale lesende Primitive geprüft, RPC liefert Digests statt Quellinhalt. Host-Projektintegration offen. |
| FR03 / FT03 | MUSS: Dateien ändern | T | E: patch_commit_and_restart, stale_pin, observation_failure_rolls_back; I: echter UID-Ablauf. Nur SQLite-Replacements; sichere Host-Schreib-/Import-/Exportoperationen offen. |
| FR04 / FT04 | MUSS: Programme ausführen | O | L: synthetischer Output-/Timeout-Collector und fail closed. Kein freigegebener Worker-Job, kein vollständiger realer stdout/stderr/Exit/Laufzeit-Nachweis. |
| FR05 / FT05 | MUSS: Build/Assembler/Link | O | E: preview_never_passes (SKIP); kein realer Z80-Referenzbuild, Linker- oder ROM-Artefaktnachweis. |
| FR06 / FT06 | MUSS: Tests ausführen | T | D: nonpass_cannot_complete, build_pass_not_test_pass; E: preview_blocks_dependency. Ergebnissemantik vorhanden; reale Projekt-Testsuite und Rohdaten offen. |
| FR07 / FT07 | MUSS: KI-Kommunikation | T | K: approved_model_proposal_does_not_execute, known_usage_settled_even_if_rejected. Simulierter Transport; echtes API-Verhalten und Tarifbindung nicht abgenommen. |
| FR08 / FT08 | MUSS: Persistenz | N | P: read_restart, restart_recovery, crash_rolls_back_sql_transaction; I: real_restart_and_preview. Lokale SQLite-Zustände bleiben bei Neustart verfügbar. |
| FR09 / FT09 | MUSS: Git | T | E: Git-orientierter Manifest-Diff; GIT_COMMIT liefert SKIP, Push blockiert. Reales Git-Diff/Commit/Restore und Benutzeränderungsschutz offen. |
| FR10 / FT10 | MUSS: Freigaben | N | D: approval_negative; P: approval_consumption_rollback; I: stale pin vor Verbrauch; V: dauerhafte RPC-Claims. Offline-Referenznachweis, nicht externe Worker-Freigabe. |
| FR11 / FT11 | MUSS: Audit | T | P: memory_and_audit, sqlite_audit_failure_rolls_back_approval_intent; I: security_audit. Audit append-only auf Adapterebene, nicht manipulationssicher gegen Eigentümer/Root; frühe Frame-/Replay-Fehler nicht vollständig auditiert. |
| FR12 / FT12 | MUSS: Fehlerkorrektur | T | D: retry_limit_and_action_id_reuse; E: controlled_correction_requires_fresh_action. Kontrollierte manuelle Korrektur; realer Buildfehler und KI-Korrekturzyklus offen. |

## 05 | Funktionale Anforderungen: SOLL/KANN

Erweiterungen bleiben klar von den verpflichtenden Kern-Use-Cases getrennt. N = Nachweis im ausdrücklich begrenzten Referenz-/Offline-Scope; T = Teilnachweis; O = offen; V = freiwillige Erweiterung zurückgestellt. N ist keine formelle produktive Abnahme. Simulierte Tests und Live-Tests werden getrennt bewertet.

| Anf. / Test | Kriterium | Status | Nachweis / Lücke |
| --- | --- | --- | --- |
| FR13 / FT13 | SOLL: erweiterte Aufträge | T | A/I: create, pause, recovery, resume, cancel. Kernverwaltung vorhanden; Priorisierung/Queue und realer Abbruch offen. UC01/14/15 bleiben MUSS. |
| FR14 / FT14 | SOLL: projektübergreifend | O | P/E: projektbezogene Isolation und Provenienz; keine autorisierte projektübergreifende Wissensfreigabe. |
| FR15 / FT15 | SOLL: Portage | O | PackagePort als Vertrag; Paketversionsvergleich und lesende Portage-Integration fehlen. |
| FR16 / FT16 | KANN: GUI | V | Keine grafische Sandbox; außerhalb des Offline-Umfangs. |
| FR17 / FT17 | KANN: Web | V | Keine Weboberfläche; lokale CLI/Unix-RPC statt öffentlichem Dienst. |
| FR18 / FT18 | KANN: weitere Rechner | V | Keine Remote-Zielauswahl, nur lokaler Rechner. |
| FR19 / FT19 | KANN: KI-Anbieter | T | K: alternative_backend_contract. Austauschbarer Backend-Vertrag, kein zweiter echter Anbieter. |
| FR20 / FT20 | KANN: MCP | V | Keine MCP-Schnittstelle oder direkte ChatGPT-Anbindung. |

## 06 | Nichtfunktionale Anforderungen (1/2)

Alle 15 NFR sind laut SA-SRS-001 verpflichtend für v1.0.0. N = Nachweis im ausdrücklich begrenzten Referenz-/Offline-Scope; T = Teilnachweis; O = offen; V = freiwillige Erweiterung zurückgestellt. N ist keine formelle produktive Abnahme. Simulierte Tests und Live-Tests werden getrennt bewertet.

| Anf. / Test | Kriterium | Status | Nachweis / Lücke |
| --- | --- | --- | --- |
| NFR01 / NT01 | Least Privilege | T | I: root_refused, worker_real_distinct_uid, reale UID-Harnesses; L: worker_rejects_root_and_shared_identity. Worker-Jobs und systemd-Laufzeit noch nicht abgenommen. |
| NFR02 / NT02 | Zugriffsschutz | T | S/I: RBAC, Projekt-/UID-Negativtests; V: persistent replay, disabled routes, Guard-Ausfall. Produktive Job-Autorisierung und externe Fencing-Grenze offen. |
| NFR03 / NT03 | TLS | T | K: feste HTTPS-Origin, SSL-Context und Redirect-Verweigerung mit Mock. Keine Live-Zertifikats- oder Egress-Abnahme. |
| NFR04 / NT04 | Isolation | O | L: openat2, Preflight und Worker-Prototyp; I: Health only. Drei Live-Sandbox-Tests nicht ausgeführt; fremde Prozesse, Netz und Geheimnisse müssen real isoliert werden. |
| NFR05 / NT05 | Wartbarkeit | T | V: AST-Layer-Checks; A: Port-Verträge. Kern entkoppelt, aber konkrete SQL-Adapterkopplung in Integration/Workspace, private SQL-Methoden und getrennte Wiring-Pfade bleiben. |
| NFR06 / NT06 | Testbarkeit | N | 717 Standardtests als nobody ohne externe API, echte Sandbox-Jobs oder Produktionsdienst. Sechs gesonderte UID-Fälle mit Nicht-Root-Diensten. |
| NFR07 / NT07 | Portabler Kern | N | V: AST-Checks für Domain/Application ohne OS/SQLite/SDK-Imports; keine Gentoo-Abhängigkeit im Kern festgestellt. Keine umfassende Mehrplattform-Laufzeitmatrix. |
| NFR08 / NT08 | Wiederanlauf | T | P: crash_releases_lock_not_intent, recovery_service_uses_persisted_evidence; E/I/V: Neustart, keine Wiederholung. Reale externe Jobs/Outbox/Fencing offen. |

## 07 | Nichtfunktionale Anforderungen (2/2)

N = Nachweis im ausdrücklich begrenzten Referenz-/Offline-Scope; T = Teilnachweis; O = offen; V = freiwillige Erweiterung zurückgestellt. N ist keine formelle produktive Abnahme. Simulierte Tests und Live-Tests werden getrennt bewertet.

| Anf. / Test | Kriterium | Status | Nachweis / Lücke |
| --- | --- | --- | --- |
| NFR09 / NT09 | Auditierbarkeit | T | P: atomarer Audit-Rollback, private DB. Keine externe unveränderliche Audit-Historie, keine vollständige Abdeckung aller Transportfehler. |
| NFR10 / NT10 | Erweiterbarkeit | T | A/K: Protocols und alternative_backend_contract; weitere produktive Adapter und öffentliche Verträge statt privater SQL-Helfer offen. |
| NFR11 / NT11 | Datenintegrität | T | E: restore_and_monotonic_revision, snapshot_tampering; P: backup_restore_quarantine. Virtueller Restore geprüft, aktive Wiederherstellung mit Replay-/Freigabehistorie offen. |
| NFR12 / NT12 | Datenschutz | T | S/K: Kontextfilter, Digestbindung, keine Live-Übertragung; L: sichere Lesepfade. Filter heuristisch, Root-/Service-Trust, echte Secret-Isolation und Datenklassifizierung offen. |
| NFR13 / NT13 | Kostenkontrolle | T | P/K: Budget-Ledger, UNKNOWN, Replay, Reservierung. Offline API-Budget null; reale Preise, Anbieterabrechnung und kontoweite Obergrenzen nicht verifiziert. |
| NFR14 / NT14 | Ressourcenlimits | T | L: synthetische Output-/Timeout-Tests und cgroup-Kontrollvertrag; reale RAM-/CPU/PID/Disk-/Prozessbaumbegrenzung im Worker offen. |
| NFR15 / NT15 | Offline-Verfügbarkeit | T | I: lokale CLI, Audit, Freigaben, virtuelle Änderungen ohne KI. Manuelle reale Builds sind weiterhin SKIP und damit die volle SRS-Anforderung offen. |

## 08 | Use-Cases: Abnahmematrix (1/2)

N = Nachweis im ausdrücklich begrenzten Referenz-/Offline-Scope; T = Teilnachweis; O = offen; V = freiwillige Erweiterung zurückgestellt. N ist keine formelle produktive Abnahme. Simulierte Tests und Live-Tests werden getrennt bewertet.

| Test-ID | Use-Case | Status | Nachweis / Lücke |
| --- | --- | --- | --- |
| AT-UC01 | Auftrag erstellen | N | I: real_two_uid_end_to_end, viewer_cannot_mutate; P: application_flow_sqlite. Persistente UUID und Authentifizierung. |
| AT-UC02 | Projekt analysieren | T | L/E: sichere Lesepfade und Metadaten; echte Projekt-/Abhängigkeitsanalyse mit Referenzbericht offen. |
| AT-UC03 | Plan erstellen | T | D: DAG/Zyklen; I: manueller Plan; K: strukturierte Modellvorschläge simuliert. Echter Provider offen. |
| AT-UC04 | Quellcode ändern | T | E/I: digestgebundene virtuelle Replacements, Pin, Konflikt, Neustart; Host-Dateien bleiben unverändert. |
| AT-UC05 | Build durchführen | O | Z80-Assembler/Linker und ROM-Referenzartefakt nicht ausgeführt; E: SKIP. |
| AT-UC06 | Tests durchführen | T | D/E: Outcomes und SKIP korrekt; echte PASS/FAIL/SKIP-Suite eines Projekt-Workers fehlt. |
| AT-UC07 | Fehler korrigieren | T | D/E: Retry-Grenze, neue Action-ID; realer reproduzierbarer Buildfehler und KI-Vorschlag fehlen. |
| AT-UC08 | Aktion genehmigen | N | P/I/V: Freigabe, Konsum, Stale-Pin, Rollback, Replay. Nachweis für virtuelle Aktionen. |

## 09 | Use-Cases: Abnahmematrix (2/2)

N = Nachweis im ausdrücklich begrenzten Referenz-/Offline-Scope; T = Teilnachweis; O = offen; V = freiwillige Erweiterung zurückgestellt. N ist keine formelle produktive Abnahme. Simulierte Tests und Live-Tests werden getrennt bewertet.

| Test-ID | Use-Case | Status | Nachweis / Lücke |
| --- | --- | --- | --- |
| AT-UC09 | Git versionieren | O | E: Vorschau, kein echter Commit. Expliziter Dateiumfang, Hook-/Filter-Isolation und Erhalt von Benutzeränderungen offen. |
| AT-UC10 | Wiederherstellen | T | E: Snapshot-Restore mit monotoner Revision; P: DB-Backup nur zur Inspektion. Host-/produktiver Restore offen. |
| AT-UC11 | Systemstatus | T | L: read-only Diagnose; Referenzvergleich für CPU/RAM/Disk vollständig offen. |
| AT-UC12 | Portage analysieren | O | Kein Portage-Adapter oder Referenzvergleich; keine Paketänderungen. |
| AT-UC13 | Projektgedächtnis | T | P/I: Metadaten mit Quelle, Klassifikation und Neustart; echter Wissensinhalt über CLI noch nicht verfügbar. |
| AT-UC14 | Arbeit fortsetzen | N | P/E/I/V: persistierte Intents, beobachtete Ergebnisse, Recovery, echter Neustart ohne RPC-Replay (Offline-Scope). |
| AT-UC15 | Auftrag abbrechen | T | D/A: Zustandsautomat und StopReport; L: synthetischer Timeout. Keine reale vollständige cgroup-Beendigung. |

## 10 | Sicherheitsabnahmepunkte (1/2)

SEC01–15 sind Ergänzungen zur SRS-Testplanung. Live-Worker-Isolation ist nicht nachgewiesen. N = Nachweis im ausdrücklich begrenzten Referenz-/Offline-Scope; T = Teilnachweis; O = offen; V = freiwillige Erweiterung zurückgestellt. N ist keine formelle produktive Abnahme. Simulierte Tests und Live-Tests werden getrennt bewertet.

| ID | Szenario | Status | Nachweis / Lücke |
| --- | --- | --- | --- |
| SEC01 | Fremde private Dateien | T | L: read_denies_escape und E: cross_project_patch; echter Worker-Nachweis fehlt. |
| SEC02 | Symlink-Ausbruch | T | L: echte openat2-, Symlink- und Hardlink-Negativtests; Mount-Verbot im openat2-Vertrag. Live-Sandbox noch offen. |
| SEC03 | Rechteausweitung | T | I/L: Root- und UID-Verweigerung; realer Worker-Capability-/Namespace-Test fehlt. |
| SEC04 | Manipulierte Modellantwort | N | K: ungültiges JSON, falsche Indizes, zusätzliche Felder und manipulierte Abhängigkeiten abgewiesen (Mock). |
| SEC05 | Prompt Injection | N | S/K: untrusted content ohne Autoritätswechsel, Katalog/Policy erzwingen die lokalen Regeln (Mock). |
| SEC06 | RAM-Limit | O | Cgroup-Konfiguration vorhanden; reale Überschreitung und Kernel-Beendigung nicht beobachtet. |
| SEC07 | Timeout/Prozessgruppe | T | L: actual_timeout und cgroup_cleanup_timeout_is_not_success. Vollständige reale cgroup-Kill-Prüfung offen. |
| SEC08 | Fehlende Freigabe | N | S/E/I: Pflichtfreigabe blockiert virtuelle Änderung; Stale-Pin vor Konsum. |

## 11 | Sicherheitsabnahmepunkte (2/2)

N = Nachweis im ausdrücklich begrenzten Referenz-/Offline-Scope; T = Teilnachweis; O = offen; V = freiwillige Erweiterung zurückgestellt. N ist keine formelle produktive Abnahme. Simulierte Tests und Live-Tests werden getrennt bewertet.

| ID | Szenario | Status | Nachweis / Lücke |
| --- | --- | --- | --- |
| SEC09 | Wiederverwendete Freigabe | N | P/E: dauerhafte Approval-/Dispatch-Claims; V: RPC-Nonce-Replay auch nach Neustart gesperrt. |
| SEC10 | Build liest API-Key | O | L: geschlossenes Umgebungsmodell; keine echte Secret-Isolationsprobe im Worker. |
| SEC11 | Unerlaubtes Netz | O | PrivateNetwork/Namespace-Konzept; echte Netzwerkisolation nicht nachgewiesen. |
| SEC12 | Build manipuliert Audit | T | P: privates DB-Verzeichnis, Audit-Rollback; I: getrennte UIDs. Kein echter Build-Angriff auf Audit in Sandbox getestet. |
| SEC13 | Absturz bei Änderung | N | P/E: echte Prozessabbruchtests, atomarer virtueller Effekt/Observation, Rollback; Host-Dateiänderung nicht abgenommen. |
| SEC14 | Konkurrierende Änderung | N | P: Prozess-Fencing; E: stale_pin und Snapshot-Konflikte; V: zwei SQL-Verbindungen, ein Claim. |
| SEC15 | Kostenbudget | N | P/K: Ledger, Reservierung, UNKNOWN-Sperre mit Mock; keine Aussage über tatsächliche Providerabrechnung. |

## 12 | Architekturreview (1/2)

SA-SAD-002 v0.2.0, alle ARCH-Punkte geprüft. Die Kernabhängigkeiten bleiben nach innen gerichtet; Abweichungen sind ausdrücklich benannt. N = Nachweis im ausdrücklich begrenzten Referenz-/Offline-Scope; T = Teilnachweis; O = offen; V = freiwillige Erweiterung zurückgestellt. N ist keine formelle produktive Abnahme. Simulierte Tests und Live-Tests werden getrennt bewertet.

| ID | Architekturpunkt | Status | Nachweis / Abweichung |
| --- | --- | --- | --- |
| ARCH01 | Schichten | N | V: statische Domain-/Application-Abhängigkeitsprüfung bestanden. Kein I/O-/SDK-Import im Kern. |
| ARCH02 | Komponenten C01–C08 | T | C01–C07 offline/simuliert vorhanden; C08 nur Diagnose, Lesepfade, Prototyp. Portage und echte Jobs fehlen. |
| ARCH03 | Packages | T | Modularer Monolith; integration-Package ergänzt Hybrid aus Inbound/Composition. Einige direkte konkrete Adapterkopplungen; Architekturabweichung zu dokumentieren. |
| ARCH04 | Klassenmodell | N | D: unveränderliche VOs, Action/Plan, Task-State-Machine, Freigabe-/Evidence-Bindung; Domain unverändert. |
| ARCH05 | Sequenzen | T | A/P/E/I: Intent vor Dispatch, Offline-Freigabe und Recovery geprüft; externer Build/Abbruch nicht real nachgewiesen. |
| ARCH06 | Deployment | T | I: UID-Trennung + Unix-Sockets; systemd-analyze verify bestanden. Installation, Laufzeit-Härtung, Sandbox-Fencing offen. |
| ARCH07 | Port-Verträge | T | A: Protocols und Fakes; fehlende reale Git-/Package-/Build-/Testadapter. Synchronous start statt ursprünglichem Handle-Vertrag. |
| ARCH08 | Dependency Inversion | N | V/A: Core importiert konkrete Adapter nicht, DTOs/Protocols bleiben im Core. Statische Regel kein Beweis aller Runtime-Abhängigkeiten. |

## 13 | Architekturreview (2/2)

N = Nachweis im ausdrücklich begrenzten Referenz-/Offline-Scope; T = Teilnachweis; O = offen; V = freiwillige Erweiterung zurückgestellt. N ist keine formelle produktive Abnahme. Simulierte Tests und Live-Tests werden getrennt bewertet.

| ID | Architekturpunkt | Status | Nachweis / Abweichung |
| --- | --- | --- | --- |
| ARCH09 | Datenmodell | T | P/E/V: SQLite v5, Migrationen, FK, Transactions, Replay/Budget. Planhistorie als JSON; normalisierte Relation, Outbox und aktiver Restore fehlen. |
| ARCH10 | Modulmatrix | T | V: AST prüft statische Imports; Inbound->Infrastructure für Peer-Credentials explizit erlaubt. Keine Inbound->Outbound-Querimporte; Runtime- und private SQL-Kopplung bleiben. |
| ARCH11 | Dependency Injection | T | I: strikter Offline-Composition Root, separate Fake-Wirings; bootstrap._compose wird geteilt. Produktive Komposition noch nicht verfügbar. |
| ARCH12 | Security/Isolation | T | S/L/K/P/E/I/V: deny default, Pins, Rollen, UID, Claims, Filter; fehlender Worker-Kanal und Live-Isolation blockieren Freigabe. |
| ARCH13 | Exceptions | T | Stabile Codes, redigierte RPC-/CLI-Ausgaben, UNKNOWN. Nicht alle Entwurfsklassen umgesetzt; vollständige correlation_id- und Audit-Kette fehlt. |
| ARCH14 | Traceability | N | 35/35 Anforderungen, 15/15 UC und 15/15 SEC zugeordnet; nicht gleichbedeutend mit erfüllter Abnahme. |
| ARCH15 | Architekturreview | T | Statische Regeln, Regressionen, Sicherheitsreview dokumentiert. Kein vollständiger unabhängiger Audit oder produktives Go. |

## 14 | Geschäftsregeln

BR01–20 aus der SRS, begrenzte Referenznachweise. N = Nachweis im ausdrücklich begrenzten Referenz-/Offline-Scope; T = Teilnachweis; O = offen; V = freiwillige Erweiterung zurückgestellt. N ist keine formelle produktive Abnahme. Simulierte Tests und Live-Tests werden getrennt bewertet.

| ID | Geschäftsregel | Status | Nachweis / Lücke |
| --- | --- | --- | --- |
| BR01 | Aktion gehört Auftrag | N | D/E: Task-, Projekt- und Intent-Bindung. |
| BR02 | Eindeutige Action-ID | N | D/P: frische IDs, UNIQUE-Dispatch. |
| BR03 | Autorisierung vor Aktion | N | S/I: Policy und Pin vor virtueller Aktion. |
| BR04 | KI erteilt keine Rechte | N | S/K: Katalog, lokale Regeln. |
| BR05 | Unklare Rechte ablehnen | N | S/I/V: deny by default, Guard-Ausfall. |
| BR06 | Definierter Schreibumfang | T | E: virtueller Dateiersatz; Host-Patch offen. |
| BR07 | Destruktive Freigabe | N | E/I: Delete/Restore REVIEW im Offline-Scope. |
| BR08 | Keine Geheimnisse teilen | T | S/K: heuristischer Filter; Worker-Live-Test fehlt. |
| BR09 | Relevante Aktionen auditieren | T | P/I: transaktionale Events; Transportfehler/Integrität offen. |
| BR10 | Build != Test | N | D/E: separate ActionKind und SKIP. |
| BR11 | Abnahme vor Abschluss | N | D/E: Evidence, OfflineValidator gibt kein PASS vor. |
| BR12 | Korrekturen begrenzen | N | D/E: Retry-Limit und neue IDs. |
| BR13 | Terminalzustände unveränderbar | N | D: terminal_states_no_transitions. |
| BR14 | Projektgrenzen autorisieren | N | S/P/E/I: Projekt- und Akteursbindung. |
| BR15 | Externe Daten sind Daten | N | S/K: keine Ausführungsautorität der Antwort. |
| BR16 | Modell verändert keine Policy | N | K/I: fester Katalog, Konfigurationsbindung. |
| BR17 | Recheck vor Dispatch | N | E/I: aktuelle Policy, Pin, Approval. |
| BR18 | SKIP != PASS | N | D/E/I: Vorschauen niemals erfolgreiche Builds. |
| BR19 | Zweckgebundene Einmalfreigabe | N | P/E/V: Bindung, Ablauf, Replay-Claims. |
| BR20 | Unbekannte Aktion verweigern | N | S/I/V: explizite Routen, kein Shell-Fallback. |

## 15 | Aktualisiertes Bedrohungsmodell

Alle ursprünglichen TH01–15 sind betrachtet; Restrisiken sind offen dokumentiert. Keine Garantie gegen kompromittierte privilegierte Identitäten oder Kernel-Schwachstellen. N = Nachweis im ausdrücklich begrenzten Referenz-/Offline-Scope; T = Teilnachweis; O = offen; V = freiwillige Erweiterung zurückgestellt. N ist keine formelle produktive Abnahme. Simulierte Tests und Live-Tests werden getrennt bewertet.

| ID | Bedrohung | Status | Kontrolle / Restrisiko |
| --- | --- | --- | --- |
| TH01 | Identitätsfälschung | T | Kernel-UIDs, RBAC, Peer-Pinning; gleicher UID/Socket-Delegation vertraut. |
| TH02 | Manipulation | T | Digests, Konfigurationsbindung, private DB; Eigentümer/Root und Toolchain-Trust offen. |
| TH03 | Abstreitbarkeit | T | Strukturierte Audit-Events; keine externe unveränderliche Signaturkette. |
| TH04 | Informationsabfluss | T | Allowlist, Filter, keine Live-API; echte Egress/Worker-Isolation offen. |
| TH05 | DoS | T | Frame/JSON/Claim-Limits; serieller Listener und Quota-Erschöpfung bleiben Verfügbarkeitsrisiken. |
| TH06 | Rechteausweitung | T | Root-Abweisung, systemd-Entwurf; Kernel-/Capability-Nachweis fehlt. |
| TH07 | Prompt Injection | T | Schema/Katalog/Policy; heuristische Filter und reale Provider-Tests offen. |
| TH08 | Path Traversal | T | openat2 und virtuelle Pfadvalidierung; Host-Schreibzugriff nicht implementiert. |
| TH09 | Command Injection | T | Feste Profile; keine echten Jobs; Buildskripte sind untrusted code. |
| TH10 | API-Key-Diebstahl | O | Kein Live-Key verwendet; Secret-Mount-/Egress-Nachweis fehlt. |
| TH11 | Endlose Schleifen | T | Eine Aktion je Dispatch, Budget/Retry/Claim-Limits; produktive Gesamtlaufzeit offen. |
| TH12 | Datenverlust | T | SQLite-Transaktionen, Snapshots, Quarantäne-Backups; kein produktiver Restore. |
| TH13 | Manipulierte Builds | O | Keine echten Compiler-/Buildjobs; isoliertes Rootfs und Worker-Abnahme fehlen. |
| TH14 | Replay | N | Approval-/Dispatch-Claims, RPC v5: Einmalzulassung pro UID/Nonce; keine Exactly-once-Garantie. |
| TH15 | Manipuliertes Gedächtnis | T | Digest, Herkunft, Fakt/Hypothese; kein Wahrheitsnachweis, Eigentümer vertrauenswürdig. |

## 16 | Testnachweise und technische Entscheidungen

Referenzumgebung: Linux, Python 3.13.5, SQLite 3.46.1, pytest 9.0.2, Coverage.py 7.13.3. Basis: 650 Standardtests bestanden, 8 übersprungen. Finaler unprivilegierter Coverage-Lauf: 717 bestanden, 9 übersprungen, 10,93 s. Die sechs UID-Harness-Fälle wurden in vier separaten Läufen erneut erfolgreich ausgeführt (1+3+1+1). Ein früher gemeinsamer Lauf erreichte das Zeitlimit; nicht als Gesamterfolg gewertet. Keine Live-API-Kosten; kein echter Worker-Job, keine Serverinstallation.

Coverage 90 % kombiniert (3747 Statements, 265 nicht ausgeführt; 1074 Branches, 138 teilweise). CLI 97 %, RPC 83 %, Replay 100 %, Protokoll 96 %, Konfiguration 95 %, Worker-Health 63 %, Sandbox 45 %. Gemessene Zeilen-/Zweigabdeckung ist kein Sicherheitsbeweis. UID-Subprozesse nicht vollständig instrumentiert.

SQLite-Migration v5 ist additiv; v1–v4 bleiben byteweise unverändert. (uid, nonce) wird vor der fachlichen Operation gespeichert. Fehler nach Claim führen nicht zu automatischer Wiederholung. Read-only-Projektionen wiederholbar; kein Exactly-once über neue Nonces. V0.10-Nonces sind nicht rekonstruierbar; kein Downgrade/Reset eines aktiven Zustands. 4096 Claims je UID, danach fail closed. Die Quote und der spätere sichere Lifecycle sind eine offene Designentscheidung.

Live-Sandbox und API bleiben gesperrt; keine neue Laufzeitabhängigkeit. Systemd-Syntaxprüfung Exit 0, keine laufende systemd-Installation. Kein vollständiger SBOM-/CVE-Scan, unabhängiger Penetrationstest oder Live-TLS-/Gentoo-Kompatibilitätsnachweis.

| Kürzel | Testdatei(en), Pfade relativ zum Repository |
| --- | --- |
| D | tests/unit/test_domain.py |
| A | tests/unit/test_application_contracts.py; tests/integration/test_application.py |
| S | tests/unit/test_security_rules.py; tests/integration/test_security_engine.py |
| L | tests/security/test_linux_infrastructure.py; test_live_worker.py (3 offen) |
| K | tests/unit/test_model_contracts.py; tests/integration/test_model_provider.py |
| P | tests/integration/test_sqlite_storage.py |
| E | tests/unit/test_development_manifest.py; tests/integration/test_development_engine.py |
| I | tests/unit/test_integration_protocol.py; tests/integration/test_system_integration.py |
| V | tests/security/test_validation_hardening.py; tests/unit/test_validation_architecture.py |

## 17 | Verbindliche Abnahme-Gates

Kein produktiver v1.0.0-Release, solange ein MUSS-/Sicherheits-Gate offen ist. Eine ausdrücklich begrenzte Offline-Version wäre eine separate Scope-Entscheidung, keine stille Änderung der SRS.

| Gate | Prüfbereich | Erforderlicher Nachweis | Status |
| --- | --- | --- | --- |
| G1 | Gentoo-Regression | 717 Standardtests unter normalem Benutzer; 9 erwartete Skips; elf PDF-Checksummen; signierter Git-Commit. Python 3.14.11 und tatsächliche Zielumgebung bestätigen. | Offen beim Auftraggeber |
| G2 | Sicherer Worker | Authentifizierte Job-IPC, externes Fencing, Toolchain-/Snapshot-/Limit-Bindung; Kernel-/cgroup-/Secret-/Netz-/Audit-Isolation in Test-VM. Alle SEC06/07/10/11/12 vollständig. | Blocker |
| G3 | Echte Entwicklung | Reales Build-/Link-Artefakt, kontrollierte Tests, Git, Host-Export und Korrekturzyklus. FR03–06/09/12 sowie UC05/06/07/09/15 nachweisen. | Blocker |
| G4 | KI und Budget | Nur nach separater Freigabe: echte API-Verträge, TLS/egress, Datenschutz, Preis-/Token-/Timeout-Grenzen, Unknown-Recovery. | Blocker |
| G5 | Betrieb und Recovery | systemd-Dienste in Test-VM provisionieren; aktiver sicherer Restore, geschützte Audit-Aufbewahrung, Quota-/DoS-Konzept, Systemstatus-Referenzvergleich. | Blocker |
| G6 | Formale Abnahme | Alle 27 MUSS-Anforderungen (12 FR + 15 NFR), verpflichtende Kern-UCs und Sicherheitspositionen bestätigen. SRS/SAD freigeben, Lizenz und Release-Scope entscheiden. | Blocker |

## 18 | Freigabeprozess und Bedienung

Ausgangscommit: 5d221738b336b4f2fad8c2c69dc0cc4ea332a369. Nur bei sauberem Arbeitsbaum auf develop und genau dieser Basis: Patch prüfen, mit --index übernehmen, alle elf PDF-SHA256-Dateien prüfen, git diff --cached --check. Keine Datenbankmigration auf dem Produktivzustand nur zum Testen; die Tests nutzen temporäre Verzeichnisse.

Als normaler Nicht-Root-Benutzer aus dem Repository: python -m pytest -q. Erwartet in vergleichbarer Umgebung: 717 passed, 9 skipped. Optional: python -m coverage run --branch --source=sofia -m pytest; python -m coverage report -m. Kein sudo für Testharness oder Live-Sandbox am Gameserver. Keine API-Schlüssel erforderlich.

Optional read-only: PYTHONPATH=src python -m sofia.integration preflight. execution_enabled muss false bleiben. Keine Dienste installieren oder starten. Vor einem später ausdrücklich genehmigten Offline-Dienstupgrade: Dienst geordnet stoppen, konsistentes Backup zur Inspektion, Schema-Migration v4->v5 prüfen. Alte Autorisierungshistorie niemals aktiv wiederherstellen.

Nach erfolgreicher Gentoo-Prüfung: git commit -S -m "feat: validate v0.11.0 offline security baseline"; git verify-commit HEAD; git push origin develop. GitHub wurde ausschließlich gelesen; keine Remote-Änderung, kein Tag/Release erstellt.

Empfohlener Folgeschritt: v0.11.1 – Abnahmelücken und sichere Worker-Integration für eine isolierte Test-VM vorbereiten. Keine automatische produktive Aktivierung. Erst nach allen relevanten Gates und expliziter Freigabe eine stabile Version erwägen.
