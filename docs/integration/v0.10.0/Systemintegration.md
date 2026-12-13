# Systemintegration – Sofia Agent v0.10.0-draft

**SA-SYS-010 · 13. Dezember 2026 · Entwicklungsentwurf zur Freigabe**

## 1. Zusammenfassung und Baseline

Die Systemintegration verbindet die fachlichen Use-Cases, Security Engine, virtuelle Development Engine und SQLite-Persistenz über eine lokale, explizite Unix-RPC-Schnittstelle. Der CLI-Client authentifiziert den Dienst anhand seiner Kernel-UID; der Dienst ordnet die UID des verbundenen Peers einer konfigurierten ActorId zu. Die separate Worker-IPC unterstützt ausschließlich eine authentifizierte Health-Abfrage. Kein API-Aufruf, kein Sandbox-Job, kein Host-Projektimport, kein echter Git-Commit und kein Git-Push sind in dieser Komposition möglich.

| Merkmal | Ergebnis |
|---|---|
| GitHub | iordanov/sofia-agent, develop |
| Ausgangscommit | dcde16f4f17194baaf0648a85aa446a524939cf2 |
| Baseline | v0.9.0, freigegeben als Entwicklungsbaseline |
| Vergleich | 19/19 Dateien des letzten GitHub-Commits, Git-Blob-ID |
| Datenbankschema | v4, append-only Migrationen |
| Regression | 570/570 bestanden |
| Neue Fälle | 80 unprivilegiert + 5 separate Root-Harness-Fälle |
| Offene Tests | 3 Live-Sandbox-Tests, nicht ausgeführt |
| Release-Status | Entwurf; lokaler Offline-Nachweis, keine Produktionsfreigabe |

Die Archivbasis v0.9.0 wurde lokal als Git-Testrepository rekonstruiert. Die 19 Dateien des letzten GitHub-Commits wurden mit den Remote-Blob-IDs verglichen; kein vollständiger Remote-Clone. Alle neun bisherigen PDF-Checksummen waren gültig. Auf GitHub wurden keine Schreiboperationen durchgeführt.

### Entwurfsentscheidungen

- Kein generisches RPC und kein Modell- oder Worker-Job-Endpunkt. Ein Client kann nur explizite Operationen und typisierte DTOs übergeben.
- Dienstkonfiguration wird bei expliziter Initialisierung dauerhaft gebunden. Ohne passende Bindung gibt es keine automatische Übernahme einer älteren Datenbank.
- Systemd-Units sind statische Offline-/Health-Entwürfe. Weder Installationsskript noch automatische Aktivierung ist enthalten. Die bisherige Sandbox bleibt getrennt.
- Python-Standardbibliothek und vorhandene Komponenten; keine neue Laufzeitabhängigkeit. Python 3.14.11 auf Gentoo muss der Projektinhaber noch testen.

<!-- PAGE -->
## 2. Architektur und Abhängigkeiten

```text
CLI (Operator-UID) -- AF_UNIX / SO_PEERCRED --> Offline-Dienst
    explicit DTOs / Framing / Nonce         | SecureGateway
                                            | RBAC / Policy / Audit
                                            v
                                  Application Use-Cases
                                            |
                      PinnedApproval / Dispatcher / Recovery
                                            |
                                 BoundaryAuthorizer
                                            |
                     VirtualWorkspace + DevelopmentEngine
                                            |
                        SQLite v4: Pins, Intents, Beobachtung,
                        Budgets, Memory, Audit, Konfig-Bindung

Agent-UID -- separater AF_UNIX / UID-Check --> Health-Worker
               health {} <--- execution_enabled: false
               Kein Job-, Modell- oder Shell-Kanal
```

| Modul | Verantwortlichkeit |
|---|---|
| integration/config.py | Striktes JSON, UID-/Rollen-/Pfad-/Profilregeln, Dateivertrauen |
| integration/policy_binding.py | Kanonischer Digest der wirksamen Konfiguration |
| integration/composition.py | SQLite-Root, Service-Lock, DisabledModel, Pin-Prüfung |
| integration/protocol.py | Längenframing, sichere DTO-Grundprüfung, Nonce, Deadline |
| integration/rpc.py | Explizite Dispatch-Routen und reduzierte Antwortprojektionen |
| integration/worker_ipc.py | Gegenseitige Kernel-UID-Prüfung für Health-only |
| integration/__main__.py | CLI-Parser, Preflight, Start, Client und Health-Probe |
| deployment/gentoo/systemd/ | Statische Offline- und Health-Dienstdefinitionen |

Der Domain Layer bleibt unverändert. Die Application-Schicht erhält vier zusätzliche Gateway-Operationen und einen optionalen, injizierten Dispatch-Check. Im strikten Root sind PinnedApprovalService und der Dispatch-Check zwingend verdrahtet. Die bestehenden Legacy-Testkompositionen bleiben ausschließlich Regressionstest-Fixtures. Sie sind keine alternative sichere Startmöglichkeit.

<!-- PAGE -->
## 3. Gentoo-Konfiguration, Dienststart und SQLite

Die Beispielkonfiguration `config/examples/offline.json` enthält fiktive UIDs und GIDs, eine virtuelle Projektidentität, Rollen, Pfadregeln und exakte Build-/Testprofile. Der Administrator muss die realen IDs bestimmen. Die Dienst-UID darf weder Root noch eine Client-UID sein. JSON kennt keine Schalter für Live-API oder Worker-Ausführung. Zusätzliche Felder, nicht registrierte Aktionen, doppelte Identitäten und unsichere Pfade werden abgewiesen.

| Zustand | Anforderung |
|---|---|
| Konfigurationsdatei | regulär, kein Symlink/Hardlink, Root- oder Dienst-eigen, nicht fremd beschreibbar |
| Vorfahrenverzeichnisse | geschützt, keine fremd-writable Verzeichnisse; Root-Sticky-Ausnahme |
| SQLite-State | lokales Verzeichnis 0700, Datenbank 0600, Dienst-Eigentümer |
| Unix-Socket | geschütztes Verzeichnis 0750, Socket 0660, explizite IPC-Gruppe |
| Service-Lock | lokale exklusive flock-Sperre, 0600, kein Überschreiben unsicherer Dateien |
| Migration v4 | integration_binding (id=1, digest); keine Änderungen an Migration 1–3 |

Der Digest umfasst Projekt- und Policy-Versionen, UID-/Actor-Zuordnungen, Rollen, erlaubte Aktionsarten, Pfade, Profile samt argv/Digests, Limits, Dienst-UID, Socket-Gruppe und State-/Socketpfade. Beim Start werden Projekt-/Policy-Datensätze, Bindung und Workspace-Heads abgeglichen. Der Dienst weigert sich bei abweichender Konfiguration, Quarantäne oder fehlender Bindung. Migration eines Schema-v3-Bestands ist möglich; dessen automatische Übernahme als aktive Offline-Instanz ist absichtlich nicht möglich. Der bisherige Bestand darf nicht zurückgesetzt werden, um alte Freigaben wieder nutzbar zu machen.

Die Initialisierung ist eine explizite Verwaltungsoperation, kein RPC. Sie registriert Projekte und leere virtuelle Workspaces. Sie überschreibt keine vorhandene Datenbank. Die Initialisierung mehrerer Projekte ist noch nicht global atomar: Teilzustand bei Fehler offline untersuchen. Nach regulärem Dienstende wird nur der selbst gebundene Socket entfernt. Nach einem Crash kann ein verwaister Socket verbleiben; keine automatische Löschung. Die Recovery-Suche erhält offene Intents und markiert unklare Budgetreservierungen als unbekannt.

<!-- PAGE -->
## 4. CLI und authentifizierter Unix-RPC-Vertrag

```text
PYTHONPATH=src python -m sofia.integration preflight
PYTHONPATH=src python -m sofia.integration --help
```

Nur nach separater Offline-VM-Freigabe und Provisionierung: `initialize --config`, `serve --config`, `call --socket --server-uid`, `worker-health --socket --group --agent-uid` und `worker-probe --socket --worker-uid`. Das installierte Paket stellt zusätzlich den Entry Point `sofia-agent` bereit. Keine Installation oder Aktivierung für diese Entwicklungsfreigabe erforderlich.

### Wire Format v1

4 Bytes unsigned Big-Endian Payload-Länge, danach maximal 128 KiB UTF-8-JSON. Ein Request pro Verbindung. Der Client erzeugt eine 128-Bit-Nonce (32 Hex-Zeichen); der Server muss sie in der Antwort wiedergeben. Version ist exakt Integer 1. Die Frist für das vollständige Lesen eines Frames beträgt 3 Sekunden, nicht pro Fragment. Versand/Connect haben begrenzte Socket-Zeitlimits. Dies ist kein garantiertes Gesamtlaufzeitlimit für einen Use-Case.

```json
{"version":1,"nonce":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
 "operation":"workspace_head",
 "args":{"project":"00000000-0000-0000-0000-000000000002"}}
```

Antwortfelder: `version`, `nonce`, `ok` sowie genau `data` oder `error`. Keine Roh-Ausnahmen, Ziele, Quellcodedaten, Secrets oder beliebige serialisierte Objekte. Doppelte JSON-Schlüssel, Fließkommazahlen, ungültige Identitäten, Zusatzfelder und übergroße/trunkierte Frames sind unzulässig. Nicht registrierte UID: Schließen vor dem Lesen. Ungültiger Frame: Schließen ohne Antwort. Keine automatische Wiederholung bei Verbindungsverlust. Nonce ist Antwortbindung, keine persistente Request-Idempotenz.

| Explizite Operationen | Rolle |
|---|---|
| project_get, task_get, workspace_head, report, memory_query | Viewer oder höher |
| task_create, begin_plan, accept_plan, start, pause, correct, step, validate | Operator |
| stage_patch, pin, recover, resume, replan, cancel, memory_append | Operator |
| grant, revoke | Operator + Approver |
| model_propose, grant_model, Git-Push, direkte Worker-/Shell-Aufrufe | verweigert |

Build/Test/Git-Vorschau nur über typisierte registrierte Planaktionen und `step`. Der Gateway prüft projektbezogene Rollen, die Services prüfen zusätzlich die aktuellen Policy-Datensätze. Unbekannte Peers/ungültige Wire-Frames werden nicht im fachlichen Audit gespeichert. Dienst- und Gateway-Audit sind SQLite-basiert, nicht extern manipulationssicher.

<!-- PAGE -->
## 5. Durchgängiger virtueller Entwicklungsablauf

1. `task_create` erzeugt einen persistierten Auftrag mit API-Budget 0; `begin_plan` beginnt die Planung.
2. `stage_patch` speichert einen UTF-8-Dateireplacement-Vorschlag, höchstens 64 KiB. Der Secret-Filter prüft nichtleere Inhalte heuristisch; Pfad- und Policy-Regeln bleiben zwingend. Keine Host-Datei wird geöffnet oder verändert.
3. `accept_plan` akzeptiert maximal 64 Aktionsvorlagen. Aktion-IDs werden lokal zufällig erzeugt; Abhängigkeiten dürfen nur vorherige Aktionen referenzieren. Für `apply_patch` sind Zielpfad, erwarteter Inhaltsdigest und staged Patch-Digest erforderlich. Für Build/Test sind Profilname und Definition-Digest erforderlich.
4. `start`, `pin`: Die Aktion wird einmalig an Akteur, Policy-Version, Aktionsdigest, Snapshot und monotonen Workspace-Head gebunden. Ein erneuter Pin derselben Aktion ist verboten.
5. `grant`: Nur Operator + Approver, nur bei aktuellem Pin. Der Pin wird in der Approval-Transaktion überprüft. `step` prüft ihn wiederum vor Freigabeverbrauch und Intent. Ein veralteter Pin führt zu einem Konflikt, ohne Freigabe zu konsumieren.
6. Der Dispatcher persistiert Intent, Konsum und Audit. Die BoundaryAuthorizer prüft Policy, Ressourcen, Fencing, Intent, Proof und Freigabe erneut. DevelopmentEngine speichert Claim, virtuellen Effekt und beobachtetes Ergebnis atomar. Wiederanlauf liest den persistierten Ergebnisnachweis. Ein reales Build/Test/Git-Commit wird nicht ausgeführt: Ergebnis ist SKIP.
7. `report` liefert nur Digest und Byteanzahl; `workspace_head` liefert Digest und Revision. `memory_append`/`memory_query` übertragen ausschließlich projektbezogene Metadaten und Herkunfts-/Inhaltsdigests, keine Rohinhalte. `validate` kann keinen echten Software-Abschluss behaupten: OfflineValidator liefert keine Abnahmeevidenz.

Die Freigabeprüfung ist hier an den bereits unveränderlichen Pin gekoppelt. Eine vollständige kryptographische Freigabebindung aller realen Worker-Eingaben (Snapshot, Toolchain, Sandbox-Konfiguration, Ressourcen, Fencing) bleibt Voraussetzung der späteren Live-Ausführung. Das Health-Protokoll akzeptiert keine dieser Jobdaten und kann keine Ausführungsberechtigung erzeugen. Eine alte Freigabe nach geänderter Workspace-Revision ist nicht erneut nutzbar. Neue Aktionen und eine neue Freigabe sind nötig.

<!-- PAGE -->
## 6. Worker-IPC und systemd-Entwürfe

Der Health-Worker hat eine von der Agent-UID verschiedene Nicht-Root-UID. Der Client (`worker-probe`) prüft die Worker-UID via SO_PEERCRED vor dem Senden, der Health-Listener prüft die Agent-UID vor dem Lesen. Die einzige akzeptierte Anfrage ist `health` mit leeren `args`. Die Antwort ist `{ "protocol": 1, "execution_enabled": false }`. Andere Operationen oder Argumente führen zu `EXECUTION_DISABLED`; fremde UIDs werden geschlossen. Das Protokoll darf keine reale Ausführung signalisieren. Health ist idempotent und die Nonce dient nur der Antwortbindung.

| Unit | Zweck |
|---|---|
| sofia-agent-offline.service | Lokale Offline-RPC, User=sofia, StateDirectory 0700 |
| sofia-worker-health.service | Health-only, User=sofia-worker, kein Agent-State |
| Aktivierung | kein Install-Abschnitt; getrennte ConditionPathExists-Marker |
| Schutz | NoNewPrivileges, leere Capability-Sets, ProtectHome, ProtectSystem=strict |
| IPC/Netz | PrivateNetwork, RestrictAddressFamilies=AF_UNIX |
| Laufzeit | TasksMax, MemoryMax, CPUQuota, KillMode=control-group, kein Restart |

Root-eigener Python-Paketstand, sichere Elternverzeichnisse und separate Accounts ohne sudo sind Provisionierungsvoraussetzungen. Agent und Worker teilen ausschließlich die IPC-Gruppe, nicht den Zustand. `RestrictNamespaces=yes` ist für beide Health-/Offline-Dienste bewusst gesetzt: Diese Units sind nicht für den späteren Bubblewrap-Worker geeignet. Das experimentelle Sandbox-Modul bleibt unverändert getrennt. Der spätere produktive Worker benötigt eine andere, separat abgenommene Unit und Job-Schnittstelle.

`systemd-analyze verify` unter systemd 257 akzeptierte beide Dateien. Es wurde kein systemd-Dienst gestartet, keine Unit installiert, kein Konto eingerichtet und kein Marker gesetzt. Die statische Prüfung beweist weder korrekte Gentoo-Provisionierung noch tatsächliche Isolation. Kernel-UIDs authentifizieren lokale Principals, nicht einzelne ausführbare Programme. Ein kompromittierter Principal oder bewusst übergebener Socket-FD liegt außerhalb der derzeitigen Vertrauensgrenze.

<!-- PAGE -->
## 7. Validierung und nächste Freigabeschranken

| Testgruppe | Ergebnis |
|---|---|
| v0.9.0 vor Änderungen | 570 passed, 3 skipped |
| Gesamtsuite Nicht-Root (nobody) | 650 passed, 8 skipped |
| Ergänzende Root-Harness-Fälle | 5 passed in 3 getrennten Läufen |
| Unterschiedliche bestandene Fälle | 655 (570 Regression + 85 neu) |
| Live-VM-Sandboxfälle | 3 weiterhin nicht ausgeführt |
| Syntaxprüfung | compileall OK |
| systemd-Unit-Syntax | verify OK |

Python 3.13.5, SQLite 3.46.1, pytest 9.0.2 und Coverage.py 7.13.3. Kombinierte Statement-/Branch-Abdeckung im unprivilegierten Lauf: gesamter Kern 88 %, Konfiguration 95 %, Protokoll 94 %, Composition 90 %, Konfig-Bindung 100 %, RPC 79 %, Worker-IPC 18 %, CLI 0 %. CLI und Worker wurden zusätzlich als getrennte Prozesse getestet, deren Abdeckung hier nicht erfasst wurde. Ein erster Root-Coverage-Gesamtlauf erreichte das Zeitlimit; er wird nicht als erfolgreich gewertet. Stattdessen wurde die unprivilegierte Gesamtsuite vollständig gemessen und die fünf ergänzenden Fälle separat bestanden. Unter Gentoo als normaler Nicht-Root-Nutzer wird 650 passed, 8 skipped erwartet. Abweichungen prüfen; keine Root-Harness- oder Live-Tests auf dem produktiven Gameserver starten.

### Nachweise und Grenzen (Auszug der Anforderungsrückverfolgung)

| Anforderungsbereich | Nachweis / Restaufgabe |
|---|---|
| FR01, FR02–06 | Preflight, virtuelle Änderungen; reale Build/Test/Host-Zugriffe offen |
| FR07, FR09, FR12 | API deaktiviert, Git-Vorschau SKIP, virtuelle Korrekturpfade |
| FR08, FR10–11, FR13–14 | SQLite, Approval/Pin, Audit, Aufträge, Memory, Restart geprüft |
| NFR01–04, NFR12 | Nicht-Root-UIDs, Unix-Peer, lokale Regeln; Live-Isolation offen |
| NFR08–11, NFR13–15 | Recovery, Audit, Integrität, Budget, Limits; kein Live-Betrieb |

Die produktive Freigabe erfordert echte Sandbox-Abnahme in einer Wegwerf-VM, authentifizierten Job- und Resultatkanal samt Fencing, vollständige Input-/Toolchain-Bindung, Host-Export- und Git-Sicherheitsprüfung, Live-API-/Egress- und Kostenkontrollen, Ratenbegrenzung sowie Python-3.14-/Gentoo-Kompatibilität. SQLite ist nicht verschlüsselt, Audit nicht gegen Eigentümer/Root manipulationssicher; alte Backups bleiben quarantänisiert. Das Release ist eine Entwicklungsbaseline, kein produktionsreifer autonomer Agent.
