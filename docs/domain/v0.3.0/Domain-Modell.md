# Sofia Agent – Domain Model
SA-DOM-003 | v0.3.0-draft | 13. Dezember 2026

## 01 | Auftrag, Basis und Ergebnis

Fachlicher Kern für kontrollierte KI-gestützte Softwareentwicklung unter Gentoo. Ausgangsbasis: GitHub iordanov/sofia-agent, Branch develop, Commit 129444787c6d45460d5a842bfbb59354136a6fa2. Die Architekturdatei, das Klassendiagramm, README und Changelog wurden lesend vom GitHub-Commit abgerufen. Architektur, README und Changelog wurden per Git-Blob-ID mit einer lokalen Rekonstruktion aus v0.1.0-Bundle und v0.2.0-Patch abgeglichen; beide bisherigen PDF-Prüfsummen stimmen. Die Rekonstruktion hat einen lokalen Hilfscommit, nicht dieselbe Commit-ID wie GitHub.

| Merkmal | Ergebnis |
| --- | --- |
| Ziel | Pure Domain: Entities, Values, Policies, Zustandsautomaten |
| Python | Mindestversion 3.11 vorgeschlagen; Test auf 3.13.5 |
| Status | Implementierter und lokal getesteter Entwurf; Freigabe offen |
| Unit-Tests | 56 bestanden; keine Fehler |
| Coverage | 465 Anweisungen, 86 Zweige; 100 % gemessen |
| GitHub | Nur lesend verwendet; kein Push, Commit oder PR |
| Zielserver | Nicht verbunden, keine Installation oder Laufzeittests |

Die vorherigen SRS/SAD bleiben als Entwürfe gekennzeichnet. Die Aufforderung zur Implementierung gilt als Arbeitsauftrag, nicht als ausdrückliche formale Abnahme aller Anforderungen.

Ergänzende Entscheidungen: unveränderliche Dataclasses und typisierte IDs; Zeit und UUID werden von außen übergeben. Ein Task verarbeitet höchstens einen offenen Ausführungsintent gleichzeitig. Kein Domain-Modul importiert Infrastruktur, Frameworks oder SDKs. Keine direkte Shell- oder Netzwerkfunktion.

## 02 | Modulstruktur und Value Objects

| Modul | Fachliche Verantwortung |
| --- | --- |
| values.py | Typisierte UUIDs, RelativePath, Digest, PolicyVersion, Limits, Budget |
| entities.py | Project, Action, Payloads, Plan, Intent, Result, Artifact, Memory |
| policies.py | Project/Actor/Policy-Scope, ALLOW/REVIEW/DENY, Approval |
| task.py | Task-Aggregat, Zustände, Events, Revisionen, Recovery |
| errors.py | SofiaError, Domain-, Authorization-, Conflict- und LimitError |
| __init__.py | Explizite öffentliche Domain-API |

Value Objects prüfen ihre Invarianten bei Konstruktion. ProjectId, TaskId, ActionId, ActorId und ApprovalId sind getrennte Typen, auch bei gleicher UUID. RelativePath verweigert absolute Pfade, leere Segmente, . und .., .git, Backslash, Doppelpunkt und Steuerzeichen. Das ist nur syntaktische Validierung: Symlink- und Race-Schutz muss der Workspace-Adapter gewährleisten.

Digest ist ein kleingeschriebener SHA-256-Hexwert. Für Action- und Plan-Digests wird eine kanonische JSON-Darstellung verwendet (sortierte Schlüssel, definierte Separatoren, ASCII-Escaping, kein NaN). Abhängigkeiten innerhalb einer Action werden sortiert; die Reihenfolge der Aktionen im Plan bleibt Bestandteil des Plan-Digests.

ResourceLimits verlangt positive Ganzzahlen für Timeout, RAM, CPU-Quote, Ausgabe-, Prozess- und Datenträgergrenze. Budget nutzt ganzzahlige Mikro-US-Dollar; Reservierung, tatsächlicher Verbrauch und unbekannte Abrechnung sind getrennt. Unbekannter Verbrauch blockiert weitere Reservierungen. Ein Anbieter kann mehr als reserviert abrechnen; weitere Aufrufe werden dann gesperrt. Persistente Request-IDs und atomare Buchungen folgen später.

## 03 | Entitäten und Aggregate

| Entität | Invarianten / Beziehung |
| --- | --- |
| Project | Registrierte root_id statt frei wählbarem Host-Pfad; PolicyVersion |
| Task | Genau ein Projekt; aktive Planrevision; monotone Revision |
| Plan | Nichtleer; eindeutige ActionIds; gleicher Task/Projekt; DAG |
| Action | Enum ActionKind; unveränderliche typisierte Payload; Digest |
| PathPayload | RelativePath, erwarteter Datei-Digest für Patch/Löschen, Patch-Digest |
| ProfilePayload | Registrierte Profil-ID plus Digest der gesamten aufgelösten Definition |
| ExecutionIntent | Action-ID, Action-Digest, Nachweisreferenz für Autorisierung |
| ExecutionResult | Outcome; PASS nur mit Evidenz; Exit-Code 0 oder nicht anwendbar |
| Artifact | Relativer Pfad, SHA-256, nichtnegative Größe |
| Approval | Actor, Project, Action, Digest, Policy-Version, UTC-Zeitfenster |
| MemoryEntry | Projekt, Quellen-Digest, Inhalt-Digest, Fakt/Hypothese, Revision |

Die Model-Antwort kann keine freie Shell-Aktion definieren. ActionKind begrenzt das Vokabular auf Lesen, Patch, Build, Test, Git-Commit, Restore, Delete, Git-Push, Status, Paketprüfung und Modellkontext. Die späteren Adapter müssen die referenzierte Profildefinition inklusive sämtlicher Argumente, Ziele und Datenumfänge gegen ihren Digest verifizieren. Profil-Digests verhindern eine unbemerkte Änderung der gebundenen Definition, sind aber kein Nachweis der Berechtigung.

Die Planvalidierung prüft doppelte IDs, fremde Aufträge/Projekte, fehlende Abhängigkeiten und Zyklen. Neue Planrevisionen brauchen frische Action-IDs; alte IDs werden im Aggregat stillgelegt. Historische Pläne und Ergebnisse müssen in v0.4/v0.8 persistent archiviert werden.

## 04 | Zustandsautomaten und fachliche Ereignisse

| Ausgang | Ereignis | Ziel |
| --- | --- | --- |
| CREATED | PLAN | PLANNING |
| PLANNING | ACCEPT_PLAN | READY |
| READY | START | RUNNING |
| RUNNING | REVIEW | WAITING_APPROVAL |
| WAITING_APPROVAL | APPROVED | RUNNING |
| RUNNING / WAITING_APPROVAL | PAUSE | PAUSED |
| PAUSED | RESUME / REPLAN | RUNNING / PLANNING |
| RUNNING | VALIDATE | VALIDATING |
| VALIDATING | COMPLETE / CORRECT | COMPLETED / READY |
| Nichtterminal, außer CANCELLING | CANCEL | CANCELLING |
| CANCELLING | STOPPED | CANCELLED |
| PLANNING/RUNNING/VALIDATING/CANCELLING | FAIL | FAILED |

COMPLETED, FAILED und CANCELLED sind terminal. Alle Transitionen und Resultatänderungen prüfen expected_revision. COMPLETE verlangt PASS für alle Aktionen des aktuellen Plans und eine separate Validierungsevidenz. VALIDATE ist erst möglich, wenn keine weiteren bereiten Aktionen verbleiben. CORRECT verlangt eine neue Planrevision und ein freies Retry-Kontingent. STOPPED verlangt Evidenz und keine offenen/unbekannten Ausführungen.

Action-Zustände: PENDING -> INTENT_RECORDED -> OBSERVED oder UNKNOWN. UNKNOWN kann nur in PAUSED/CANCELLING durch eine beobachtete Recovery-Evidenz ersetzt werden. Offener Intent blockiert weitere Dispatches, Validierung und Wiederanlauf. Abbruch sperrt neue Aktionen; ein laufender Intent muss aufgelöst werden. Ein FAILED mit unaufgelöstem Intent braucht manuelle, externe Recovery.

Ein Evidence-Digest ist eine Referenz auf einen vertrauenswürdig erzeugten Nachweis, kein Beweis aus sich heraus. Der Anwendungskern muss Herkunft und Gültigkeit vor Übergabe prüfen. Das Domain Model startet oder stoppt keine Prozesse.

## 05 | Freigaben, Policy und Abstraktionsverträge

Policy.evaluate(actor, project, action) liefert DENY bei fremdem Actor, Projekt, Policy-Version oder fehlendem ActionKind. Innerhalb des erlaubten Umfangs gelten DELETE, RESTORE, GIT_PUSH und MODEL_CONTEXT immer als REVIEW; weitere Typen können ebenfalls freigabepflichtig sein. Nicht modellierte Aktionen sind nicht ausführbar. Das Policy-Objekt muss aus einer vertrauenswürdigen Administratorkonfiguration stammen.

Approval.consume(...) prüft unveränderten Action-Digest, Actor, Projekt, Policy-Version, Zeitfenster, Widerruf und verbrauchten Zustand. Es gibt ein neues, unveränderliches Objekt mit consumed_at zurück. Dasselbe alte Objekt kann ohne persistente Transaktion erneut verwendet werden: atomarer Konsum samt Intent und Revisionsprüfung ist zwingend in Application/Persistence zu realisieren.

| Port-Entwurf für v0.4.0 | Vertrag |
| --- | --- |
| TaskRepository | get(TaskId), save(Task, expected_revision) |
| ProjectRepository | get(ProjectId), nur registrierte Projekte |
| ApprovalRepository | consume(binding, now) in derselben UnitOfWork wie Intent |
| PolicyPort | evaluate(authenticated_actor, project, action) |
| Clock / IdGenerator | Aware UTC datetime / typisierte UUIDs |
| ExecutionPort | start(authorized_spec, limits), inspect(handle), stop(handle) |
| AuditPort / UnitOfWork | Persistente Entscheidungen, Intent, Ergebnis, atomare Revision |

Diese Ports sind Vertragsentwürfe, noch keine produktiven Schnittstellenimplementierungen. Authentifizierung, tatsächliche Autorisierung, Secret-Filter, Budget-Ledger und OS-Isolation bleiben getrennte Verantwortlichkeiten. Ein Digest oder eine Python-Dataclass darf nicht als Sicherheitsgrenze missverstanden werden.

## 06 | Geschäftsregeln BR01–BR20

| Regel | Domain-Nachweis / offene Umsetzung |
| --- | --- |
| BR01/02 | Task-/Project-Bindung und eindeutige IDs im Plan; globale DB-Eindeutigkeit offen |
| BR03/04/05 | Policy deny-by-default und Intent-Bindung; vertrauenswürdiger Dispatcher offen |
| BR06 | Typisierte Payload, Dateidigest bzw. Profil-Digest; Adapter prüft tatsächlichen Umfang |
| BR07 | Destruktive Aktionen zwingend REVIEW; menschliche Autorisierung später |
| BR08 | Keine I/O/Secrets im fachlichen Datenmodell; technische Filter/Isolation offen |
| BR09 | Intent-/Result-Referenzen; persistenter Audit-Log offen |
| BR10/11 | Getrennte Build-/Testaktionen, alle PASS plus Abnahmeevidenz für COMPLETE |
| BR12 | Retry-Limit und Budget-Value-Object; persistente Verbrauchserfassung offen |
| BR13 | Terminale Zustandsübergänge gesperrt |
| BR14 | Projekt-Scope in Plan/Policy; projektübergreifende ACL später |
| BR15/16 | Geschlossenes Action-Vokabular; Trust Boundary/geschützte Policy offen |
| BR17 | Policy- und Freigabe-Bindung vorhanden; erneute Prüfung im Dispatcher offen |
| BR18 | UNKNOWN/SKIP/ERROR/FAIL/TIMEOUT/CANCELLED niemals PASS |
| BR19 | Zeitfenster, Digest, Widerruf, Konsum im Objekt; atomarer Replay-Schutz offen |
| BR20 | Unbekannter ActionKind wird abgewiesen; zentraler Dispatch später |

Die Domain bildet alle 20 Regeln entweder als fachliche Invariante oder als klar ausgewiesene externe Verpflichtung ab. Das bedeutet nicht, dass die 20 Geschäftsregeln bereits end-to-end implementiert sind.

## 07 | Requirements Traceability – funktional

D = fachlicher Teil implementiert und durch Unit-Tests geprüft; P = nur vorbereitende Modellstruktur; O = spätere Phase. Kein FT-Abnahmetest ist als bestanden ausgewiesen.

| FR / FT | UC | Beitrag v0.3.0 | Status |
| --- | --- | --- | --- |
| 01 | 11 | SYSTEM_STATUS ActionKind | P |
| 02 | 02 | RelativePath, READ_FILE | D |
| 03 | 04 | Patch-/Datei-Digest, Scope | D |
| 04 | 05/06 | Intent, Action, ExecutionResult | D |
| 05 | 05 | BUILD, Artifact | D |
| 06 | 06 | TEST, Outcome, Completion | D |
| 07 | 02/03/07 | MODEL_CONTEXT, Plan | P |
| 08 | 01/13/14 | Revision, Zustands-Snapshot | P |
| 09 | 09/10 | GIT_COMMIT/RESTORE/GIT_PUSH | P |
| 10 | 08 | Approval, Policy | D |
| 11 | 01–15 | Intent-/Evidenzreferenzen | P |
| 12 | 07 | CORRECT, Retry-Grenze | D |
| 13 | 01/14/15 | Task, Resume, Cancel | D |
| 14 | 13 | MemoryEntry, Herkunft | D |
| 15 | 12 | PACKAGE_INSPECT ActionKind | P |
| 16–18 | mehrere | GUI, Web, Remote | O |
| 19 | 02/03/07 | Provider-Port-Konzept | P |
| 20 | 01/08/11 | MCP | O |

Die ursprüngliche RTM bleibt gültig. Diese Tabelle ergänzt sie um den Implementierungsstand; FR16–18 sind nur zusammengefasst, nicht gestrichen. FT01–20 und AT-UC01–15 bleiben vollständige Abnahmeziele. Kein Agent wurde gestartet.

## 08 | Requirements Traceability – nichtfunktional

| NFR / NT | Domain-Beitrag | Status |
| --- | --- | --- |
| 01 | Kein Root-/Prozess-Code | P |
| 02 | Policy, Approval, Scope | D |
| 03 | Keine Transportimplementierung | O |
| 04 | Syntaktische Pfadprüfung, Intent | P |
| 05 | Unabhängige fachliche Typen | D |
| 06 | Offline-Unit-Tests | D |
| 07 | AST-Importprüfung | D |
| 08 | Revision, UNKNOWN/Recovery | D |
| 09 | Evidenzreferenzen, Audit später | P |
| 10 | Öffentliche API, Port-Entwurf | P |
| 11 | Digest, Revision, Snapshot-Profil | D |
| 12 | Digest-basiertes Wissen, Scope | P |
| 13 | Budget und Unsicherheit | D |
| 14 | ResourceLimits, OS-Kontrolle später | D |
| 15 | Domain offline nutzbar | D |

Sicherheitstest-Zuordnung: SEC01/02 -> RelativePath (nur lexikalisch); SEC04 -> Action/Plan; SEC08/09 -> Policy/Approval (Objektebene); SEC13/14 -> Revision/UNKNOWN (Objektebene); SEC15 -> Budget (Objektebene). SEC03/05/06/07/10/11/12 benötigen die realen Adapter und den Zielserver. Alle SEC01–15 bleiben verpflichtende Systemtests; kein vollständiger SEC-Test gilt als bestanden.

## 09 | Verifikation, Reproduktion und Freigabegate

Lokale Ausführung: Python 3.13.5, pytest 9.0.2, coverage.py 7.13.3. 56 parametrisierte bzw. einzelne Testfälle bestanden. Coverage mit --branch: 465/465 Anweisungen und 86/86 Zweige, 100 % kombiniert; dies ist keine vollständige Pfad- oder Bedingungskombinationsabdeckung. AST-Importtest und compileall erfolgreich. Python 3.11/3.12 und Gentoo-Laufzeit noch nicht getestet.

| Testgruppe | Beispielnachweis |
| --- | --- |
| Values | Pfad-Traversal, UUID-Typ, Budgetlimit, unbekannte Kosten |
| Plan/Action | Zyklus, Duplikat, fremde IDs, Profil-Digest, typisierte Payload |
| Zustände | Terminalzustände, Abbruch, Konflikt, Retry, kein falscher PASS |
| Recovery | Intent-Pflicht, UNKNOWN blockiert, belegte Auflösung |
| Approval | Ablauf, Replay des konsumierten Objekts, Widerruf, Scope, Payload |
| Architektur | Ausschließlich explizit erlaubte Standardbibliothek-Imports |

Reproduktion im Projektverzeichnis: python -m pytest -q; python -m coverage run --branch --source=sofia.domain -m pytest -q; python -m coverage report -m; python -m compileall -q src. pytest und coverage müssen installiert sein. Keine API-Schlüssel erforderlich.

Freigabe: Git-Patch gegen develop prüfen, beide früheren und neue PDF-Prüfsummen prüfen, Unit-Tests unter Gentoo wiederholen, Änderungen reviewen und lokal mit GPG signieren. Erst danach pushen. Das vorliegende Paket ist nicht signiert und enthält keine Schlüssel.

Nächster Meilenstein v0.4.0: Application Core, Ports, Orchestrator und Fake-Adapter, Vertrauensgrenzen, idempotenter Intent, transaktionaler Freigabekonsum und Audit-Vertrag. Keine reale Ausführung vor Sicherheits- und Sandbox-Validierung.
