# Sofia Agent – KI-Integration
**SA-AI-007 | v0.7.0-draft | 13. Dezember 2026**

## 01 | Freigabevorlage und Baseline

v0.6.0 wurde ausdrücklich als Entwicklungsbaseline, nicht für den produktiven Worker-Betrieb, genehmigt. Dieser Meilenstein implementiert eine kontrollierte Modellintegration für Gentoo. Ein echter Modellaufruf oder eine Installation auf dem Zielserver ist nicht Teil dieser Codefreigabe.

| Merkmal | Ergebnis |
| --- | --- |
| Repository / Branch | iordanov/sofia-agent / develop |
| Ausgangscommit | 6c3f02562760d478ac196ceade64b0ac9b8f20ad |
| Baseline-Abgleich | Alle 27 Dateien des v0.6.0-Commits sowie acht weitere relevante Dateien: Git-Blob-IDs identisch mit lokalem Archiv. Andere Dateien stammen aus dem Archiv. |
| Python-Paket | 0.7.0.dev0; Mindestversion weiterhin 3.11 |
| Regression | 314 Standardtests bestanden; 3 Live-VM-Tests übersprungen |
| Neue Standardtests | 117 bestanden (87 Unit, 30 Integration) |
| Gesamt | 431 bestanden, 3 übersprungen, 0 Fehler; Root-Testcontainer und unprivilegierter Benutzer nobody |
| Coverage | 100 % im neuen Model-Package; 90 % im gesamten Kern, kombinierte Anweisungs-/Zweigabdeckung (nobody) |
| Testumgebung | Linux 6.18.64 x86_64; Python 3.13.5, pytest 9.0.2, Coverage.py 7.13.3 |
| Zielsystem | Gentoo / Python 3.14.11 laut Auftraggeber; neuer Testlauf dort ausstehend |

Die GitHub-Prüfung erfolgte ausschließlich lesend. Der Patch wird auf Basis des rekonstruierten Archivs zur menschlichen Prüfung und GPG-Signierung übergeben. Weder ein GitHub-Push noch ein API-Aufruf, eine Worker-Freischaltung oder Änderungen am Zielserver wurden durchgeführt.

## 02 | Komponenten und Vertrauensgrenzen

Der Domain Layer und die Linux-Infrastruktur bleiben unverändert. ModelProvider ist ein bestehender Application-Port. Die technische Integration sitzt unter adapters/outbound/model und importiert den Kern, nicht umgekehrt. Der alternative Backend-Vertrag ermöglicht die spätere Anbindung anderer Anbieter ohne Änderung der Use-Cases.

| Modul / Komponente | Verantwortung |
| --- | --- |
| model/contracts.py | Immutable Pricing, ModelProfile, Template, BackendReply; Backend-Protocol; strikter JSON-Parser und lokale Plan-Konstruktion |
| model/openai.py | OpenAIBackend; Responses-Request und Response-Decoder; feste HTTPS-Adresse; opt-in Transport und Key-Quelle |
| model/provider.py | ControlledModelProvider; erneute Freigabe-, Rollen-, Projekt-, Policy-, Budget- und Versandprüfung |
| application/services/planning.py | Bekannte abgelehnte Nutzung getrennt von unbekanntem Verbrauch; erneute Policy nach Modellaufruf |
| application/ports | ModelRequestRepository mit atomarem claim_dispatch; boolescher Pending-Zustand |
| application/dto.py / errors.py | Audit-Ereignisse model_dispatched und model_rejected; RejectedModelReply mit berechnetem Verbrauch |
| adapters/outbound/fakes.py | In-Memory-Transaktion für einmaligen Versand; bestehende FakeModel-Regression unverändert |

Ablauf: authentifizierter Auftraggeber -> SecureGateway -> PlanningService -> UnitOfWork (Freigabe verbrauchen, Budget reservieren, Request-ID beanspruchen) -> ControlledModelProvider (erneut prüfen, Versand beanspruchen, Audit) -> Backend -> Transport. Die Rückgabe wird lokal validiert und kostenmäßig verbucht. Ein weiterer Use-Case muss den Plan ausdrücklich annehmen. Aktionsausführung und Modellaufruf bleiben getrennte Ports.

Es gibt weiterhin keinen produktiven Composition Root. Die bestehenden beiden Bootstrap-Testkompositionen behalten ihre Einschränkungen. Der neue Provider ist in Integrationstests mit strengem SecurityService, MemoryUnitOfWork und simuliertem Transport verdrahtet. Ein alternativer Backend-Test beweist den Vertrag, nicht einen realen alternativen Anbieter.

## 03 | Strukturierte Aktionsvorschläge

Der Administrator registriert einen unveränderlichen ModelProfile pro Projekt, Policy-Version und Request-Profil. Der Katalog enthält höchstens 64 bereits typisierte Aktionsvorlagen. Jede Vorlage wird vor Übertragung gegen die aktuelle projektspezifische Policy geprüft. Git-Push und verschachtelte Modellaufrufe sind nicht als Vorlage erlaubt. Änderungen an Katalog, Modell, Egress oder Tarifen erfordern eine neue administrativ freigegebene Policy-Version.

Das Modell erhält ausschließlich den explizit freigegebenen UTF-8-Kontext sowie vorab freigegebene Katalogmetadaten (Index, Typ, relativer Pfad oder Profilname). Projekt-/Akteur-UUIDs, Dateidigest, Patch-Digest, lokale absolute Pfade und Befehlsargumente werden nicht automatisch hinzugefügt. Ein Administrator muss auch Katalogmetadaten auf sensible Inhalte prüfen. Keine automatische Projektdatei-, Log- oder Memory-Sammlung.

```json
{"actions":[
  {"template":0,"depends_on":[]},
  {"template":1,"depends_on":[0]}
]}
```

Das API-Schema verlangt exakt ein actions-Array und die Felder template und depends_on. Die lokale Validierung ist strenger: keine unbekannten Felder, doppelten JSON-Schlüssel, nicht-endlichen Zahlen, booleschen Indizes, unbekannten Vorlagen, Vorwärts-/Selbstreferenzen oder doppelten Abhängigkeiten. Maximale Antwortgröße: 1 MiB. Standardmäßig höchstens 32 Aktionen; konfigurierbar bis 256.

Identitäten, Projektbezug, Planrevision, Payload und Digest entstehen lokal aus registrierten Vorlagen und injiziertem ID-Generator. Die Plan-DAG wird zusätzlich im Domain Model geprüft. Bereits bekannte Action-IDs aus der vorherigen Planrevision werden abgewiesen. Das Modell hat keinen freien Shell-, Dateipfad-, Patch- oder Berechtigungsparameter. APPLY_PATCH kann nur auf vorregistrierten Digests basieren, der echte Patch-Adapter fehlt noch. Die Fähigkeit, autonom beliebigen Quellcode zu schreiben, ist noch nicht umgesetzt.

## 04 | Autorisierung, Egress und Replay

| Kontrolle | Umsetzung |
| --- | --- |
| Kontextbindung | SHA-256 der exakten Bytes entspricht dem separat genehmigten MODEL_CONTEXT-Request; maximal 64 KiB, UTF-8, Secret-Filter |
| Identität und Policy | Strikter SecurityService, Projekt-/Actor-Bindung, aktuelle Version, Operator + Approver, REVIEW-Pflicht |
| Freigabe | Verbraucht, nicht widerrufen, noch gültig; Bindung an Action-ID, Digest, Projekt, Actor und Policy-Version |
| Budget | Bereits reservierter Betrag, keine frühere Unsicherheit, verifizierter Authorization-Digest |
| Versand | Atomarer claim_dispatch in der UnitOfWork plus Audit model_dispatched vor Transport; zweiter Versand verweigert, auch bei zweiter Provider-Instanz mit derselben UoW |
| Datenfilter | Kontext und Katalogziele heuristisch auf verdächtige Secrets prüfen; keine automatische Datenfreigabe durch das Modell |
| Rückgabe | Modellvorschlag bleibt Dateninhalt; lokale Schema-/DAG-Prüfung, aktuelle Policy nach Transport, getrennte Planannahme |

Die Freigabe bindet die Kontextbytes und Policy-Version; Katalog und Anbieterparameter sind separat administrativ freizugebende Konfiguration dieser Version. Sie sind nicht Teil des Kontext-Digests. Ein tatsächlicher Konfigurationswechsel muss eine neue Policy-Version erzwingen; dieser Betriebsprozess ist noch nicht automatisiert. Bei mehreren UoW-Instanzen oder Neustart fehlt eine persistente Versandgarantie. Kein genau-einmal-Versprechen für externe API-Aufrufe.

Prompt Injection: Anweisungen in Projekttexten werden als untrusted data markiert. Weder Prompt noch Modelloutput gewähren Autorität. Strikte Templates, Parser und die nachgelagerte Policy verhindern freie Befehle; sie garantieren jedoch nicht, dass ein semantisch zulässiger Vorschlag fachlich sinnvoll ist. Menschliche Prüfung bleibt erforderlich. Secret-Filter sind keine vollständige DLP-Lösung.

## 05 | OpenAI Responses API und Transport

| Parameter | Implementierter Vertrag |
| --- | --- |
| Ziel | Ausschließlich api.openai.com:443, POST /v1/responses |
| TLS | Python ssl.create_default_context; Zertifikats- und Hostname-Prüfung; System-Truststore |
| Request | JSON, instructions getrennt von project_context; text.format json_schema, strict=true |
| Tools / Speicherung | tools=[], tool_choice=none, store=false; keine Conversation-ID, keine Dateiuploads |
| Modell / Tarif | Administrativ gepinnt; exakter Modellname und service_tier=default in Antwort erforderlich |
| Limits | max_output_tokens, truncation=disabled; 1 MiB Request-/Response-Grenze; Timeout 1–120 s |
| Netzverhalten | Kein Proxy aus Umgebungsvariablen, keine Redirects, keine automatischen Retries |
| Geheimnisse | SOFIA_OPENAI_API_KEY nur bei explizit aktiviertem Live-Transport; Root verweigert; Key nie in repr oder Request-Body |

Der Transport verwendet ausschließlich die Python-Standardbibliothek (http.client, ssl). Kein SDK-Zwang und keine neue Laufzeitabhängigkeit. enabled=false ist Standard. Bei einem Fehler wird weder der Response-Body noch ein Header, Key oder roher Exception-Text weitergereicht. Die Antwort muss gültige Usage-Zahlen für Input, Output und Total enthalten. Refusal, incomplete, unzulässige Tool-Ausgaben oder unbrauchbare Inhalte werden nicht in einen Plan umgewandelt.

Der Socket-Timeout ist kein harter Gesamt-Wallclock-Timeout, insbesondere bei DNS und schrittweisen Antworten. Ein späterer separater Broker muss einen absoluten Deadline- und Egress-Vertrag durchsetzen. store=false ist keine Zusicherung einer generellen Zero-Data-Retention-Policy des Anbieters. Kein Live-API-Test; tatsächliche Modell-/Schema-Kompatibilität, TLS und Abrechnung mit einem echten Konto bleiben offen.

## 06 | Token, Budget und Fehlerbehandlung

Budget-Einheit bleibt Mikro-US-Dollar als Ganzzahl. Pricing verwendet administrativ bestätigte volle Input- und Output-Tarife in Mikro-US-Dollar je eine Million Tokens. Kein fest verdrahteter Modellpreis, keine automatische Tarifaktualisierung und keine Annahme eines vorhandenen API-Guthabens. Die Tests verwenden ausschließlich synthetische Tarife.

```text
cost = ceil((input_tokens * input_rate
           + output_tokens * output_rate) / 1_000_000)
reserve = cost(max_input_tokens, max_output_tokens)
```

Vor Versand muss mindestens die konservative Reservierung verfügbar sein. Der konfigurierte max_input_tokens-Wert muss die tatsächliche obere Input-Grenze des gepinnten Modells einschließlich Prompt-Overhead abdecken. Er ist in v0.7.0 keine vom API-Request erzwungene Input-Obergrenze. max_output_tokens wird zusätzlich an die API übergeben. Gemeldeter Verbrauch oberhalb der Konfiguration oder Reservierung verwirft den Vorschlag, verbucht aber den berechneten Verbrauch. Caching-Rabatte werden bewusst nicht abgezogen.

| Ereignis | Reaktion |
| --- | --- |
| Erfolgreiche Antwort und gültiger Plan | Verbrauch abrechnen, Plan als Vorschlag zurückgeben |
| Ablehnung / ungültige Antwort mit verifizierbarer Usage | RejectedModelReply; bekannte Kosten abrechnen, model_rejected protokollieren |
| Timeout, HTTP-Fehler, unbekannte Usage / Modell / Tarif | Modellfehler; Budget uncertain; keine automatische Wiederholung |
| Auditfehler vor Versand | Kein Transport, konservativer Fehlerzustand |
| Abrechnungsfehler nach Transport | Reservierung bleibt bestehen und blockiert weitere Modellaufrufe |
| Policywechsel nach Transport | Verbrauch verbuchen, Vorschlag verwerfen |

Die Rechnung ist eine Schätzung anhand gemeldeter Tokens und konfigurierter Tarife, kein verbindlicher Rechnungsbetrag. Das Limit ist aktuell pro Auftrag und prozesslokal, nicht konto- oder projektweit. Vor produktiver Nutzung sind persistente Ledger, Reconciliation mit Anbieterabrechnung, projektweite Limits, verifizierte Preise und ein externer Kosten-Notstopp nötig. Ein unklarer Zustand ist nicht durch erneuten Versand zu reparieren.

## 07 | Testbericht und Negativprüfungen

| Testsuite | Ergebnis |
| --- | --- |
| v0.3.0 Domain | 56 bestanden |
| v0.4.0 Application | 64 bestanden |
| v0.5.0 Security | 110 bestanden |
| v0.6.0 Linux Standardtests | 84 bestanden |
| v0.7.0 Model Unit | 87 bestanden |
| v0.7.0 Model Integration | 30 bestanden |
| Gesamt | 431 bestanden, 3 Live-VM-Prüfungen übersprungen |

| Negativer Testbereich | Ergebnis |
| --- | --- |
| JSON, Schema, Katalog, Abhängigkeiten, unzulässige Befehlsfelder | Abgewiesen |
| Secret im Kontext, veränderter Kontext, falsche Policy, falsches Profil | Kein Transport |
| Forged Authorization, abgelaufene/widerrufene Freigabe, fehlende Reservierung | Kein Transport |
| Zwei Provider-Instanzen mit gleicher UoW, Replay, Rollback des Versand-Claims | Einmaliger Versand bestätigt |
| Refusal, incomplete, Tool-Ausgabe, Verbrauchsüberschreitung | Abgelehnt und bekannte Usage verbucht |
| Timeout, Redirect, HTTP 429/503, ungültige Usage, übergroße Antwort | Kein automatischer Retry, unklarer Verbrauch blockiert |
| Fehlender/ungültiger Key, Key im Body, Root, Live-Transport deaktiviert | Kein Verbindungsaufbau |
| Audit-/Abrechnungsfehler und Policywechsel | Fail closed / kein unkontrolliertes Fortsetzen |

Gemessene kombinierte Coverage des Model-Packages: contracts.py, openai.py, provider.py und __init__.py je 100 %. Gesamtkern 90 % (2301 Anweisungen, 534 Zweige; 171 nicht erfasste Anweisungen, 66 partielle Zweige). Dies ist kein Beweis aller denkbaren Sicherheitszustände. Testbericht: Testbericht.txt. HTTP-Verbindungen und API-Antworten sind simuliert, die frühere Linux-Suite enthält echte lokale Kernelprüfungen. Kein Testkontakt zu einem echten KI-Provider.

## 08 | Traceability, Gentoo-Abnahme und nächste Phase

| ID | Beitrag von v0.7.0 / offener Nachweis |
| --- | --- |
| FR07 / UC02, UC03, UC07 / FT07 | Modellvorschlag über Provider-Port; lokale und simulierte Vertragsprüfung; echte API und Korrektur-Engine offen |
| FR10 / UC08 / FT10 | Freigabe und erneute Prüfung, Kontextbindung; dauerhafte Speicherung offen |
| FR11 / FT11 / NFR09 | Typisierte Autorisierungs-, Versand-, Kosten- und Ablehnungsereignisse; durable Audit offen |
| FR19 / FT19 | Alternative Backend-Schnittstelle mit synthetischem Anbieter getestet; realer alternativer Anbieter offen |
| NFR01, NFR02, NFR03 | Root-Verbot im Transport, Rollenprüfung, TLS-Konfiguration; echte Dienstidentität/TLS-Abnahme offen |
| NFR06, NFR07, NFR10 | Injizierbare Provider, keine neue Laufzeitabhängigkeit, nach innen gerichtete Imports |
| NFR08, NFR13, NFR14 | Versandclaim, konservative Reserve, Limits, kein Retry; Neustart, reale Ressourcen und Rechnungsabgleich offen |
| NFR12, NFR15 / SEC05, SEC15 | Kontext-/Secret-Filter, kein automatischer Upload, Offline-Tests; Datenfreigabe und Live-Egress-Abnahme offen |

Gentoo-Abnahme: Patch auf den exakten Ausgangscommit anwenden, alle sieben PDF-Prüfsummen prüfen und python -m pytest -q ausführen. Erwartet: 431 passed, 3 skipped. Keine API-Schlüssel für die Tests nötig. Preflight execution_enabled bleibt false. Live-VM-Tests nicht auf dem Gameserver aktivieren. Signierten Entwicklungscommit erst nach erfolgreicher lokaler Prüfung erstellen.

Nächster Meilenstein v0.8.0 – Persistent Memory: SQLite, Migrationen, atomare Request-/Dispatch-Claims, Revisionskontrolle, Lease/Fencing, Budget-Ledger und Reconciliation, auditierbare Projektgedächtnis-Metadaten, Recovery und Backup/Restore. Vor produktivem Betrieb weiterhin authentifiziertes Worker-IPC, echte Isolation, sichere Schreibadapter und Live-Provider-Abnahme erforderlich.

## 09 | Referenzen und Freigabegrenzen

| Referenz | Verwendung |
| --- | --- |
| SA-SRS-001 v0.1.0 | Anforderungen und Abnahmeplanung |
| SA-SAD-002 v0.2.0 | Schichten, Ports, Model Gateway, Budget und Recovery |
| SA-DOM-003 / SA-APP-004 | Domain- und Application-Verträge |
| SA-SEC-005 / SA-LNX-006 | Strikte Policy und bisherige Linux-Isolation |
| OpenAI Structured Outputs | developers.openai.com/api/docs/guides/structured-outputs?api-mode=responses |
| OpenAI Responses API | developers.openai.com/api/reference/resources/responses/methods/create |
| OpenAI Token Counting | developers.openai.com/api/docs/guides/token-counting |

Die offiziellen API-Dokumentationen wurden am 13.12.2026 für Request-Schema, Output-Limit und Usage-Vertrag konsultiert. Sie ersetzen keinen realen Provider-Vertragstest. Die Standardbibliothek wurde bewusst statt eines SDKs gewählt, um die Laufzeitabhängigkeiten klein zu halten und automatische Retries und Zieladressen explizit zu kontrollieren.

Freigabeumfang: neuer Provider-Quellcode, simulierte Tests, versionierte PDF mit SHA-256, Quellcodearchiv und Git-Patch. Nicht umfasst: produktive Authentifizierung, tatsächliche KI- oder Worker-Ausführung, tatsächliche API-Kosten, echte alternative Anbieter, vollständige DLP, sichere Host-Schreiboperationen, projektweite Kostenkontrolle und persistente Abrechnung. Python 3.11 und 3.14.11 wurden in der lokalen Entwicklungsumgebung nicht separat ausgeführt.

**Gate:** Codefreigabe erlaubt den nächsten Entwicklungsmeilenstein, nicht den produktiven Betrieb. Die bisherige ausdrückliche Worker-Sperre bleibt bestehen. Ein echter API-Aufruf soll erst nach expliziter separater Freigabe, persistenter Autorisierung und Budgetierung mit minimalen synthetischen Testdaten erfolgen.
