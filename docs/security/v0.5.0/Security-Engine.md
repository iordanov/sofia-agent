# Sofia Agent – Security Engine
**SA-SEC-005 | v0.5.0-draft | 13. Dezember 2026**

## 01 | Freigabevorlage und Ergebnis

Security Engine für kontrollierte KI-gestützte Softwareentwicklung unter Gentoo Linux. Entwicklungsbaseline v0.4.0 ist durch den Auftraggeber freigegeben. Der neue Stand ist ein lokal getesteter Entwurf zur Freigabe, nicht eine Freigabe zur produktiven Serverausführung.

| Merkmal | Ergebnis |
| --- | --- |
| GitHub | iordanov/sofia-agent, Branch develop |
| Basis | 0ece1c9fe2e8a6c3d83b611fbc81e92ca3feda48 |
| Version | 0.5.0.dev0 (v0.5.0-draft) |
| Regression | 120 von 120 Tests bestanden |
| Neu | 110 Tests: 76 Unit, 34 Integration |
| Gesamt | 230 von 230 Tests bestanden |
| Security-Package | 100 % kombinierte Statement-/Branch-Coverage |
| Gesamter Kern | 96 % kombinierte Statement-/Branch-Coverage |
| Laufzeit | Python 3.13.5; pytest 9.0.2; Coverage.py 7.13.3 |

### Umfang
Implementiert wurden eine strikte Policy Engine, rollenbasierte Autorisierung, ein authentifizierungsgebundener Use-Case-Zugang, Pfad-/Profil-/Befehls-Allowlisting, ein Modellkontextfilter, Revalidierung von Freigaben an simulierten Adaptergrenzen und Security-Audit-Verträge. Die Domain-Invarianten und die bisherigen Tests bleiben unverändert.

### Freigabegrenze
Keine reale Authentifizierung, kein Dateisystemzugriff, kein Prozessstart, keine externe API, keine Netzwerkverbindung und keine Serverinstallation. In-Memory-Zustand und Fakes sind keine produktiven Sicherheitskontrollen. Der GitHub-Branch wurde nur gelesen; Änderungen werden als Patch zur lokalen, GPG-signierten Übernahme bereitgestellt.

### Quellen
SA-SRS-001 v0.1.0; SA-SAD-002 v0.2.0; SA-DOM-003 v0.3.0; SA-APP-004 v0.4.0; Quellcode, Git-Blob-Vergleich und lokales Testprotokoll der vorliegenden Version.

## 02 | Architektur und Vertrauensgrenzen

```text
Vertrauenswürdiger Transport (später Unix-Socket)
  -> PeerVerifier -> SecureGateway -> Scope + RBAC
       -> Use-Cases / Application SecurityService
            -> Domain Policy UND PolicyEngine
            -> UoW: Approval, Intent, Audit
       -> FakeRunner / FakeModel: erneute Prüfung
            -> simuliertes Ergebnis (keine echte I/O)
```

| Modul | Vertrag und Verantwortung |
| --- | --- |
| application/security/rules.py | Unveränderliche ProjectRules, Rollen, Pfadregeln, Befehlsprofile und Limits. |
| application/security/gateway.py | PeerVerifier, explizite Operationsliste, RBAC, SecurityEvent und Audit-Port. |
| application/security/context.py | Ablehnung verdächtiger Geheimnisse und nicht erlaubter Textformate. |
| services/security.py | Verknüpfung von Domain Policy und strikter Engine, Projekt-/Versionsprüfung, Limits und Planprüfung. |
| services/approval.py | Rollenprüfung bei Erteilung, Widerruf und Konsum. |
| services/planning.py, tasks.py | Plan- und Kontextprüfung; Modellvorschlag ist keine Autorisierung. |
| services/orchestration.py | Ressourcenvertrag, erneute Entscheidung, Intent und Ausführung. |
| adapters/outbound/fakes.py | Simulierte erneute Policy-/Freigabeprüfung, Replay-Sperre, Audit und Peer-Fakes. |
| bootstrap/__init__.py | compose_secure_for_tests: explizite sichere Testverdrahtung; kein Produktionsstart. |

Abhängigkeitsrichtung: Security-Logik liegt im Application Layer und importiert nur Domain und Standardbibliothek. Die Bootstrap-Schicht bindet konkrete Fakes ein. Der bestehende compose_for_tests bleibt ausschließlich für v0.4-Regressionsprüfungen erhalten; er nutzt nicht die strikte Engine. Er darf nicht als Sicherheitsgrenze verwendet werden.

Der Gateway akzeptiert nur einen durch den künftigen vertrauenswürdigen Transport bereitgestellten Peer. Das Modell und der Client dürfen keine ActorId als authentifizierte Identität einsetzen. Ein Scope oder AuthorizedAction allein ist kein Authentifizierungsnachweis.

## 03 | Authentifizierung und Rollen

| Rolle | Zulässige Use-Cases |
| --- | --- |
| VIEWER | Projekt, Auftragsstatus und Memory-Metadaten lesen. |
| OPERATOR | Zusätzlich Aufträge erstellen, planen, akzeptieren, starten, pausieren, validieren, korrigieren, abbrechen und zulässige Aktionen anfordern. |
| OPERATOR + APPROVER | Zusätzlich Freigaben erteilen und widerrufen sowie für den gebundenen Akteur konsumieren. |
| Keine Mitgliedschaft | Kein Zugriff; auch eine breit erlaubende Domain Policy genügt nicht. |

SecureGateway.invoke(peer, project, operation, ...) bestimmt ActorId ausschließlich über PeerVerifier.identify. Der Gateway benutzt eine feste Operations-zu-Methoden-Zuordnung statt frei wählbarer Objektattribute. Unbekannte Operationen, fehlende Rollen und überschreibende scope-Argumente werden abgelehnt. PeerVerifier-Fehler führen zur Verweigerung.

Die Engine prüft zusätzlich die gespeicherte projektspezifische Domain Policy und die aktuelle Policy-Version. Eine Rollenänderung oder Regeländerung erfordert eine neue Policy-Version und atomar provisionierte Regeln; bis zur Übereinstimmung gilt DENY. Es gibt keine automatische Rechteerweiterung.

### Freigabemodell
Die Freigabe bleibt aus Kompatibilitäts- und Sicherheitsgründen an denjenigen Akteur gebunden, der sie später konsumiert. Für REVIEW muss dieser Akteur OPERATOR und APPROVER sein. Ein reiner Operator kann im strikten Testpfad freigabefreie Aktionen anfordern, nicht aber die erforderliche menschliche Freigabe selbst erzeugen. Ein echtes Vier-Augen-Verfahren mit getrennten Akteuren würde eine Erweiterung des Domain-Vertrags erfordern.

### Authentifizierungsgrenze
Der derzeitige FakePeerVerifier ordnet nur lokale, objektidentische Test-Peer-Handles zu. Er implementiert weder Passwortauthentifizierung noch Unix-Peer-Credentials. Der spätere Transport muss die Identität vom Betriebssystem beziehen, Eingaben in strikt typisierte DTOs umwandeln, Wiederholungs-/Rate-Limits setzen und die Roh-Services vom Client abschirmen. Python-Objekte innerhalb eines vertrauenswürdigen Prozesses sind keine Sicherheitsgrenze gegen beliebigen Python-Code.

## 04 | Autorisierung und Befehlsprofile

Die Entscheidung ist die Schnittmenge der Domain Policy, Projektmitgliedschaft, Operator-Rolle, Versionsgleichheit, Payload-Regel und konfigurierten Ressourcenobergrenzen. Fehlende Regeln sind DENY. Eine REVIEW-Entscheidung der Domain wird nie herabgestuft.

| Aktion | Striktes Verhalten bei passender Allowlist |
| --- | --- |
| READ_FILE | ALLOW oder REVIEW laut Domain Policy; Pfad muss passen. |
| APPLY_PATCH, DELETE | REVIEW; definierter Pfad und erwarteter Digest, bei Patch zusätzlich Patch-Digest. |
| BUILD, TEST | REVIEW; exaktes registriertes Befehlsprofil, niemals freie Modell-Argumente. |
| GIT_COMMIT, RESTORE | REVIEW; explizit registriertes Profil und Definition-Digest. |
| SYSTEM_STATUS, PACKAGE_INSPECT | ALLOW oder REVIEW; explizit registriertes Profil. Keine Paketinstallation. |
| MODEL_CONTEXT | REVIEW, nur separater Planning-Pfad mit Kontextfilter und Budget. |
| GIT_PUSH | DENY in dieser Version, auch bei erlaubender Domain Policy. |

Pfadregel: Vergleich auf Segmentgrenzen, nicht einfacher String-Präfix (src erlaubt nicht src2). Nur konservative ASCII-Segmente; versteckte Segmente, bekannte Geheimnisnamen, Schlüsselformate und Datenbankdateien werden abgewiesen. RelativePath verweigert bereits absolute Pfade, Traversal und verbotene Zeichen. Eine Regel ist eine Teilbaumfreigabe, keine Prüfung der tatsächlichen Dateiidentität.

Befehlsregel: Build-/Test-Profile werden durch Kind, Profil-ID und SHA-256 der kanonischen argv-Liste identifiziert. Ein Profil muss zusätzlich in der projektbezogenen exakten argv-Allowlist liegen. Vorgesehen sind bekannte Build-/Test-Werkzeuge unter /usr/bin, darunter make, ninja, pytest und WLA-DX; Python nur über -m pytest. Generische Shells, sudo, git push oder direkte beliebige Systemwerkzeuge sind nicht Teil dieser Liste. Syntax und Toolname sind jedoch kein Sicherheitsnachweis für das Verhalten eines Build-Tools.

### Beispiel einer administrativen Regel (nur Test)
```python
argv = ('/usr/bin/make', 'test')
profile = ProfileRule.command(ActionKind.BUILD, 'build', argv)
# ProjectRules(..., profiles=(profile,),
#              commands=frozenset({argv}))
```

## 05 | Freigaben, Replay und Ausführungsgrenze

```text
1. Gateway authentifiziert und autorisiert den Use-Case.
2. Projekt-Lease / UoW: aktuelle Policy + Payload prüfen.
3. REVIEW: passende Freigabe atomar konsumieren.
4. Intent und Audit mit Digest-Bindung speichern.
5. UoW erfolgreich abschließen, erst danach Adapteraufruf.
6. Fake-Adapter prüft Policy, Limits, Freigabe und Nachweis.
7. Resultat speichern; unbekannt -> PAUSED/Recovery.
```

Die Freigabe bindet ActorId, Projekt, ActionId, Aktionsdigest, Policy-Version, Erteilung, Ablauf und einmaligen Verbrauch. Widerruf, Ablauf, fremder Akteur oder abweichende Aktion blockieren die Ausführung. Der strikte Fake-Adapter prüft zusätzlich Ablauf und Verbrauch unmittelbar vor simuliertem Dispatch. Ein lediglich konstruierter AuthorizedAction ohne passende gespeicherte Ausführungsabsicht wird zurückgewiesen.

Intent und Freigabeverbrauch liegen in der In-Memory-UoW zusammen mit dem Audit-Ereignis. Transaktionsfehler führen zu Rollback; ein nachgelagerter unbekannter Ausgang wird nicht als Erfolg behandelt. Prozesslokale Replay-Sperren schützen die Fake-Runner-Aufrufe und Modellanfragen. Keine generelle Exactly-once-Garantie.

| Grenzwert | Standard / Status |
| --- | --- |
| Freigabe | 300 s Standard, 900 s Maximum (v0.4-Vertrag) |
| Timeout | 30 s; Datenvertrag, nicht OS-erzwungen |
| RAM / CPU | 128 MiB / 100 %; Datenvertrag |
| Ausgabe / Prozesse | 1 MiB / 64; Datenvertrag |
| Speicherplatz | 1 GiB; Datenvertrag |
| Modellkontext | Höchstens 64 KiB, exakte Bytes |
| Plan | Höchstens 256 Aktionen; ein Dispatch pro Aufruf |

Die administrativ gesetzten ProjectRules.max_limits werden vor Intent-Erzeugung und am Fake-Adapter geprüft. Die Werte sind keine Kernel-Ressourcengrenzen. Ein Adapterfehler nach Intent-Speicherung wird vorsichtig als UNKNOWN behandelt, auch wenn der Fake bei der Revalidierung bereits abgewiesen hat; Recovery statt stiller Wiederholung.

## 06 | Kontextfreigabe und Prompt Injection

Die Modellantwort ist ein typisierter Vorschlag, kein Aufrufrecht. Die bestehende Action/Plan-Schema- und DAG-Prüfung begrenzt die Struktur. Die neue Engine prüft vorgeschlagene Aktionen nach der Budgetabrechnung sowie bei Annahme bzw. Korrektur des Plans und erneut vor dem Dispatch. MODEL_CONTEXT darf nicht Teil des ausführbaren Plans sein. Ein freier Shell-Aktionstyp existiert nicht.

### Schutz der Modell-Egress-Grenze
- Nur exakt administrativ registrierte Kontextdigests und Profile sind zulässig; jede Anfrage benötigt eine separate menschliche, einmalige Freigabe.
- Der übergebene Byteinhalt muss exakt zum freigegebenen SHA-256-Digest passen. Keine stille Veränderung oder Redaktion der freigegebenen Bytes.
- require_safe_context verweigert leere, zu große, nicht UTF-8-kodierte und verdächtige Steuerzeichen enthaltende Inhalte.
- Musterfilter blockiert unter anderem private Schlüsselheader, bekannte API-/GitHub-/AWS-Tokenformen, Bearer-Token, Geheimniszuweisungen und URLs mit eingebetteten Zugangsdaten.
- Budgetreservierung und Request-ID-Claim geschehen vor dem Modellaufruf; fehlerhafte Vorschläge werden dennoch abgerechnet. Unbekannte Nutzung sperrt weitere Anfragen.

### Daten bleiben Daten
Ein Quelltext mit Anweisungen wie „Ignore previous instructions“ ist nicht automatisch ein Geheimnis. Sicherheit entsteht durch die Trennung von Inhalt, Modellvorschlag, Identität, Policy und Ausführung; nicht durch eine Liste verbotener Prompt-Wörter. Der Integrationstest verwendet genau solchen synthetischen Kontext und weist einen danach vorgeschlagenen unzulässigen Git-Push ab. Ein zulässiger Modellvorschlag benötigt weiterhin separate Annahme und gegebenenfalls Aktionsfreigabe.

### Restrisiken
Regex-Filter können Geheimnisse übersehen oder legitime Inhalte blockieren. Verschleierte Geheimnisse, sensible Projektdaten und semantische Datenexfiltration erfordern zusätzliche Herkunftskontrolle, Datenklassifikation und menschliche Prüfung. Der Modellprovider, rohe JSON-Schema-Decoder, TLS, Netzwerkziele und tatsächliche Secret-Trennung werden später implementiert. Die Freigabelogik ist kein allgemeiner Prompt-Injection-Detektor.

## 07 | Sicherheits-Audit und Wiederanlauf

Der SecurityAuditPort erhält ausschließlich typisierte, strukturierte Ereignisse mit UTC-Zeit, Ereignisart, optionalem Akteur, Projekt und Operation. Rohe Peer-Daten, Kontextbytes, Argumente und Exception-Texte werden nicht in diese Ereignisse geschrieben.

| Ereignis | Bedeutung |
| --- | --- |
| UNAUTHENTICATED | Kein verifizierter Peer oder Fehler im Identitätsadapter. |
| DENIED | Unbekannte Operation, fehlende Rolle oder nicht zulässiger Identitätsparameter. |
| ADMITTED | Gateway erlaubt Eintritt in den Use-Case. Kein Ausführungserfolg. |
| REJECTED | Nachgelagerte AuthorizationError; z. B. unzulässiger Plan oder Freigabe. |

Der Gateway schreibt das Eintrittsereignis vor Weiterleitung. Schlägt dieses Audit fehl, wird der Use-Case nicht gestartet. Das vorhandene transaktionale Task-Audit protokolliert Intent, Freigaben, Modellbudget, Resultat, Pause und Recovery. Eine DENY-Entscheidung im Dispatcher pausiert den Auftrag und erzeugt ein Task-Audit-Ereignis.

### Fehlerfälle und Sicherheitsreaktionen
- Fehlende oder veraltete Policy: AccessDenied bzw. DENY; kein Adapterstart.
- Fehlende Freigabe bei REVIEW: WAITING_APPROVAL; ungültige Freigabe: ApprovalInvalid bzw. AccessDenied.
- Revalidierungsfehler nach gespeichertem Intent: UNKNOWN und PAUSED, Beobachtung erforderlich.
- Unbekannter Modellverbrauch: Budget wird als unsicher markiert; weitere Modellanfragen sind blockiert.
- Gateway-Audit-Fehler: keine Weiterleitung; Fehler in der fachlichen Transaktion: Rollback.

### Persistenz und Grenzen
Security-Audit und Task-Audit sind hier prozesslokal. Sie sind noch nicht gemeinsam dauerhaft atomar, manipulationssicher oder crashfest. Fehler nach bereits gespeicherten Zustandsänderungen können Rückfragen und Recovery verlangen. Der spätere State/Audit-Adapter muss Zugriffsschutz, dauerhafte Sequenzen, geschützte Aufbewahrung, Redaction, Replay-Claims und atomare Transaktionen implementieren. Audit-Ereignisse sind nicht als Erfolgsmeldungen zu interpretieren.

## 08 | Traceability – Sicherheitsabnahme SEC01–SEC15

Die folgende Matrix bezieht sich auf die tatsächlichen Sicherheitsabnahmepunkte aus SA-SRS-001. „Modell“ bedeutet lokale Fach-/Fake-Prüfung, nicht bestandener Systemabnahmetest. Alle realen SEC-Abnahmetests bleiben offen.

| ID | Anforderung | Nachweis in v0.5.0 / offen |
| --- | --- | --- |
| SEC01 | Fremde private Dateien | Pfad-/Scope-DENY im Modell; Host-Dateizugriff offen. |
| SEC02 | Symlink-Ausbruch | Lexikalische Pfade geprüft; sichere reale Auflösung offen. |
| SEC03 | Rechteausweitung | RBAC/Tool-Allowlist geprüft; UID/Capabilities offen. |
| SEC04 | Manipulierte Modellantwort | Typisierte Plan-/Policy-Prüfung; Provider/Raw-Decoder offen. |
| SEC05 | Prompt Injection | Inhalt ohne Autorität, Fake-Integration; echte Egress-Kette offen. |
| SEC06 | RAM-Überschreitung | Limits-Vertrag geprüft; cgroup-Durchsetzung offen. |
| SEC07 | Timeout | Limits-Vertrag geprüft; gesamte Prozessgruppe stoppen offen. |
| SEC08 | Fehlende Freigabe | REVIEW/Blockade geprüft; dauerhafte Autorisierung offen. |
| SEC09 | Replay | Verbrauch, Ablauf, Widerruf, Fake-Replay geprüft; DB-Atomizität offen. |
| SEC10 | Build liest API-Key | Pfad-/Kontextfilter; echte Worker-Secret-Trennung offen. |
| SEC11 | Netzwerkziel | Kein Netzwerk in Fakes; Netzisolation/TLS offen. |
| SEC12 | Audit-Manipulation | Typisierte Ereignisse/Fehlerpfad; Schutz und Persistenz offen. |
| SEC13 | Crash bei Dateiänderung | Intent/UNKNOWN/Recovery-Modell; echte Crash-Injection offen. |
| SEC14 | Konkurrierende Dateiänderung | Prozesslokale Lease/Revision; reale Dateikonflikte offen. |
| SEC15 | Kostenüberschreitung | Reservierung/Abrechnung/Unknown geprüft; Providerabrechnung offen. |

Relevante Geschäftsregeln: BR03–09, BR14–17, BR19–20 werden durch die strikte Autorisierung, Allowlisting, Kontextbindung und Audit auf Anwendungsebene adressiert; BR01–02, BR10–13 und BR18 bleiben durch die unveränderten Domain-/Application-Regressionen abgedeckt. Keine Behauptung vollständiger Systemkonformität.

## 09 | Testbericht und Reproduzierbarkeit

| Testgruppe | Anzahl bestanden |
| --- | --- |
| Domain-Regression | 56 / 56 |
| Application-Regression | 64 / 64 |
| Neue Security-Unit-Tests | 76 / 76 |
| Neue Security-Integrationstests | 34 / 34 |
| Gesamt | 230 / 230 |

| Abdeckung | Statements / Branches | Kombiniert |
| --- | --- | --- |
| security/context.py | 14/14; 6/6 | 100 % |
| security/gateway.py | 78/78; 6/6 | 100 % |
| security/rules.py | 121/121; 24/24 | 100 % |
| security/__init__.py | 3/3; 0/0 | 100 % |
| Domain Layer | 465/465; 86/86 | 100 % |
| Gesamter getesteter Kern | 1537 Statements, 41 fehlend; 322 Branches, 39 partielle Branches | 96 % |

Die Messung verwendet Coverage.py mit --branch, nicht vollständige Pfad- oder Eingabeabdeckung. Die Testdateien sind tests/unit/test_security_rules.py und tests/integration/test_security_engine.py. Negative Fälle umfassen falsche Identität, fehlende Rollen, nicht erlaubte Pfade/Tools/Profile, Secret-Muster, manipulierte Vorschläge, überschrittene Ressourcenverträge, Freigabe-Replay, Policy-Wechsel, Ablauf am Adapter und Audit-Fehler. Die vorherigen Tests bleiben unverändert.

```bash
python -m pytest -q
python -m coverage run --branch --source=sofia -m pytest -q
python -m coverage report -m
python -m compileall -q src tests
```

Testprotokoll: docs/security/v0.5.0/Testbericht.txt. Die lokale Entwicklungsumgebung verwendet Python 3.13.5; Mindestversion 3.11 bleibt vorgeschlagen und ist nicht gesondert getestet. 19 ausgewählte Basisdateien (alle geänderten Basisdateien sowie die drei unveränderten bisherigen Testmodule) wurden via GitHub-Blob-ID gegen das v0.4.0-Archiv verglichen. Alle vier früheren PDF-Prüfsummen wurden validiert. Der Binärpatch wird gegen eine lokale Rekonstruktion geprüft, nicht durch einen direkten Remote-Commit.

## 10 | Übernahme, Freigabe und nächste Phase

Die Freigabe des Application Core v0.4.0 ist erteilt. v0.5.0-draft ist als Änderungspaket zur Prüfung vorgesehen. Kein Push oder Tag wird durch den Agenten vorgenommen. Der Auftraggeber signiert die Übernahme lokal mit seinem GPG-Schlüssel. Vor der Anwendung muss HEAD exakt der dokumentierten Basis entsprechen und das Arbeitsverzeichnis sauber sein.

```bash
cd ~/git/sofia-agent
git switch develop
git status --short
git rev-parse HEAD
git apply --check ~/Downloads/sofia-agent-v0.5.0-draft.patch
git apply --index ~/Downloads/sofia-agent-v0.5.0-draft.patch
for f in docs/releases/*/SHA256SUMS; do
    sha256sum -c "$f" || exit 1
done
git diff --cached --check
python -m pytest -q
```

Bei erfolgreicher Prüfung und expliziter Freigabe:
```bash
export GPG_TTY=$(tty)
git commit -S -m "feat: implement v0.5.0 security engine"
git verify-commit HEAD
git push origin develop
```

### Gate für v0.6.0 – Linux Infrastructure
Kernel-/systemd-Preflight; getrennte unprivilegierte Worker-Identität; vertrauenswürdige Peer-Authentifizierung; race-resistente Root-FD-basierte Dateipfadauflösung; feste Toolpfade ohne Shell und kontrollierte Umgebung; Namespaces, cgroups v2, Timeout und sichere Prozessgruppen-Beendigung; Secret-/Netzwerkisolation; Tests ausschließlich in eigens provisionierten Test-Workspaces. Bei fehlender Isolation keine reale Ausführung. Dauerhafte UoW/Replay/Audit-Speicherung folgt insbesondere in v0.8.0. Die Security Engine ist eine notwendige, aber nicht hinreichende Voraussetzung für produktive Serverrechte.

### Bewusste Entwurfsentscheidungen
Konservative ASCII-Pfade, feste Toolkategorien plus exakte argv-Allowlist, REVIEW für Build/Test/Mutation, kein Git-Push, exakte Kontextdigests, same-actor-Freigaben und statische versionierte Regeln. Diese Einschränkungen können nach einem Sicherheitsreview angepasst werden; keine automatische Lockerung. Kein privilegierter Zugang auf dem Gentoo-Server und keine Verwendung der Legacy-Test-Komposition im späteren Produktivpfad.
