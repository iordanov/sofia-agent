# Sicherheit

- Repository zunächst privat halten; keine Geheimnisse einchecken.
- API-Schlüssel, SSH-Schlüssel und lokale Konfiguration außerhalb der Versionsverwaltung speichern.
- Agent ohne Root-Rechte; Build- und Testprozesse getrennt isolieren.
- KI-Ausgaben gelten als Vorschläge, nicht als Berechtigungen. Standardmäßig verweigern; sensible Aktionen nur mit expliziter Freigabe.
- Keine unkontrollierten Netzwerkzugriffe aus Build- und Testprozessen.
- Sicherheitslücken zunächst vertraulich an den Repository-Inhaber melden.

v0.5.0-draft implementiert eine strikte fachliche Security Engine für die simulierte Testumgebung. Die Legacy-Komposition `compose_for_tests` bleibt ausschließlich für Regressionstests; sie ist keine Sicherheitsgrenze. Nur `compose_secure_for_tests` verdrahtet die neuen Regeln, und auch diese Komposition darf nicht produktiv eingesetzt werden.

Die Authentifizierung realer Peers, sichere Pfadauflösung, Kernel-Isolation, Ressourcendurchsetzung, dauerhafte atomare Replay-/Audit-Speicherung und Netzwerk-/Secret-Trennung stehen aus. Keine Befehle auf einem realen Host freigeben, bevor diese Kontrollen technisch durchgesetzt und negativ getestet wurden.

Details, Risiken und Abnahmematrix: [Security Engine v0.5.0](docs/security/v0.5.0/Security-Engine.md).

## v0.6.0-draft

Linux-Primitiven sind implementiert und lokal negativ getestet. Der experimentelle Worker hat keine produktive Komposition, keine persistente Replay-Sperre, kein authentifiziertes Worker-IPC und keine echte Sandbox-Abnahme. Kein produktiver Einsatz; Live-Prüfungen nur in einer vorab provisionierten Wegwerf-VM. Dateisystemänderungen am Host und Git-Push bleiben gesperrt. Details: [Linux Infrastructure](docs/linux/v0.6.0/Linux-Infrastructure.md).

## v0.7.0-draft

KI-Vorschläge besitzen keine Ausführungsberechtigung. Der Provider prüft projektbezogene Policy, freigegebenen Kontext-Digest, verbrauchte und gültige Freigabe, Budgetreservierung und einmalige Versandfreigabe erneut. Ausschließlich registrierte Aktionsvorlagen sind auswählbar. Kein automatischer Retry bei unklarem Verbrauch; keine Tools im API-Request. Die API-Verbindung ist standardmäßig deaktiviert und für Root gesperrt. Kein echter API-Aufruf in Tests.

`SOFIA_OPENAI_API_KEY` gehört ausschließlich in die geschützte Dienstumgebung, niemals in Git, Kontext oder Worker. Der Secret-Filter ist heuristisch; menschliche Datenfreigabe bleibt zwingend. Keine produktive API- oder Worker-Freigabe, bis dauerhafte Speicher-/Replay-Kontrollen, Dienstidentität, Egress-Konfiguration und Live-Abnahme vorliegen. Details: [KI-Integration](docs/model/v0.7.0/KI-Integration.md).

## v0.8.0-draft

SQLite-Zustand und Sperrdateien liegen ausschließlich in einem administrativ vorbereiteten lokalen Verzeichnis (0700, Eigentümer Dienst-UID; Datenbank 0600). Keine fremden Prozesse unter derselben UID, keine Worker-Mounts auf den Zustand, kein NFS und keine wechselnden oder ungeschützten Elternverzeichnisse. Die Datenbank ist nicht verschlüsselt; Audit ist nicht manipulationssicher gegen den Datenbank-Eigentümer oder Root. Projektwissen enthält Metadaten und optional geprüften Text, niemals bewusst Secrets. Der Filter ist heuristisch.

Freigabeverbrauch, Intent und Audit werden atomar gespeichert; Versand und Beobachtungen sind dauerhaft gebunden. Unklare Ausführung und Kosten werden nicht als Erfolg behandelt. Backups sind in Datenbank und Verzeichnis quarantänisiert; Restore erzeugt eine reine Inspektionskopie, niemals eine aktive ältere Autorisierungshistorie. Kein manueller Replay-Reset. Externes Fencing, produktiver Recovery-Betrieb, Authentifizierung des Workers und Live-Isolation sind offen. Keine produktive API-/Worker-Ausführung. Details: [Persistent Memory](docs/persistence/v0.8.0/Persistent-Memory.md).

## v0.9.0 – Development Engine (Entwurf)

Virtuelle Workspaces liegen ausschließlich in der privaten SQLite-Datenbank. Initialisierung und Patch-Staging sind vertrauenswürdige lokale Administrationsschnittstellen, nicht Modell- oder Netzwerkoperationen. Jede virtuelle Aktion benötigt die aktuelle Policy, ggf. konsumierte Freigabe, persistierten Intent, Projekt-Fence sowie einen unveränderlichen Pin auf Akteur, Policy-Version, Aktionsdigest, Snapshot und Revision. Restore prüft zusätzlich sämtliche betroffenen Pfade. Dispatch, virtuelle Änderung, Bericht und Beobachtung sind atomar. Build/Test/Git-Commit bleiben SKIP; ein OfflineValidator gibt keine produktive Abnahme frei. Keine Shell, keine Git- oder Worker-Ausführung, kein Host-Import/Export. Pins ergänzen die Freigabe, sind aber noch nicht Bestandteil des fachlichen Approval-Digests für alle Profilaktionen. SQLite-Datenbankeigentümer, vertrauenswürdige Elternverzeichnisse und lokale Sperren bleiben Annahmen. Berichte und Snapshots sind nicht verschlüsselt; Quoten sind logische Grenzen und keine garantierten Dateisystem- oder RAM-Quoten. Keine produktive Ausführung bis zur separaten Abnahme.


## v0.10.0 – Systemintegration (Offline-Entwurf)

Der strikte Composition Root verwendet ausschließlich SQLite, VirtualWorkspace, DevelopmentEngine, OfflineValidator und DisabledModel. Konfiguration und Dienstidentität sind vertrauenswürdig; UID-Zuordnung, Rollen, Pfade, Profile und Limits werden beim Initialisieren an die Datenbank gebunden. Keine automatische Übernahme alter Datenbanken oder Änderung der Policy. Freigabe und Dispatch prüfen den unveränderlichen Pin auf aktuelle Revision und Snapshot vor Konsum. Alle produktiven Tool-, API- und Worker-Operationen bleiben gesperrt. Kein Authentifizierungsbypass über JSON. Die getrennte Worker-IPC unterstützt nur Health, verlangt verschiedene Nicht-Root-UIDs und darf keine Ausführungserlaubnis erteilen.

Ein Prozess unter einer zugelassenen UID gilt als derselbe lokale Principal; UID-Delegation über geerbte oder weitergereichte Sockets und kompromittierte Dienst-UIDs liegen außerhalb dieser Garantie. Konfiguration, Code und Vorfahrenverzeichnisse müssen administrativ geschützt sein. Unbekannte Peers und ungültige Frames werden vor dem fachlichen Audit geschlossen. RPC hat keine Exactly-once-Garantie für gesamte Requests, keinen automatischen Retry und keine produktive Ratenbegrenzung. Die DB bleibt unverschlüsselt; Secret-Filter und Provenienz-Digests sind keine vollständige Geheimnis- oder Wahrheitsprüfung. Die statischen systemd-Entwürfe sind nicht installiert; tatsächliche systemd- und Kernel-Isolationsabnahme bleibt offen. Details: [Systemintegration](docs/integration/v0.10.0/Systemintegration.md).

## v0.11.0 – Validierung (Entwurf)

Offline-RPC: Zustandsverändernde Anfragen beanspruchen `(kernel_uid, nonce)` in SQLite v5 vor dem Use-Case. Auch bei abgelehnter Operation oder Antwortverlust bleibt ein bereits gespeicherter Anspruch verbraucht. Keine automatische Wiederholung, keine Löschung oder Wiederverwendung; maximal 4096 Ansprüche je UID. Read-only-Projektionen dürfen erneut abgefragt werden. Die Sperre gilt für neue Claims nach Migration; alte RPC-Nonces aus v0.10.0 sind nicht rekonstruierbar. Ein neuer Nonce ist eine neue Anfrage, kein automatisches Deduplizieren gleicher Nutzdaten. Der Client muss nach unklarem Resultat Zustand/Audit prüfen. Die Grenze kann die Verfügbarkeit für dieselbe UID erschöpfen; ein sicheres Lifecycle- und Ratenlimit-Konzept bleibt offen.

JSON begrenzt auf 128 KiB, 32 Verschachtelungsebenen, 32768 Wertknoten, gültige Unicode-Skalarwerte und signed 64-bit Ganzzahlen; keine Floats, doppelten Schlüssel oder NaN. Socket-Pfade müssen kanonisch und absolut sein, keine Linux-Abstract-Sockets. Kernel-UIDs und persistierte Konfigurationsbindung bleiben die Autoritätsbasis. Die neue statische Importprüfung ist kein vollständiger Sicherheitsbeweis. Live-Sandbox, externes Fencing, echte API, vollständige Audit-Härtung, produktive Recovery und systemd-Abnahme bleiben offen. Siehe [Validierung](docs/validation/v0.11.0/Validierung-Sicherheitsabnahme.md).

## v0.11.1 – Worker-Zulassung (Entwurf)

Der getrennte Worker-Job-Kanal erlaubt ausschließlich `admit_offline`, `inspect_offline` und `revoke_fence_offline`. Identität aus SO_PEERCRED; Agent und Worker unterschiedliche Nicht-Root-UIDs. Ein lokal vertrauenswürdiger Provisionierer muss den exakten gesamten Job-Digest unabhängig freigeben und die kanonischen Eingabebytes verifizieren. Der Digest ist keine menschliche Signatur und kein Beweis der Echtheit des zugrunde liegenden physischen Rootfs. Grants werden nicht über RPC erzeugt. Eine Fence-Anhebung verweigert alte Jobs und erzeugt keine neue Autorisierung; ein alter Fence kann nie erneut registriert werden. Actions und fachliche Freigabe-IDs sind bei Provisionierung dauerhaft einmalig. 64 Projekte und 4096 Grants; kein automatisches Löschen. Epoch, Agent-UID und Worker-UID sind an eine separate private Datenbank gebunden. Keine automatische Neuerstellung oder Wiederherstellung eines älteren Ledgers. Root und Code unter der Worker-UID bleiben vertrauenswürdig; Rollback einer durch Admin manipulierten Datenbank und Rückwärtskorrektur der Uhr sind keine abgedeckten Angreifermodelle.

Zulassung ist niemals ein ExecutionResult. Worker-seitige Fences sind für die Offline-Zulassung maßgeblich; ein nur im Agenten erhöhter Fence ist dem Worker nicht automatisch bekannt. Vor einem realen Start fehlen die durchgängige Live-Fence-Synchronisation, zuverlässige Widerrufs-/Abbruchsemantik, atomare Übergabe aus dem Agenten, unabhängige menschliche Gesamtfreigabe-Oberfläche, Prüfung und Materialisierung tatsächlicher Rootfs-/Snapshot-Inhalte, Live-Isolation sowie produktiver Wiederanlauf. Toolchain- und Sandbox-Deskriptoren sind noch keine Laufzeitattestation. Keine API-/Worker-Ausführung, keine neue systemd-Aktivierung. Siehe [SA-VAL-0111](docs/validation/v0.11.1/Worker-Zulassung-Fencing.md).

v0.11.2: SealedTree erfasst ausschließlich reguläre Dateien und Verzeichnisse über registrierte FDs mit openat2; Links, Mount-Übergänge, Sonderdateien und erweiterte Metadaten werden verweigert. memfd-Seals verhindern nachträgliche Byte- und Größenänderungen; Noexec-Seal verhindert das Setzen ausführbarer Modusbits am versiegelten Payload-FD. Die physische Review ist separat digestgebunden und kann lokal atomar im AdmissionLedger (Schema 2) registriert werden; keine Verdrahtung mit SandboxWorker.run. Exportverzeichnisse sind nur read-only und müssen vor späterer Nutzung durch vertrauenswürdige Provisionierung tatsächlich unveränderlich gemacht werden. Keine Live-Freigabe.


## v0.11.3-draft

Der neue Offline-Kanal verwendet getrennte vertrauenswürdige Nicht-Root-UIDs für Agent, Worker und unabhängigen Freigabeoperator. Der Worker registriert Synchronisationsprojekte und Operator-UIDs ausschließlich lokal; keine Provisionierung oder Ausführung über RPC. Nur der Operator darf die vollständige physische Review lesen und deren gemeinsamen Proposal-Digest genehmigen. Das interaktive CLI verlangt exakte Digest-Bestätigung im Terminal; SO_PEERCRED authentifiziert die UID, nicht die tatsächliche Anwesenheit einer bestimmten Person. Eine kompromittierte Operator-UID, Worker-UID oder Root ist außerhalb dieser Sicherheitsgrenze.

Der Coordinator speichert eine ausstehende Fence-Anfrage unter aktuellem SQLite-Guard, verifiziert Worker-UID und ACK und speichert den Nachweis. Nur dieselbe aktuelle Anfrage darf wiederholt werden. Ein neuer Guard erhöht den Token; der Worker widerruft den alten Grant atomar mit dem neuen ACK. Der Coordinator revalidiert den autorisierten Intent, die Freigabe und den Snapshot und konsumiert den dauerhaft einmaligen Dispatch-Claim vor der Zulassung. Ein Antwortverlust darf niemals einen erneuten Dispatch auslösen; ausschließlich historische Inspektion. Ein kombinierter Receipt ist kein ExecutionResult.PASS. Alte v0.11.1/2-Protokolle dürfen synchronisierte Projekte nicht zulassen, widerrufen oder provisionieren. Historische Nachweise können keine Autorität wiederherstellen.

Nur explizit integrierte Offline-Aufrufe werden synchronisiert. Die gewöhnliche Offline-Komposition ist nicht automatisch mit dem Worker verbunden. Während eines Verbindungsausfalls kennt der Worker noch nicht zugestellte höhere Agent-Fences nicht; die Agent-Zulassung bleibt gesperrt. Es gibt keinen Live-Start, keine Lease-/Stop-Garantie und keinen Schutz gegen absichtlichen Rollback beider Datenbanken. Quoten (64 Projekte, 4096 Worker-ACKs/Grants; 4096 Agent-ACKs je Projekt) werden nicht automatisch bereinigt. Uhrvertrauen, epoch-gebundene Wiederinbetriebnahme und sichere administrative Lebenszyklusverfahren sind offen. Keine Schlüssel oder reale Build-Daten im Test.

Versiegelte PAX-Archive binden normierte Dateibytes und Manifeste, sind nicht mountbar und werden nie extrahiert oder gestartet. Für eine spätere Live-Abnahme sind echte unveränderliche Images samt vollständiger Runtime- und Mapping-Prüfung, separater Provisionierungsgrenze, erneuter Freigabe sowie FD-/Mount- und Fencing-Schutz bis zum Prozessende nötig. Produktive Freigabe NO-GO; siehe [v0.11.3](docs/validation/v0.11.3/Fence-Synchronisation-Gesamtfreigabe.md).
