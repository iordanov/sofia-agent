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
