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
