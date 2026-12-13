# Sofia Agent

Gentoo Remote Development and Administration System

## Stand v0.4.0-draft (Application Core)

KI-gestützte, kontrollierte Softwareentwicklung und Systemanalyse unter Linux. Der Agent soll mit einem separaten, unprivilegierten Benutzerkonto arbeiten. Ausführung erfolgt nur innerhalb autorisierter Grenzen und einer technisch erzwungenen Isolation.

Die Anforderungs- und Architekturphase sind als Entwurf dokumentiert. Das Domain Model v0.3.0 ist als Entwicklungsbaseline freigegeben. Der Application Core implementiert Use-Cases, Ports, Freigaben, Orchestrierung und Recovery mit rein simulierten Adaptern. Keine produktive Ausführung, kein echter Modellaufruf und keine Serverinstallation. v0.4.0 wartet auf Review und Freigabe.

- [Application Core v0.4.0 (PDF)](docs/releases/v0.4.0/Application-Core.pdf)
- [Editierbare Application-Dokumentation](docs/application/v0.4.0/Application-Core.md)
- [Lokaler Testbericht](docs/application/v0.4.0/Testbericht.txt)

- [Domain Model v0.3.0 (PDF)](docs/releases/v0.3.0/Domain-Modell.pdf)
- [Editierbare Domain-Dokumentation](docs/domain/v0.3.0/Domain-Modell.md)
- Lokale Tests: `python -m pytest -q` (pytest erforderlich, Python >= 3.11).

- [Architekturentwurf v0.2.0 (PDF)](docs/releases/v0.2.0/Architekturentwurf.pdf)
- [Editierbarer Architekturentwurf](docs/architecture/v0.2.0/Architekturentwurf.md)

- [Anforderungsspezifikation v0.1.0 (PDF)](docs/releases/v0.1.0/Anforderungsspezifikation.pdf)
- [Änderungshistorie](CHANGELOG.md)
- [Sicherheitsgrundsätze](SECURITY.md)
- [Architekturentscheidungen](docs/adr/README.md)

## Versionsverwaltung

`main`: dokumentierte Meilensteine mit gekennzeichnetem Freigabestatus; `develop`: Arbeitsstand; `feature/*`: einzelne Änderungen. Der initiale Tag `v0.1.0-draft` kennzeichnet den Entwurf, nicht eine formell abgenommene Version. Der Tag `v0.1.0` bleibt der tatsächlichen Freigabe vorbehalten.

## Lizenz

Noch nicht festgelegt. Dieses Repository soll zunächst privat bleiben. Keine Veröffentlichung oder Weitergabe ohne Entscheidung des Projektinhabers.
