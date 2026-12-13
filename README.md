# Sofia Agent

Gentoo Remote Development and Administration System

## Stand v0.3.0-draft (Domain Model)

KI-gestützte, kontrollierte Softwareentwicklung und Systemanalyse unter Linux. Der Agent soll mit einem separaten, unprivilegierten Benutzerkonto arbeiten. Ausführung erfolgt nur innerhalb autorisierter Grenzen und einer technisch erzwungenen Isolation.

Die Anforderungs- und Architekturphase sind als Entwurf dokumentiert. Das reine Domain Model ist implementiert und lokal mit 56 Unit-Tests geprüft. Formale Freigaben, Application Core, produktive Adapter, Serverinstallation und Systemtests stehen aus.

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
