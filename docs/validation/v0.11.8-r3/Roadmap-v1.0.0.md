# Roadmap bis Sofia Agent v1.0.0 – Revision r3

RC1 vom 15.12.2026 hat die Kernel-A/B-Builds und das externe Gastprofil v4 statisch geprüft. Offen bleiben Herkunft, dynamische Abhängigkeiten und Live-Abnahme.

Historischer Plan vom 14.12.2026. r2 wurde als Offline-Entwicklungsbaseline genehmigt und 24/24 GitHub-Blobs validiert. r3 liefert konkrete Gast-Buildpläne und Paket-Staging-Werkzeuge; keine tatsächlichen Gast-Assets im Release. Die tatsächliche VM-Sicherheitsabnahme bleibt offen.

| Version | Schwerpunkt / Freigabegate |
| --- | --- |
| v0.11.8-r1 | Boot-Runtime, Watchdog; Offline-Abnahme bestätigt |
| v0.11.8-r2 | Runtime-Provisionierung, statischer ELF-Graph, lesender Manager; Offline-Abnahme bestätigt |
| v0.11.8-r3 | Deklarativer Kernel-Buildplan, explizite Paketzuordnung und reproduzierbares Staging; Referenztests |
| v0.11.8 (Fortsetzung) | Tatsächliche Quellen und Paketartefakte auf tron bereitstellen, zwei reale Kernel-Builds und Runtime-Pakete, vollständige Closure/Provenienz prüfen; Gast-init und Manager-/Supervisor-Anbindung vervollständigen |
| v0.11.8 (Live-Abnahme) | Separate Nutzerfreigabe und tatsächliche H01–H08/C01–C10-Gates; keine Host-Mounts |
| v0.11.9 | Reale sichere Sandbox-Ausführung, Ressourcenlimits, Netzwerkisolation, Live-Fencing und Widerruf |
| v0.12.0 | Reale Development Engine, genehmigte Compiler-/Assembler-/Link-/Tests, WLA-DX-ROM-Build |
| v0.13.0 | Kontrollierte KI-Integration, API-/Budget-/Kontextfreigaben |
| v0.14.0 | Git- und Projektintegration, reale kontrollierte Dateiänderungen, sichere Recovery |
| v1.0.0-rc1 | Alle MUSS-Anforderungen, unabhängiges Sicherheitsreview, Gentoo-Installation, Wiederherstellung und Betriebsdokumentation |
| v1.0.0 | Nur nach vollständiger sicherheitskritischer Abnahme und ausdrücklicher Nutzerfreigabe |

Die vorherigen 35 Anforderungen und SEC01–SEC15 gelten fort. Kein Kalenderdatum oder Prozentwert für Produktionsreife aus Testanzahl ableiten. Kein Übergang zu v0.11.9 vor den realen Abnahmen von v0.11.8.
