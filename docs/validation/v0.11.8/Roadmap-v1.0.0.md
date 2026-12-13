# Roadmap bis Sofia Agent v1.0.0

Stand 13.12.2026. Planungsvorschlag gemäß Auftrag; keine Terminzusage. 11 von 12 ursprünglichen Meilensteinen sind begonnen (91,7 %), nicht 91,7 % Produktionsreife. v0.11.8 ist ein offline getesteter Abnahme-Entwurf, keine Produktionsfreigabe.

| Version | Schwerpunkt | Freigabenachweis |
| --- | --- | --- |
| v0.11.7 | Synthetische privilegierte Provisioner-Integration | Authentifizierter Root/Nicht-Root-Transport, simulierte Mount-Grenze, exklusiver Lock, Cleanup-Evidenz, Watchdog-Entscheidungsvertrag |
| v0.11.8 | Tatsächliche isolierte VM-Abnahme | Offline-Controller, Source-Overlay und vier Szenarien vorbereitet; Live-Gate, unabhängige Runtime, externe Vernichtung und C01–C10-Nachweise noch offen |
| v0.11.9 | Sichere Sandbox-Ausführung | Vollständiges unveränderliches Runtime-Abbild, Bubblewrap, Ressourcenlimits, Netzwerkisolation, Live-Leases, Widerruf und cgroup-Cleanup |
| v0.12.0 | Reale Development Engine | Genehmigte inerte Compiler-/Assembler-/Link-/Testaufträge, sichere Artefaktübernahme, reproduzierbarer WLA-DX-ROM-Build |
| v0.13.0 | Kontrollierte KI-Integration | Separat autorisierte API-Nutzung, Kontext-/Secret-Filter, Budgetgrenzen, Abrechnung und menschliche Freigaben |
| v0.14.0 | Git- und Projektintegration | Kontrollierte reale Dateiänderungen, Git-Diffs, reproduzierbare Builds, Freigaben, Recovery; kein ungeprüfter Push |
| v1.0.0-rc1 | Release Candidate | Alle MUSS-Anforderungen nachgewiesen, unabhängiges Sicherheitsreview, Gentoo-Installation, Wiederherstellung und Betriebsdokumentation |
| v1.0.0 | Stable Release | Ausschließlich nach erfolgreicher Abnahme aller sicherheitskritischen Anforderungen und ausdrücklicher Nutzerfreigabe |

Die ursprünglichen 35 Anforderungen sowie SEC01–SEC15 und zugehörige Abnahmepositionen aus v0.11.0 bleiben verbindlich. Offline-Testanzahl, simulierte Syscalls und Codeabdeckung ersetzen die tatsächlichen Nachweise nicht. Hauptunsicherheiten: VM-Provisionierung, reale ROMFS-Kompatibilität, Host-Runtime, Live-Fencing, Crash-Recovery und sichere Artefaktübernahme. Kein fixes Kalenderdatum. Kein Produktions-Go vor den Gates.
