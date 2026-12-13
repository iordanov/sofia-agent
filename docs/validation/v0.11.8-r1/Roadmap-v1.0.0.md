# Roadmap bis Sofia Agent v1.0.0 – Revision r1

Stand 13.12.2026. v0.11.8 ist als Offline-Entwicklungsbaseline genehmigt. v0.11.8-r1 ergänzt Kernel-Fragment, Basis-Archivvertrag, lesende Host-Diagnose und unabhängigen cgroup-Watchdog-Vertrag. **Noch keine tatsächliche bootfähige Test-VM oder Live-Abnahme.**

| Version | Schwerpunkt / Freigabegate |
| --- | --- |
| v0.11.7 | Synthetische privilegierte Provisioner-Integration; Offline-Abnahme bestätigt |
| v0.11.8 | Offline VM-Vertrag, Source-Overlay, vier Szenarien; Offline-Abnahme bestätigt |
| v0.11.8-r1 | Gastkernel-Profil, Basis-Initramfs- und Host-Runtime-Plan, unabhängiger Watchdog und Journal; Offline-Entwurf |
| v0.11.8 (Fortsetzung) | Tatsächliche unabhängige Runtime-Builds, vollständiger Live-Manageradapter, separate Nutzerfreigabe und reale H01–H08/C01–C10-Gates |
| v0.11.9 | Sichere Sandbox-Ausführung, Ressourcenlimits, Netzwerkisolation, Live-Fencing und Widerruf |
| v0.12.0 | Reale Development Engine, genehmigte Compiler-/Assembler-/Link-/Tests, WLA-DX-ROM-Build |
| v0.13.0 | Kontrollierte KI-Integration, API-/Budget-/Kontextfreigaben |
| v0.14.0 | Git- und Projektintegration, reale kontrollierte Dateiänderungen, sichere Recovery |
| v1.0.0-rc1 | Alle MUSS-Anforderungen, unabhängiges Sicherheitsreview, Gentoo-Installation, Wiederherstellung und Betriebsdokumentation |
| v1.0.0 | Nur nach vollständiger sicherheitskritischer Abnahme und ausdrücklicher Nutzerfreigabe |

Die vorherigen 35 Anforderungen und SEC01–SEC15 gelten fort. Kein Kalenderdatum oder Prozentwert für Produktionsreife aus Testanzahl ableiten. Kein Übergang zu v0.11.9 vor den realen Abnahmen von v0.11.8.
