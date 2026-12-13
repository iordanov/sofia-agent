# Sofia Agent v0.11.8-r1 – Boot-Runtime und unabhängiger VM-Watchdog

SA-VAL-0118-R1 | 13.12.2026 | ausschließlich Offline-Entwurf

## Ergebnis

- Freigegebene v0.11.8-Basis: `9f41afb0f550d9d25beeabd321bdfa51f7e86c45`; aktuelle GitHub develop SHA identisch, 21 zuvor einzeln abgerufene Blobs erneut aus ZIP berechnet, 19 bisherige interne PDF-Prüfsummen gültig.
- Kernel-Fragment mit 28 built-in-Anforderungen, fünf deaktivierten Optionen und leerem `INITRAMFS_SOURCE`; strikte Prüfung der abschließenden `.config`. Kein Kernel-Build, keine Installation.
- `vm_runtime.py`: deterministischer, begrenzter newc-Basisbuilder, unabhängiger Parser, explizite FD-basierte Staging-Prüfung mit openat2 und Digest; fester inaktiver `/init`. Keine reale Base-Closure oder Bootbarkeit belegt.
- `vm_cgroup.py`: echte lesende cgroup2-Mount-/FD-Identität, Beobachtung der bestehenden eigenen cgroup, fester systemd-/Parent-Slice-Plan, unabhängige Watchdog-Entscheidung, exklusives Vorab-/Binding-Journal mit unabhängigem Digest und rein historischer Recovery. Kein ausführbares systemd-Unit oder Manager-RPC.
- 1624 Standardtests, 18 Skips; 15 separate UID-/Root-Fälle bestanden, 1639 unterschiedliche bestandene Fälle. 206 neue Standardtests, 90 % Gesamtcoverage (94 % Runtime, 95 % cgroup). Kein Host-Mount, kein QEMU-Start, keine produktive Ausführung.

## Technische Dokumentation

Der [Kernel-/Runtime-Provisionierungsplan](../../../deployment/gentoo/VM-RUNTIME-v0.11.8-r1.md) enthält den konkreten separaten Gentoo-Buildablauf, die unabhängige Runtime-Inventur, die read-only Host-Diagnose und Anforderungen an reproducible Builds. Der [Watchdog-Vertrag](../../../deployment/gentoo/VM-WATCHDOG-v0.11.8-r1.md) dokumentiert die unabhängige Managergrenze, persistente Bindung und noch ausstehenden H01–H08. Die C01–C10 aus v0.11.8 bleiben unverändert offen. [Testbericht](Testbericht.txt) und [Roadmap](Roadmap-v1.0.0.md) enthalten die detaillierten Nachweise und nächsten Gates.

## Freigabestatus

Keine reale VM-Abnahme. Kein vollständiger bootfähiger Runtime-Build. Kein Übergang zu v0.11.9 oder produktives Go ohne explizite separate Freigabe und tatsächlichen Nachweis H01–H08/C01–C10. Referenz-Host-Diagnose ist nicht die Diagnose von tron. Beide Live-Gates sind unverändert false. Keine Änderungen auf GitHub.
