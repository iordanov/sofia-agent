# Sofia Agent v0.11.8 – Isolierte VM-Sicherheitsabnahme

## 1 | Auftrag und Ausgangsbasis

v0.11.7 ist ausschließlich als Entwicklungsbaseline genehmigt. Keine produktive API- oder Worker-Ausführung, keine Host-Mounts und kein VM-Start ohne separate Freigabe. Ziel: externer VM-Provisionierungsvertrag, vorbereiteter Hypervisor-Controller, unabhängige Deadline, reproduzierbare synthetische Quellcode-Erweiterung und Vorbereitung der realen Kernel-Abnahme.

GitHub develop wurde lesend abgefragt: 3ed1aa26ec543131792aa131e422b9a4816da0f8. Die 20 zuvor einzeln abgerufenen Blob-IDs stimmen mit dem rekonstruierten v0.11.7-Archiv überein. Alle 18 bisherigen Release-PDF-SHA256 sind gültig. Der Auftraggeber meldete 1276 passed, 16 skipped und eine korrekte lokale EDDSA-Signatur auf tron. Keine unabhängige GitHub-Signaturprüfung, kein Remote-Schreibzugriff.

Der neue Vertrag und die Gast-Orchestrierung sind bewusst hart deaktiviert. Reale QEMU- und Kernel-Mount-Kompatibilität wurden nicht geprüft. Die Entwicklung darf nicht als vollständig ausgeführte Live-VM-Abnahme gewertet werden. Keine Datenbankschema- oder Laufzeitabhängigkeitsänderung.

| Komponente | Funktion |
| --- | --- |
| vm_acceptance.py | VMContract, Boot-FD-Pinning, fester QEMU-Adapter (gesperrt), Gast-Evidenz, pidfd-Watchdog. |
| vm_initramfs.py | Deterministischer newc-Quellcode-Overlay, unabhängiger Parser. |
| vm_controller.py | Ausschließlich simulierte One-Shot-Orchestrierung mit fsync-Journal und serieller Evidenz. |
| vm_guest_acceptance.py | Fester Gast-Launcher, getrennte Root-/Sender-Prozesse, vier Szenarien; hart gesperrt. |
| offline_vm_acceptance_probe.py | Verifiziert Source-Overlay und inerte Boot-FDs, kein Start. |
| VM-ABNAHME / VM-RUNTIME | Konkrete offene Gates und Anforderungen an reproduzierbare Boot-Runtime. |

## 2 | Externer Vertrag und QEMU-Profil

VMContract: kanonisches JSON, Version 1, frische zufällige 128-Bit-VM-ID und Challenge, synthetischer Plan, Sender UID 65534, Szenario, Host- und Gastfristen, SHA256 und Byte-Längen der vier Boot-Komponenten (Kernel, Base, Overlay, kombiniertes Initrd), QEMU-Binärdatei-SHA256 und Digest des festen Argumentprofils. Beide Ausführungsfelder sind false. Keine Eingabe frei wählbarer Befehle, Geräte, Pfade oder QEMU-Optionen.

Kernel und kombiniertes Initrd werden vollständig in anonyme memfd-Dateien kopiert, mit Kernel-Seals versehen, als nicht vererbbare read-only FDs erneut geöffnet und vollständig gehasht. Der vorbereitete Startadapter prüft eine root-eigene, reguläre, nicht mehrfach verlinkte ausführbare Binärdatei per gepinntem FD. Nur bei späterer Änderung des harten Gates wäre der feste Popen-Aufruf mit leerem privaten Arbeitsverzeichnis, minimaler Umgebung, expliziten pass_fds und ohne Shell möglich. In dieser Version wurde ausschließlich ein gemockter Popen-Aufruf geprüft.

QEMU-TCG-Profil ohne KVM-Passthrough: q35, qemu64, 2 vCPUs, 1024 MiB RAM. Keine Disk, keine NIC, keine Host-Freigabe, kein Monitor oder Grafik, serial stdio, kein Reboot; no-user-config, nodefaults, Seccomp-Optionen. Die reale Verfügbarkeit/Kompatibilität dieser Optionen, QEMU-Loader, Bibliotheken, Firmware und die vollständige Host-Isolation bleiben separat offen.

| Bindung | Grenze |
| --- | --- |
| Kernel / Initrd | Jeweils bis 256 MiB; kombinierte Initrd ebenfalls bis 256 MiB. |
| Gast-/Host-Frist | 1–120 s Gast, 10–600 s Host, Host größer als Gast. |
| Gast-Identität | Fixe UID/GID 65534, separate Root-Grenze. |
| LIVE_VM_ENABLED | False; kein Live-Einstieg in dieser Version. |
| LIVE_GUEST_ENABLED | False; auch der Gast-Launcher verweigert Start. |

## 3 | Reproduzierbarer Source-Overlay und Gastaufbau

Der newc-Overlay ist deterministisch: sortierte Pfade und Inode-Nummern, UID/GID 0, mtime 0, Verzeichnisse 0755, reguläre Dateien 0444, keine Links, Geräte oder Spezialdateien. Maximal 512 Quelldateien und 4 MiB Quellbytes; 512-Byte-Endausrichtung. Der separate Parser kontrolliert Header, Größe, Namen, Padding, Eintragstypen, Duplikate und Trailer und verlangt exakte kanonische Rekonstruktion. Die Offline-Probe verarbeitet 88 Python-Dateien aus dem vertrauenswürdigen Entwicklungscheckout, keine Projektinhalte.

Ein vollständiger bootfähiger Kernel/Basis-Initramfs ist nicht enthalten. Ein unabhängig geprüfter Base-Build muss /init, die vollständige Python-Runtime und benötigte Treiber/Kernel-Features bereitstellen; keine Netzwerkdienste, Secrets, Host-Rootfs oder Produktivdaten. Der Overlay ersetzt keine Base-Inventarprüfung. Der QEMU-/Initramfs-Build muss reproduzierbar dokumentiert und separat genehmigt werden (VM-RUNTIME-v0.11.8.md).

Der vorbereitete Gast-Launcher verwendet einen fest eingebauten Pfad, eindeutige Boot-Tokens, ein exklusives root-eigenes Ticket, private State-/Mount-Ziele und einen lokalen Unix-SOCK_SEQPACKET-Kanal. Der Root-Kindprozess bindet und akzeptiert den Socket selbst; nach Readiness startet der Launcher den getrennten Nicht-Root-Sender. Beide Seiten nutzen die bereits getestete SCM_RIGHTS-/Kernel-Credentials-Bindung und unabhängig regenerierte inerte Images. Kein Start des Gast-Launchers auf dem Host.

| Reproduzierbarkeitsnachweis | Status |
| --- | --- |
| Source-Overlay | 88 Dateien; SHA256 06d41500330f3a4c4f468d923bd0082441c85f1c1a606d49ad754380722d7ecb |
| Overlay-Parser | Unabhängig geparst, kanonisch rekonstruiert. |
| Boot-FD-Bindung | Echte Kernel-Seals an inerten Platzhaltern. |
| Bootfähige Base / Kernel | Nicht bereitgestellt; keine Boot-Validierung. |
| QEMU vorhanden | Nein in Referenzumgebung. |

## 4 | Externer Watchdog und persistente Evidenz

Der Host-Watchdog akzeptiert ausschließlich einen vom vertrauenswürdigen Aufrufer bereits gestarteten direkten Kindprozess und eine monotone Deadline. Nichtblockierende begrenzte Serial-Lektüre (max. 256 KiB), pidfd-pinnender SIGKILL bei Timeout/Overflow, begrenztes Reaping und FD-Cleanup. Tatsächliche Tests mit inerten Python-Kindprozessen: normaler Exit, Timeout, Output-Overflow, bereits beendeter Prozess und geschlossenes stdout bei weiterlaufendem Prozess. Keine QEMU-Ausführung.

Die simulierte Controller-Orchestrierung legt vor dem Adapter-Aufruf einen exklusiven O_EXCL/O_NOFOLLOW-Claim an, schreibt fsync-PENDING, dann separate serielle Bytes und einen fsync-Terminal-Nachweis. Recovery prüft Dateimodi, Eigentümer, Links, Größe, exakte Vertragsbindung, Serial-SHA256 und die ursprüngliche Gast-Evidenz erneut. Fehler oder fehlender Abschluss bleiben Quarantäne; keine Wiederholung oder Wiederaufnahme. Die eigene UID/root und ein vollständiger Rollback sind keine geschützte Gegenseite.

Externe Disposition trennt Gast-Evidenz von tatsächlicher Host-Prozessbeobachtung und unabhängig bestätigter VM-Vernichtung. Gast-Exitcode allein oder ein CLEANED-Journal sind kein Host-Nachweis. Genau eine vollständige kanonische serielle Ergebniszeile, Bindung an Ticket/Vertrag/Szenario und genaue erwartete Journalzustände. Der getestete Controller liefert ausschließlich SIMULATED_ACCEPTABLE oder QUARANTINE_REQUIRED. Der Whole-VM-Destroy-Nachweis ist bisher simuliert. Separater Host-Service/Cgroup gegen Controller-Absturz und Nachfahren fehlt; pidfd allein beweist keine vollständige Vernichtung.

| Nachweis | Bedeutung |
| --- | --- |
| PENDING | Exklusiver Versuch registriert; kein Resume. |
| TERMINAL + Capture | Historisches simuliertes Ergebnis mit erneut prüfbarer Serial-Evidenz. |
| SIMULATED_ACCEPTABLE | Nur passende simulierte Gast-/Host-Evidenz; keine Live-Freigabe. |
| QUARANTINE_REQUIRED | Fehlende, inkonsistente oder abgelaufene Evidenz; keine weitere Ausführung. |

## 5 | Vier synthetische Testfälle und Live-Gates

Jede spätere reale Sitzung benötigt eine frische RAM-VM, neues Ticket, neue Challenge, separates Host-Journal und unabhängige Vernichtung. Der Root-Provisioner nutzt den v0.11.7-Harness: exakte Image-FDs, private Namespace-Trennung, atomare Loop-Allokation, Backing-Inode/Blockbytes/Flags, vollständige sichtbare Bäume, normaler Unmount, Detach und Cleanup. Diese privilegierten Kernel-Operationen wurden in v0.11.8 nicht ausgeführt.

In den beiden Crashfällen schreibt der fest definierte Hook einen Fault-Marker und beendet ausschließlich den Root-Gast-Kindprozess mit SIGKILL: vor jedem Mount bzw. nach erfolgreichem erstem Mount. Die Reihenfolge wurde mit gemocktem Kernel getestet. Die erwarteten negativen Journalpräfixe dürfen niemals CLEANED enthalten. Negative Evidenz ist ein erwartetes Testergebnis, kein erfolgreicher Cleanup-Nachweis. Vollständiges Verwerfen der VM bleibt zwingend.

Die zwei neuen tatsächlichen Root/Nicht-Root-IPC-Tests prüfen den regulären Pfad mit simuliertem Mount-Callback sowie echten Disconnect vor release. Der Gast-Launcher-Readiness-/UID-/Subprozessvertrag wurde gemockt geprüft. Weitere tatsächliche EBUSY-, ioctl-, Mount-/Unmount- und externe Crash-Fault-Fixtures (C08) müssen für die Live-Abnahme separat eingerichtet werden.

| Szenario | Erwartete spätere Evidenz |
| --- | --- |
| normal | Root/Sender 0/0; PENDING, VERIFIED, MOUNTING, CLEANED; drei tatsächliche Mounts und Cleanup. |
| disconnect | Root/Sender 2/0; PENDING, VERIFIED; kein Mount-Callback. |
| crash-before-mount | Root/Sender -9/2; PENDING, VERIFIED, MOUNTING; before-mount-Marker; kein CLEANED. |
| crash-after-first-mount | Root/Sender -9/2; MOUNTING + after-first-mount-Marker; kein CLEANED; ganze VM verwerfen. |

## 6 | Regressions- und Sicherheitsvalidierung

Referenzumgebung: Linux 6.18.64 x86_64, Python 3.13.5, SQLite 3.46.1, pytest 9.0.2, Coverage.py 7.13.3. Unprivilegierter endgültiger Lauf unter nobody: 1418 passed, 18 skipped in 26,41 s. Gezielter Lauf: 142 passed, 2 skipped in 4,09 s. 15 separat bestandene UID-/Root-Harness-Fälle (13 alte, 2 neue). Insgesamt 1433 unterschiedliche erfolgreiche Fälle, 144 neu. Die drei opt-in Live-Sandbox-Tests bleiben offen; reale VM-Abnahme ist davon getrennt.

Negative Tests: nichtkanonische Vertragsfelder und Ticket-/Plan-Austausch, falsche Boot-Digests, veränderte oder vertauschte FDs, ungültige newc-Pfade/Typen/Metadaten/Padding, doppelte/fehlende Boot-Tokens, falsche Journalpräfixe und Exitcodes, mehrdeutige serielle Ergebnisse, Timeout/Overflow, fehlende externe Vernichtung, defekte oder manipulierte Capture-/Journal-Dateien, Links, falsche Modi, fehlende Readiness und Live-Gates. Keine tatsächliche QEMU-, Mount- oder Loop-Operation.

Die frühere UID-Regression meldete bei einem kombinierten Aufruf ein Tool-Zeitlimit; der betroffene Image-Test hatte bereits 1 passed ausgegeben. Alle 13 älteren Fälle bestanden. Die abschließende Target-Suite und Full-Suite waren fehlerfrei. Python compileall und systemd-analyze verify der bestehenden beiden Services Exit 0. QEMU-Referenzbinary fehlt; die Hashprüfung eines vorhandenen root-eigenen ausführbaren Referenzprogramms wurde real geprüft, der Popen-Adapter blieb gemockt.

| Kombinierte Statement-/Branch-Coverage | Gemessen |
| --- | --- |
| Gesamter Softwarekern | 90 % (6743 Statements, 528 missed; 2120 Branches, 297 partial) |
| vm_acceptance.py | 92 % |
| vm_controller.py | 91 % |
| vm_initramfs.py | 91 % |
| Deployment-Skripte / echte Live-Syscalls | Nicht Teil dieser Coverage; keine reale Live-Abnahme. |

## 7 | Abnahmeplan, offene Entscheidungen und Roadmap

Auf tron/monix nur Offline-Probe, Standardtests, preflight und Integritätsprüfung als normaler Benutzer. Kein sudo, kein privilegierter Gast-Harness, kein Hypervisor-Start. Zielsystem Python 3.14.11 für diese Version muss noch bestätigt werden. Separat bereitgestellte PDF kann bei Download binär verändert werden; maßgeblich sind unverändertes PDF im geprüften ZIP/Patch und die dortige SHA256.

Vor realer v0.11.8-Abnahme: unabhängige Runtime-Provisionierung, geprüfte Boot-Assets und vollständige Host-Runtime, unabhängige Operator-Freigabe, externer Host-Service/Cgroup-Watchdog mit tatsächlicher Vernichtungsbestätigung, gesonderte Änderung beider harter Gates, reale C01–C10-Prüfungen inklusive negativer Kernel-Fault-Fixtures. v0.11.8 bleibt im Live-Sinne offen; keine vorzeitige v0.11.9- oder v1.0.0-Freigabe.

Technische Referenzen: QEMU System Invocation (https://www.qemu.org/docs/master/system/invocation.html); Linux Initramfs buffer format (https://www.kernel.org/doc/html/latest/driver-api/early-userspace/buffer-format.html); bestehende Projektverträge und Linux-UAPI. Entwicklungsvalidierung, kein unabhängiger Penetrationstest oder Nachweis der Produktionsreife.

| Version | Freigabegate |
| --- | --- |
| v0.11.8 | Offline vorbereitet; tatsächliche separat genehmigte VM-Abnahme C01–C10 noch offen. |
| v0.11.9 | Runtime-Integrität, Bubblewrap, Ressourcenlimits, Netzwerkisolation, Live-Fencing und Widerruf. |
| v0.12.0 | Kontrollierte reale Compiler-/Assembler-/Link-/Testaufträge, sichere Artefakte, reproduzierbarer WLA-DX-ROM-Build. |
| v0.13.0 | Separat autorisierte KI-Integration, Kontext-/Secret-Filter, Budgetgrenzen, menschliche Freigaben. |
| v0.14.0 | Reale kontrollierte Datei- und Git-Integration, Recovery, reproduzierbare Builds. |
| v1.0.0-rc1 | Vollständige MUSS-Abnahme, unabhängiges Sicherheitsreview, Gentoo-Installation, Recovery und Dokumentation. |
| v1.0.0 | Nur nach erfolgreicher Abnahme aller sicherheitskritischen Anforderungen und ausdrücklicher Freigabe. |
