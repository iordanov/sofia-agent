# Sofia Agent – Linux Infrastructure
**SA-LNX-006 | v0.6.0-draft | 13. Dezember 2026**

## 01 | Freigabevorlage und Ausgangsbasis

v0.5.0 wurde vom Auftraggeber als Entwicklungsbaseline genehmigt. Dieser Meilenstein liefert Linux-Primitiven, einen experimentellen Worker und automatisierte Negativtests für kontrollierte KI-gestützte Softwareentwicklung unter Gentoo. Er ist eine Vorlage zur Codefreigabe, ausdrücklich keine Betriebsfreigabe.

| Merkmal | Ergebnis |
| --- | --- |
| Repository / Branch | iordanov/sofia-agent / develop |
| Ausgangscommit | f6276ba12f3368f3dbad8fc631c056f760e7a604 |
| Baseline-Abgleich | Alle 26 im v0.5.0-Commit geänderten Dateien: Git-Blob-IDs identisch mit lokalem Archiv. Übrige Dateien stammen aus dem Archiv. |
| Python-Paket | 0.6.0.dev0; Mindestversion weiterhin 3.11 |
| Regression | 230 bestanden |
| Neue Standardtests | 84 bestanden; 3 zusätzliche Live-VM-Tests übersprungen |
| Gesamt | 314 bestanden, 3 übersprungen, 0 Fehler; als Root im Testcontainer und als nobody wiederholt |
| Coverage | 88 % kombinierte Statement-/Branch-Abdeckung (unprivilegierter Lauf); Worker selbst 45 % |
| Lokale Umgebung | Linux 6.18.64 x86_64; Python 3.13.5, pytest 9.0.2, Coverage.py 7.13.3 |
| Zielsystem | Gentoo / Python 3.14.11 laut Auftraggeber; neuer Testlauf dort ausstehend |

Die GitHub-Prüfung erfolgte ausschließlich lesend. Der Patch basiert auf dem rekonstruierten Archivstand und wird nach lokaler Prüfung zur menschlichen GPG-Signierung übergeben. Weder Serverkonten noch Systemkonfiguration wurden verändert.

**Blockierende Einschränkung:** Die lokale Umgebung hat kein Bubblewrap, kein laufendes systemd und läuft standardmäßig als Root. Kernel-Isolation eines tatsächlichen Build-Workers und dessen Ressourcenlimits sind hier nicht nachgewiesen. Die drei Live-VM-Probes sind keine bestandenen Tests. Ausführungs-IPC, dauerhafter Replay-Schutz und sichere Host-Schreiboperationen fehlen.

## 02 | Architektur und Komponenten

Domain und Application Core bleiben unverändert. Die Abhängigkeitsrichtung wird durch einen zusätzlichen AST-Test geprüft. Inbound und Outbound importieren den Kern und technische Primitiven; Infrastructure importiert den Kern nicht. Die vorhandenen beiden Test-Composition-Roots bleiben unverändert; es gibt keinen produktiven Composition Root.

| Modul / Komponente | Verantwortung |
| --- | --- |
| infrastructure/linux/filesystem.py | Registrierter Root-FD; openat2; begrenztes Lesen ohne unsicheren Fallback |
| infrastructure/linux/peer.py | SO_PEERCRED; Unix-Listener mit geschütztem Socket-Verzeichnis |
| infrastructure/linux/preflight.py | Identität, vertrauenswürdige Pfade, cgroup-v2-Voraussetzungen, Systemstatus |
| infrastructure/linux/__main__.py | Read-only CLI-Diagnose; keine automatische Ausführung |
| infrastructure/linux/sandbox.py | WorkerConfig, Limits, Snapshot-Manifest, Bubblewrap-argv, cgroup-Steuerung, Output-Supervisor |
| adapters/inbound/unix_peer.py | UID -> ActorId; unbekannte oder Root-UID wird nicht akzeptiert |
| adapters/outbound/linux.py | BoundaryAuthorizer, WorkspaceBinding, LinuxExecutionAdapter; READ_FILE und SYSTEM_STATUS |
| deployment/gentoo/worker_entry.py | Vertrauenswürdiger Einstieg im separaten, administrativ provisionierten Rootfs |
| deployment/gentoo/worker_probe.py | Ausschließlich synthetischer Input für optionale VM-Prüfungen |

Zielvertrauensgrenzen: Auftraggeber -> Unix-Peer-Authentifizierung -> Security Gateway -> Application Core -> erneut prüfender Adapter -> authentifizierter Worker-Kanal -> separate Worker-UID -> Namespace/cgroup. Der Kanal ist noch nicht implementiert. Deshalb verweigert der Adapter BUILD und TEST selbst bei gültiger Freigabe; der eigenständige Worker ist nur für explizite VM-Probes vorgesehen. Keine agentinterne UoW oder API-Schlüssel im Worker-Supervisor.

## 03 | Dateisystem und lokale Authentifizierung

ReadOnlyRoot hält einen vom Administrator registrierten Verzeichnisdeskriptor. Die Root-Registrierung vertraut geschützten Vorfahren und einem nicht von Fremden beschreibbaren Workspace. openat2 verwendet RESOLVE_BENEATH, NO_SYMLINKS, NO_MAGICLINKS und NO_XDEV. Es gibt keinen Rückfall auf normales Pfad-Öffnen bei fehlender Kernelunterstützung. Die syscall-Nummer ist für x86_64 und AArch64 hinterlegt; andere Architekturen werden abgewiesen.

Zunächst öffnet O_PATH den Inode ohne Geräte-/FIFO-I/O. fstat akzeptiert nur reguläre Dateien mit genau einem Hardlink. Der zweite Zugriff erfolgt über den gepinnten /proc/self/fd-Eintrag, mit Identitätsvergleich. Vor und nach dem begrenzten Lesen werden Größe, Zeitstempel und Linkzahl geprüft; ein optionaler SHA-256-Digest wird verglichen. Der Dateideskriptor bleibt bei Umbenennung der Wurzel gültig. Schutz gegen beliebige bösartige gleichzeitige Schreibzugriffe erfordert zusätzlich administrativ erzwungene Schreibexklusivität; diese ist noch nicht vorhanden. Keine Host-Schreib-/Lösch-/Patch-Operationen.

Der Unix-Listener bindet nur in einem vorprovisionierten, agent-eigenen Verzeichnis ohne fremde Schreibrechte. Die Bindung erfolgt über den gepinnten Directory-FD. Bestehende Dateien werden nicht gelöscht; Socket-Modus 0600/0660, Eigentümer/Gruppe und Inode werden geprüft. Der Listener startet keinen Serverloop und lehnt Root ab. Auf akzeptierten AF_UNIX/SOCK_STREAM-Verbindungen liefert SO_PEERCRED die vom Kernel ermittelten PID/UID/GID. UnixPeerVerifier mappt die UID auf einen konfigurierten ActorId; Client-JSON und unbekannte UIDs sind keine Identität.

| Lokaler Nachweis | Ergebnis |
| --- | --- |
| Reguläre Datei / erwarteter Digest / Root-FD-Pinning | Bestanden |
| Absolute und relative Ausbruchspfade, Symlinks, Hardlinks, FIFO, Socket, Verzeichnis, Übergröße | Abgewiesen |
| Nicht unterstützte openat2-Architektur | Kein Fallback |
| Socketpair und akzeptierte Unix-Verbindung | Kernel-Credentials beobachtet |
| Unix-Listener als nobody | Modus/Verbindung/Cleanup bestätigt; bestehende Datei bleibt erhalten |
| Root- und unbekannte Identitäten | Abgewiesen |

## 04 | Autorisierungsgrenze und Aktionsumfang

BoundaryAuthorizer lädt Projekt, Policy, Task und gespeicherten Intent innerhalb einer Transaktion. Er fordert eine strikte PolicyEngine, prüft aktuelle Version, Rolle, Projekt, Limits, Task-Zustand RUNNING, exakte Aktion im Plan und exakte Intent-Bindung. Bei REVIEW muss die Freigabe verbraucht, noch gültig, nicht widerrufen und an Actor, Projekt, Aktion, Digest und Policy-Version gebunden sein. Die Autorisierungsevidenz wird kanonisch aus diesen Angaben und Limits neu berechnet. Für BUILD/TEST ist exakt ein registriertes argv-Profil erforderlich.

Der LinuxExecutionAdapter verbietet Root, prüft die registrierte Projektwurzel und beansprucht die Action-ID prozesslokal genau einmal. Er speichert nur beobachtete Ergebnisse, gebunden an Action-Digest und Autorisierungsevidenz. Bei Fehlern gibt er eine redigierte SandboxUnavailable-Exception aus; der bestehende Orchestrator behandelt unbestätigte Ausführung als UNKNOWN. inspect liefert nur eine exakte beobachtete Übereinstimmung. stop meldet niemals einen Erfolg ohne Beleg; der synchronen Schnittstelle fehlt ein authentifizierter Live-Job-Handle.

| Aktion | Status in v0.6.0 |
| --- | --- |
| READ_FILE | Unprivilegierter Zugriff auf registrierten Root-FD; Ergebnis enthält Hash, nicht Rohdaten für die KI |
| SYSTEM_STATUS | Minimale Kernel-/Architektur-/Python-/CPU-Fakten, Ergebnis-Digest |
| BUILD / TEST | Policy und Profil überprüft; Adapter verweigert Dispatch bis sicherem Worker-IPC |
| APPLY_PATCH / DELETE / RESTORE | Verweigert; konflikt- und race-sichere Host-Schreibadapter später |
| GIT_COMMIT / GIT_PUSH | Verweigert im Linux-Adapter; keine Git-Schlüssel im Worker |
| PACKAGE_INSPECT / MODEL_CONTEXT | Nicht im Linux-Adapter implementiert; spätere Fachadapter |

Replay-Schutz besteht bisher nur pro Prozess. Ein Neustart darf nicht als sichere Freigabe zum erneuten Ausführen interpretiert werden. Durable Intent/Approval/Audit und projektweite Sperren müssen mit v0.8.0 und Integration technisch nachgewiesen werden.

## 05 | Worker, Namespace- und Ressourcenentwurf

SandboxWorker ist ein separates experimentelles Modul. Vor jedem Start müssen tatsächliche UID/GID der unprivilegierten Worker-Identität entsprechen; Agent und Worker haben verschiedene UIDs. Bubblewrap und Bootstrap-Interpreter müssen administrativ kontrolliert, nicht setuid/setgid und nicht gruppen-/weltbeschreibbar sein. Rootfs und Snapshot liegen unter den festen Admin-Pfaden /var/lib/sofia/worker-images/ bzw. /var/lib/sofia/worker-inputs/. Keine eingebetteten Submounts. Snapshot-Einträge: root-eigen, nicht fremdbeschreibbar, reguläre Dateien/Verzeichnisse, keine Links; maximal 10.000 Einträge und 256 MiB. Ein sortiertes Manifest aus Pfad, Typ, Mode, Größe und SHA-256 wird gegen die konfigurierte Prüfsumme geprüft. Diese ersetzt keine Geheimnisprüfung; Administrator muss Inhalte auditieren. Rootfs-Inhalt wird nicht vollständig gehasht.

Ein neuer Job-cgroup-Knoten erhält CPU-, Memory-, Swap- und PID-Limits. Alle geschriebenen Werte werden zurückgelesen; cgroup.kill und ein leerer Anfangszustand sind Pflicht. Ein festes Python-Bootstrap startet mit -I -S, bereinigtem Environment, no_new_privs und einzigem zusätzlichen FD cgroup.procs. Es schreibt die eigene PID vor execve von Bubblewrap in den Job und schließt den FD. Kein shell=True, keine sudo- oder unsichere Ersatzroute.

Bubblewrap fordert explizit User-, PID-, Network-, IPC-, UTS- und cgroup-Namespaces (Mount-Namespace durch Bubblewrap), deaktiviert weitere User-Namespaces, entfernt Capabilities, setzt eine neue Session und clearenv. Rootfs und geprüfter Input sind read-only gemountet; nur /work erhält eine size-begrenzte private tmpfs. /proc und minimales /dev werden neu angelegt. Der Rootfs-Einstieg kopiert den Input in /work/project und startet das gepinnte argv ohne Shell. Die Toolchain selbst gilt als untrusted Workload; ein erlaubtes make ist kein Sicherheitsnachweis.

| Grenze | Umsetzung / Status |
| --- | --- |
| RAM / Swap | memory.max, memory.swap.max=0, memory.oom.group=1; echte Durchsetzung ausstehend |
| CPU / Prozesse | cpu.max und pids.max; echte Durchsetzung ausstehend |
| Zeit / Ausgabe | Monotonic-Deadline, selectors, begrenzter SHA-256-Output; lokale synthetische Tests bestanden |
| Arbeitsdaten | /work-tmpfs size; kein permanenter Export; Gesamtspeicher über cgroup begrenzt |
| Cleanup | Launcher beenden, cgroup.kill schreiben, populated=0 beobachten; unklare Bereinigung -> Fehler/UNKNOWN |

Ausgabe wird nur als Digest und Bytezahl gespeichert. Ein Exit 0 belegt lediglich einen beobachteten Prozessabschluss, nicht die fachliche Abnahme eines Builds. Nichtnull-Exit wird konservativ ERROR, weil auch Sandbox-Setup fehlschlagen kann. Kein Nachweis einer vollständigen Sandbox-Isolation ohne Live-Tests.

## 06 | Gentoo-Provisionierung und sichere Diagnose

Auf dem vorhandenen Gentoo-Server werden zunächst nur read-only Diagnose und die normale Testsuite ausgeführt. Die Befehle installieren keine Pakete, verändern keine systemd-Units, sysctls oder cgroups und starten keine Sandbox.

```sh
cd ~/git/sofia-agent
python --version
PYTHONPATH=src python -m sofia.infrastructure.linux
python -m pytest -q
```

Preflight meldet Linux-Kernel, Python, Architektur, nonroot, openat2, Namespace-Handles, cgroup v2, Bubblewrap und systemd-Runtime. Vorhandene Handles sind keine Garantie, dass ein unprivilegierter Benutzer neue Namespaces erzeugen darf. `execution_enabled` bleibt false. Ziel ist Gentoo mit systemd und Python 3.14.11. Mindestversion 3.11 bleibt ein Vertrag, nicht auf allen Versionen getestet.

Für die spätere Test-VM muss der Administrator getrennte Dienstkonten sofia / sofia-worker ohne sudo provisionieren, eine minimale root-eigene Toolchain und freigegebenen synthetischen Input erstellen, einen delegierten cgroup-v2-Unterbaum mit CPU/Memory/PID-Controllern und separatem Supervisor-Leaf konfigurieren. Ein systemd-Dienst benötigt mindestens User, Group, NoNewPrivileges, Delegate, KillMode=control-group und UMask=0077. Die endgültige Unit und der Prozesskanal bleiben offen. Keine generische privilegierte systemd-run-Schnittstelle.

Detaillierte Voraussetzungen und VM-Vertrag: deployment/gentoo/README.md. Die opt-in Suite ist nur in einer Wegwerf-VM mit exakt dem bereitgestellten worker_probe.py, synthetischem Host-Canary, geprüfter Rootfs und delegierten cgroups zulässig. Sie wird ohne SOFIA_ISOLATION_VM=1 automatisch übersprungen. Auf dem Gameserver noch keine Live-Isolation starten.

## 07 | Testbericht und offene Nachweise

| Testgruppe | Ergebnis |
| --- | --- |
| Domain / Application / Security v0.5.0 | 230/230 bestanden, unveränderte Tests |
| Linux-Standardtests | 84/84 bestanden |
| Gesamtsuite (Root im Testcontainer) | 314 bestanden, 3 übersprungen |
| Gesamtsuite (unprivilegiert nobody) | 314 bestanden, 3 übersprungen |
| VM-Visibility / Timeout inkl. Nachkommen / Output | 0/3 durchgeführt; ausdrücklich ausstehend |
| Syntax / Architekturimporte | OK |
| Coverage gesamt (nobody) | 88 % kombiniert; 2033 Statements, 171 nicht abgedeckt, 496 Branches, 66 partiell |
| Sandbox-Modul (nobody) | 45 %; tatsächlicher Startpfad ungeprüft |

Echte lokale Kerneltests umfassen openat2, gepinnte Dateien und SO_PEERCRED. Bounded Output und Timeout wurden mit festem, harmlosen Python-Testprozess beobachtet. cgroup.kill/populated-Fehlerpfade wurden mit regulären Testdateien simuliert; dies ist keine Kernel-cgroup-Abnahme. Der echte Worker wurde bewusst nicht gestartet. Sicherheitskritische Teile mit unzureichender Coverage bleiben Abnahmeblocker.

Die optionale VM-Suite prüft synthetischen Host-Canary, Umgebungsvariable, read-only Mounts, fehlende Host-Netzinterfaces, tmpfs, Ausgabeüberschreitung und Timeout mit Nachkommen. CPU/RAM/PID-Exhaustion, echte Worker-Provisionierung, Recovery nach Supervisor-Crash, persistenter Replay und Worker-IPC benötigen zusätzliche Abnahmetests. Keine Aussage über Schutz gegen Kernel-Lücken oder kompromittierte Toolchains.

Der vollständige maschinenlesbare Testlauf mit Versionsangaben und Coverage-Report befindet sich in docs/linux/v0.6.0/Testbericht.txt. Die Gentoo-Tests mit Python 3.14.11 sind nach Übernahme separat auszuführen; v0.5.0 bestand dort 230 Tests laut Auftraggeber.

## 08 | Traceability – Sicherheitsabnahme SEC01–SEC15

| ID | v0.6.0-Nachweis / offene Systemabnahme |
| --- | --- |
| SEC01 | Host-Dateipfade: echte relative Read-only-Tests; vollständige Worker-Dateigrenze offen |
| SEC02 | Symlink/Hardlink-Ausbruch lokal abgewiesen; Live-Mount-Grenze offen |
| SEC03 | Root-/UID-/Profil-Verweigerung; reale Capabilities/Namespace-Provisionierung offen |
| SEC04 | Unveränderte typisierte Policy-/Plan-Regression; Raw-Decoder und KI-Provider offen |
| SEC05 | Unveränderter Kontext-/Prompt-Injection-Schutz; echte Egress-Kette offen |
| SEC06 | Memory-cgroup-Konfiguration; echte Speichergrenzentests offen |
| SEC07 | Timeout/Output lokal; cgroup-Nachkommen-Cleanup in VM ausstehend |
| SEC08 | Exakte Intent/Approval-Prüfung am Linux-Adapter; durable Autorisierung offen |
| SEC09 | Prozesslokale Replay-Prüfung; persistente atomare Sperre offen |
| SEC10 | Clean env und minimaler Rootfs geplant; Live-Secret-Isolation offen |
| SEC11 | Expliziter Network-Namespace im argv; tatsächliche Isolation/TLS offen |
| SEC12 | Bestehende typisierte Audit-Verträge; geschützte persistente Protokolle offen |
| SEC13 | Keine Host-Schreiboperationen; Crash-/Recovery-Integration offen |
| SEC14 | Dateipinning/Hash; echte Mehrprozess-Lease und konfliktfeste Host-Änderung offen |
| SEC15 | Bestehende Budgetregeln; echte Providerabrechnung offen |

FR01/02/04/05/06/10/11/12/13 und NFR01/02/04/07/08/09/11/12/14 werden auf Adapter-, Vertrags- oder Primitivenebene adressiert. Die 35-Anforderungs-RTM aus SA-SRS-001/SA-SAD-002 bleibt Grundlage; keine zusätzlichen vollständigen Systemabnahmen behauptet. FR03/09/15 bleiben produktiv offen, ebenso KI-Provider und Persistenz. Alle realen SEC01–SEC15-Abnahmetests sind weiterhin offen.

## 09 | Übergabe, Entscheidungen und Freigabegrenzen

Entwurfsentscheidungen: Bubblewrap statt direkt selbst implementierter Mount-Namespaces; cgroups v2 statt alleiniger rlimits; read-only Root-FDs mit openat2; administrativ kuratierte Snapshots statt Live-Host-Bind; synchroner Supervisor ohne produktives IPC; kein permanenter Artefaktexport. Die Auswahl wurde ohne separate Technologiefreigabe getroffen. Alternatives stärkeres VM-Backend bleibt möglich.

Nicht fertig: authentifizierter Agent/Worker-Kanal samt Framing, DTOs und Policy-/Snapshot-Bindung; systemd-Unit und Kontenprovisionierung; echte Namespace-/cgroup-Abnahme; persistenter Replay, Audit und Crash-Recovery; sicherer Host-Schreibadapter, Artefaktexport und produktive Abbruchidentität. Keine produktive Ausführung bis alle Gates erfüllt sind. Eine isolierte Test-VM ist dem Gaming-Server für erste Live-Tests vorzuziehen.

Übernahme im sauberen Git-Arbeitsverzeichnis auf develop: zuerst Ausgangscommit prüfen, `git apply --check` und erst dann `git apply --index` für den v0.6.0-Draft-Patch; alle sechs SHA256SUMS aus docs/releases prüfen. `git diff --cached --check`; Standardtests und read-only Preflight ausführen. Nach Freigabe `git commit -S -m "feat: add v0.6.0 linux infrastructure"`, `git verify-commit HEAD` und `git push origin develop`. Kein automatischer Push durch den Agenten.

Nächster Roadmap-Meilenstein v0.7.0: KI-Integration über Provider-Port und kontrollierte Datenfreigaben, weiterhin ohne produktive Worker-Aktivierung. Live-Ausführungsfreigabe erfordert darüber hinaus v0.8.0-Persistenz, Integration und Sicherheitsabnahme.

Technische Referenzen (abgerufen 13.12.2026): Bubblewrap-Handbuch: https://github.com/containers/bubblewrap/blob/main/bwrap.xml ; Linux-Kernel-Dokumentation cgroup v2: https://docs.kernel.org/admin-guide/cgroup-v2.html . Repository-Spezifikation: SA-SRS-001, SA-SAD-002, SA-DOM-003, SA-APP-004, SA-SEC-005.
