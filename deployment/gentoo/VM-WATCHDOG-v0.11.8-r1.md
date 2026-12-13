# Unabhängiger VM-Watchdog – v0.11.8-r1

Offline-Vertrag, kein installiertes systemd-Unit, kein D-Bus-Aufruf, kein `cgroup.kill` und kein QEMU-Start. `vm_cgroup.py` liefert eine überprüfbare Planstruktur, read-only Kernel-Beobachtung, Entscheidungslogik und ein persistentes, exklusives Vorab-/Binding-Journal. Das tatsächliche Einrichten und Ansteuern des unabhängigen Managers bleibt eine separate Live-Stufe. Der bestehende pidfd-Watchdog ist nur eine zusätzliche Kontrolle des direkten Kindes, keine alleinige Containment-Grenze.

## Identitäten und Reihenfolge

1. Unabhängiger Supervisor (eigener Nicht-Root-UID, nicht Agent, nicht QEMU-Dienst-UID) prüft den exakt freigegebenen VMContract, Kernel-/Initrd-/QEMU-Assets, Host-Runtime und frisch zufällige VM-ID. Er erfasst Host-Boot-ID und `CLOCK_BOOTTIME`-Startzeit (inklusive Suspend) und persistiert vor jedem Manager-Aufruf einen `WatchClaim` (0700-Verzeichnis, 0600-Datei, O_EXCL, fsync Datei und Verzeichnis). Die Startzeit deckt den gesamten Ablauf ab, nicht nur QEMU-Laufzeit.
2. Spätere privilegierte lokale Administrationsgrenze/PID1 erzeugt eine **einmalige** Service-Invocation und einen eigenen beibehaltenen Parent-Slice `sofia_vm_<vm-id>.slice`. Exakter Dienst `sofia-vm-<vm-id>.service`, `Slice` auf diesen Parent. Kein reuse/replace, keine Delegation an QEMU, kein `Restart`. Manager muss den Parent für die gesamte Evidenzphase aktiv und exklusiv halten. Kein fremder Prozess im Parent. Parent-Ereignis `populated` erfasst auch Nachkommen, selbst wenn `cgroup.procs` leer ist. Slice und Dienst werden getrennt geprüft. Wenn der Manager den Slice zu früh entfernt, ist die Abnahme **Quarantäne**, nicht Erfolg. Es gibt keine Identifizierung anhand einer nackten PID.
3. Vor dem tatsächlichen QEMU-exec (zukünftiger kontrollierter Start-Barrier) authentifiziert der unabhängige Supervisor die Manager-InvocationID, den exakten `ControlGroup`-Pfad und dessen Parent, Limits und cgroup-v2-Mount. Er bindet Parent-Identität `(st_dev, st_ino, mount_id)`, Boot-ID, InvocationID und Startzeit an den ursprünglichen Claim. `record_binding()` erzeugt eine zweite exklusive, synchronisierte Datei; Digest wird unabhängig ausserhalb der Controller-Domäne aufbewahrt. Kein Start bei fehlender Bindung. `inspect_watch()` verlangt exakten Claim, kanonisches Binding und separat erwarteten SHA256, liefert ausschließlich historische Evidenz. Keine Wiederaufnahme, auch bei korrekten Dateien. Host-Root, Manager, Supervisor-State und Schutz gegen vollständigen Rollback bleiben Vertrauensannahmen.
4. Supervisor außerhalb des Slice beobachtet unabhängig vom Controller mittels monotonic/boottime Deadline, Manager-Status und lesenden, gepinnten Parent-FDs. Keine frei wählbare PID, keine numerische Kill-Liste. cgroup-FD-Identität wird über `/proc/thread-self/fdinfo`, Kernel-Mountinfo und `fstat` verifiziert; feste Beobachtungsdateien read-only/no-follow, keine `cgroup.kill`-Datei im Lese-Allowlisting. `cgroup.events` wird vor/nach den Limits gelesen; wechselnde Beobachtung führt zu fehlender Evidenz. Snapshot ist kein atomarer Lease. Manager muss Migration und externe Prozessaufnahme ausschließen. `watchdog()` bewertet nur unabhängige, vertrauenswürdige Beobachtungen, nicht vom Gast oder Controller behauptete Felder.
5. Timeout, Controller-Ausfall, fehlgeschlagene Sitzung, eingefrorene oder manipulierte Limits und verbliebene Nachkommen liefern Stop-Anforderung für die **genau gebundene** Manager-Sitzung, sofern deren Identität und ein befüllter Parent verifiziert sind. Kein direktes Signal oder Schreibzugriff aus dem Modell. Der spätere Manager stoppt den Dienst mit control-group-Kill und nötigenfalls den exklusiven Parent; Supervisor verlangt anschließend nachgewiesenen inaktiven Dienst, nachweislich leeren retained Parent und vollständige externe Evidenz. Bei unbekannter/falscher Boot-/Invocation-/cgroup-Identität kein Kill fremder Prozesse; Quarantäne und administrative Abklärung. Keine automatische Wiederholung.

## Geplante feste systemd- und cgroup-Ressourcenparameter

| Eigenschaft | Wert / Zweck |
| --- | --- |
| Type / User / Group | exec / sofia-vm / sofia-vm |
| RuntimeMaxSec | exakt VMContract.host_seconds (10–600); sekundäre PID1-Frist ab Serviceaktivierung |
| TimeoutStartSec / TimeoutStopSec | 10 s / 5 s; end-to-end Deadline wird zusätzlich unabhängig geprüft |
| KillMode / SendSIGKILL / FinalKillSignal | control-group / yes / SIGKILL |
| Restart / Delegate | no / no |
| MemoryMax | 2147483648 Byte (2 GiB Host-Limit für 1 GiB Gast + Overhead) |
| MemorySwapMax / TasksMax | 0 / 128 |
| CPUQuota / CPUQuotaPeriodSec | 200 % / 100 ms -> cpu.max `200000 100000` |
| OOMPolicy | kill; real auf Service und Parent prüfen |
| NoNewPrivileges / ProtectControlGroups / PrivateNetwork | yes / yes / yes; Kompatibilität in separater Abnahme prüfen |
| Parent-Slice | gleicher Ressourcenrahmen; exklusiv bis nach der Evidenz aufbewahren |
| ExecStart | **nicht vorhanden**, absichtlich nicht ausführbarer Plan |

Der Plan ist kein D-Bus-Properties-Payload; in der späteren Adapterstufe muss die exakte systemd-Version, korrekte Property-Übersetzung und effektives Readback geprüft werden. `RuntimeMaxSec` allein begrenzt nicht die gesamte Provisionierung, deshalb externe Deadline ab Claim. Die realen Stop-Fristen und der unabhängige Supervisor müssen auch bei Controller-SIGKILL, nicht bei Manager-/Host-Kompromittierung, getestet werden. Ein regulärer Stop mit `populated=0`, exakter InvocationID, rechtzeitiger unabhängiger Bestätigung und vollständigen Limits erzeugt nur `EMPTY_EVIDENCE_ONLY`, nie `vm_destruction_verified=true`. Timeout/Controller-Ausfall bleibt Abnahmefehler selbst wenn später leere cgroup festgestellt wird. Die bereits vorhandene Gast-C01–C10-Evidenz muss separat geprüft werden.

## Verbindliche offene Live-Positionen (vor C01–C10)

| ID | Erwarteter Nachweis | Stand r1 |
| --- | --- | --- |
| H01 | Unabhängig geprüfter vollständiger Host-Runtime-Digest inkl. Loader, Libraries, Firmware und QEMU-Profile | Kandidatenprobe, offen |
| H02 | Dedizierte Supervisor- und QEMU-Identität, Manager-Grenze ohne generische D-Bus-/Root-Rechte | Konzept, offen |
| H03 | Persistenter Start-Claim und tatsächliche InvocationID-/Parent-Bindung vor Exec | Offline-Journal getestet, Live offen |
| H04 | Wirklich systemd-verwaltete, nicht delegierte Cgroup mit festen Limits und Parent-Retention | Read-only bestehende Hierarchie; dedizierte Gruppe offen |
| H05 | Reale Deadline, Controller-SIGKILL, OOM, PID-/CPU-/RAM-Grenzen, Nachkommen | Entscheidungssimulation; Live offen |
| H06 | Vollständiger Kill und `populated=0` des exklusiven retained Parents, keine Wiederaufnahme | Modell und Negativfälle; Live offen |
| H07 | Unabhängig geprüfter bootfähiger Kernel und vollständige Basis-Runtime, sichere Gast-init-/Shutdown-Implementierung | Fragment und Formatbuilder; tatsächliche Assets offen |
| H08 | Separate Nutzerfreigabe zur konkreten Wegwerf-VM, Start-/Gast-Gates und vollständiger Manageradapter reviewed | Nicht erteilt, gesperrt |

Keine H-Position und keine C01–C10-Position wird durch die Offline-Tests allein als real bestanden gewertet. Kein produktiver Go.
