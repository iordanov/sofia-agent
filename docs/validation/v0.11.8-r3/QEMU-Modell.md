# Sofia Agent v0.11.8-r3 – QEMU 11.1.4 und Generic Profile v4

15. Dezember 2026 · Statisches Ergebnis für q35, TCG, qemu64, zwei vCPUs

**Entscheidung**
Die sichtbaren Auswahlbedingungen der untersuchten Routinen sind mit dem abgeleiteten Basismodell vereinbar. Für das aktuelle Profil ergibt sich aus diesen Stellen kein weiterer konkreter Neubauauftrag. Eine vollständige Pfadprüfung, eine Messung des tatsächlich installierten Emulators und die Laufzeitabnahme stehen aus.

## Nachweise

Das 241.833 Byte große ZIP hat SHA256 e41d3a1f5f0407a70801393eac84e4996fdaa71eb554473a069708e41d2d52c7. Der Abgleich der enthaltenen Prüfsummen, die CRC-Prüfung und die Prüfung auf doppelte Namen bestanden. VERSION nennt 11.1.4. Der Inhalt von target/i386/cpu.c entspricht der gemeldeten SHA256 2477a375dd146ef98c373f47c64a9061d0d0ae2bfc8928b029e081b1e1812789. Der Manifest-Eintrag nennt 141.844.288 Bytes für das Quellarchiv. Die Signaturprüfung und der Abgleich des gesamten Tarballs stammen aus dem lokalen Protokoll. Das ZIP enthält eine Auswahl aus den Quellen.

## Ableitung

- target/i386/cpu.c, Zeilen 875–878 und 3545–3563. PPRO_FEATURES = 0x0781abfd. Enthalten sind FP87, DE, PSE, TSC, MSR, MCE, CX8, PGE, CMOV, PAT, FXSR, MMX, SSE, SSE2, PAE, SEP und APIC. qemu64 ergänzt MTRR, CLFLUSH, MCA und PSE36. Die Bitnummern stammen aus target/i386/cpu.h ab Zeile 746.
- hw/i386/pc_q35.c, Zeilen 70–74, 195, 349–351 und 355–391. q35 ist hier der Alias von pc-q35-11.1. Die Klasse setzt Modellversion 1 und reicht sie an x86_cpus_init weiter. Die Implementierung dieser Funktion fehlt in der Auswahl. Die Basisliste betrifft IOMMU und ROM-Einstellungen. Die in hw/i386/pc.c ab Zeile 151 sichtbaren Änderungen an Familie, Modell und Stepping gehören zu pc_compat_6_0. Für die ausgewählte Klasse bleibt die Definition AMD 15/107/1 maßgebend.
- target/i386/tcg/tcg-cpu.c, Zeilen 212–230. Die lokale TCG-Vorgabe deaktiviert VME. target/i386/cpu.c, Zeilen 8456–8512, kopiert die Modellwörter und ergänzt HYPERVISOR. Die automatische Erweiterung um unterstützte Merkmale ist in Zeile 9724 an max_features gebunden. Die TCG-Masken beschreiben das emulierbare Angebot. Der Filter ab Zeile 9896 entfernt nicht unterstützte Anforderungen. Die Schnittmenge der untersuchten Modellbits mit den TCG-Masken für x86-64-Systememulation lässt diese Bits bestehen.
- Die Quellpfade ab 9745 und 10151 berücksichtigen die Threadzahl je Paket und AMD-Aliasbits. Das Profil legt mit -smp 2 die Zahl der vCPUs fest. Deshalb werden hier beide Topologiefälle getrennt dargestellt.

| Blatt und Register | Ein logischer Prozessor je Paket | Mehrere je Paket |
|---|---:|---:|
| 1 EDX | 078bfbfd | 178bfbfd |
| 1 ECX | 80002001 | 80002001 |
| 7.0 EBX | 00000000 | 00000000 |
| 80000001 EDX | 2193fbfd | 2193fbfd |
| 80000001 ECX | 00000005 | 00000007 |

Die Hexwerte sind aus den aufgeführten Quellpfaden berechnete Erwartungen ohne zusätzliche Überschreibungen. Blatt 1 ECX enthält SSE3, CX16 und HYPERVISOR. SSSE3, SSE4.1/4.2, PCLMULQDQ, AES, POPCNT, FMA, XSAVE und AVX fehlen. OSXSAVE wird hier ohne XSAVE nicht dynamisch ergänzt. Blatt 7.0 EBX enthält weder BMI1/BMI2 noch AVX2 oder AVX512F. ABM fehlt ebenfalls.

## Abgleich mit den 62 Positionen aus Generic Profile v4

| Datei | Folgerung für die untersuchte Stelle |
|---|---|
| Loader | In der Profilroutine ist die SSE-Alternative zu erwarten. |
| libc | Die untersuchte memcpy-Auswahl hat eine SSE2-Alternative. Andere Resolver bleiben separat zu prüfen. |
| libm | Für atan2 fehlen die angeforderten AVX- und FMA-Merkmale. Der SSE2-Zweig ist vorhanden. |
| libcrypto | Die geprüfte AES-GCM-Auswahl hat keine Modellgrundlage für VAES oder AES-NI. Der weitere Aufruferpfad und die Providerwahl bleiben offen. |
| liblzma | 0x80002001 AND 0x80202 ergibt 0. Die geforderten Bits fehlen. Beide CRC-Selektoren behalten die generische Adresse. |
| libzstd | 0 AND 0x108 ergibt 0. Der gezeigte Test auf BMI1 und BMI2 scheitert. Die Weitergabe des Flags an sämtliche Huffman-Aufrufe ist nicht vollständig verfolgt. |
| _blake2 | AVX und AVX2 sind beide 0. Die untersuchte Auswahl bei 0x2787/0x2793 führt zu Kennung 1. |
| _hmac | Die Featurekette scheitert bereits vor der AVX2-Auswahl. Das Variantenflag bei Offset 0x21 bleibt 0. |

## Offener Herkunftsabgleich

Im Ebuild stehen sechs Patchnamen in PATCHES, während evidence.json neun Kandidaten aufführt. Die Patchtexte fehlen im ZIP. Die Bezeichnung allein beweist weder Anwendung noch Wirkung. Das Begleitskript vergleicht die sechs Git-Blobs mit den gespeicherten Hashes, listet die Zielpfade und sucht die Übergabe der CPU-Modellversion im vollständigen Archiv. Es ändert keine Git-Konfiguration. Lokale Zusatzpatches oder eine Übereinstimmung des installierten Binärprogramms mit genau diesen Quellen sind damit noch nicht bewiesen.

Kein QEMU-Aufruf, kein Gaststart, keine Mounts und keine produktive Freigabe.
