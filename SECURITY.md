# Sicherheit

- Repository zunächst privat halten; keine Geheimnisse einchecken.
- API-Schlüssel, SSH-Schlüssel und lokale Konfiguration außerhalb der Versionsverwaltung speichern.
- Agent ohne Root-Rechte; Build- und Testprozesse getrennt isolieren.
- KI-Ausgaben gelten als Vorschläge, nicht als Berechtigungen. Standardmäßig verweigern; sensible Aktionen nur mit expliziter Freigabe.
- Keine unkontrollierten Netzwerkzugriffe aus Build- und Testprozessen.
- Sicherheitslücken zunächst vertraulich an den Repository-Inhaber melden.

Diese Regeln beschreiben den Entwurf und sind noch nicht technisch implementiert.
