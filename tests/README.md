# tests

`python -m pytest -q` aus dem Repository-Stamm. `unit/` enthält Domain-, Application- und reine Security-Prüfungen. `integration/` verbindet die Anwendung mit transaktionalen In-Memory-Adaptern und dem strikten Security-Gateway. Keine echte Shell und kein Netzwerk. `security/test_linux_infrastructure.py` prüft echte lokale Kernel-Primitiven sowie kontrollierte synthetische Prozesse; keine echte Worker-Isolation. Drei VM-Tests sind standardmäßig übersprungen (siehe deployment/gentoo/README.md). Optional: `python -m coverage run --branch --source=sofia -m pytest -q` und `python -m coverage report -m`.

`unit/test_model_contracts.py` und `integration/test_model_provider.py` testen den KI-Provider mit simuliertem Transport; keine echten Schlüssel, keine realen Modellaufrufe und keine API-Kosten. HTTPSConnection wird in Transporttests ersetzt. Die drei Live-VM-Tests bleiben standardmäßig deaktiviert.
