# tests

`python -m pytest -q` aus dem Repository-Stamm. `unit/` enthält Domain-, Application- und reine Security-Prüfungen. `integration/` verbindet die Anwendung mit transaktionalen In-Memory-Adaptern und dem strikten Security-Gateway. Keine echte Shell, kein Netzwerk, kein Gentoo-Sandbox-Test. Optional: `python -m coverage run --branch --source=sofia -m pytest -q` und `python -m coverage report -m`.
