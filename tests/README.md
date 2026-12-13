# tests

`python -m pytest -q` aus dem Repository-Stamm. `unit/` enthält Domain-Regression und Application-Vertragsprüfungen. `integration/` verbindet den Application Core mit transaktionalen In-Memory-Adaptern; keine echte Shell, kein Netzwerk, kein Gentoo-Sandbox-Test. Optional: `python -m coverage run --branch --source=sofia.domain,sofia.application,sofia.adapters,sofia.bootstrap -m pytest -q` und `python -m coverage report -m`.
