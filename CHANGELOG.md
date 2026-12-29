# Changelog

Le versioni seguono [Semantic Versioning](https://semver.org/lang/it/).

## [Unreleased]

## [0.1.0] - 2026-12-29

Prima versione.

### Added

- Ambienti YAML validati e catalogo dei controlli (`catalog`).
- Pianificazione senza richieste al bersaglio (`plan`), con ambito, permessi ed effetti dichiarati, in testo o JSON.
- Esecuzione di quattro controlli HTTP esterni (`run`): header, cookie, CORS ed esposizioni.
- Report salvati su file e rilettura di un'esecuzione (`show`).
- Nuovo test dopo una correzione (`retest`), con confronto dei problemi fra le due esecuzioni.

[Unreleased]: https://github.com/justutils/lazypen/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/justutils/lazypen/releases/tag/v0.1.0
