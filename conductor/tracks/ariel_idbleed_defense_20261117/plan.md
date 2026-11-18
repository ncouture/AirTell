# Implementation Plan: ARIEL Neurosymbolic Privacy Entailment & IDBLEED Link-Layer Defense Blueprint

## Phase 1: Wave 1 Core Subsystems [checkpoint: 06137e3]
- [x] Task: Implement `src/airtell/ariel/` neurosymbolic Contextual Integrity entailment engine (`models.py`, `ontology.py`, `solver.py`, `domains.py`, `evaluation.py`) and `tests/test_ariel_engine.py` [e1509b6]
- [x] Task: Implement modular `src/airtell/idbleed/` verification subpackage (`models.py`, `evaluators.py`, `orchestrator.py`, `analyzer.py`, `__init__.py`) with `run_idbleed_protocol_checks()` and unit test suites (`tests/test_idbleed_models.py`, `tests/test_idbleed_evaluators.py`) [06137e3]
- [x] Task: Implement `src/airtell/defense/` (`monitor.py`, `coupling.py`, `gateway.py`) and `tests/test_defense_gateway.py` [0f84995]

## Phase 2: Package Exports, Unified CLI & UI Separation
- [x] Task: Re-export the 14 public IDBLEED verification symbols from `airtell.idbleed` in `src/airtell/sidechannel/__init__.py`
- [x] Task: Add `ariel` (`entailment`), `idbleed-verify` (`idbleed`), and `defense-gateway` (`gateway`) subcommands in `src/airtell/cli.py`, update `VALID_COMMAND_PREFIXES` in `src/airtell/scripts/check_docs.py`, and validate via `tests/test_idbleed_cli.py`
- [x] Task: Maintain CLI-only UI separation for ARIEL, IDBLEED, and defense operations while preserving the 6-view `NAVIGATION_VIEWS` Material Design v3 dashboard baseline in `app/`

## Phase 3: Blueprint Documentation, Conductor Track & E2E Verification
- [x] Task: Author `docs/ariel_idbleed_blueprint.md` and link across `docs/index.md`, `docs/CLI.md`, and `README.md`
- [x] Task: Register `ariel_idbleed_defense_20261117` in `conductor/tracks.md`
- [x] Task: Add E2E and cross-package integration suites (`tests/e2e/test_idbleed_e2e.py`, `tests/test_ariel_idbleed_integration.py`) and pass all repository quality gates (`ruff`, `check_docs.py`, `pytest -W error`, `airtell idbleed-verify --selftest`)

## Git & Branch Traceability
- **Feature Branch**: `feat/ariel-idbleed-defense-blueprint`
- **Merged Wave 1 Commits**:
  - `swarm/ariel` (`e1509b65d15788a25d236572a217e5f0cc4f056c`)
  - `swarm/idbleed` (`06137e344108aff587c56f8304b5b8cb8b77c62e`)
  - `swarm/gateway` (`0f8499578a669ac51ee1e91341a3b9ebcb10a1ef`)
