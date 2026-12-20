# Issue #50: Gate lets unknown severity pass

**Goal:** `--fail-on medium|high|critical` must treat advisories with unknown severity as tripping the gate and report how many unknown-severity findings tripped it.

## Files/Interfaces

- `src/vulnscout/pipeline.py`: `gate_failures` includes `advisory.severity == "unknown"` for medium/high/critical alongside rank-threshold findings; `kev`/`any` unchanged.
- `src/vulnscout/cli.py`: when failures include unknown-severity findings, gate message appends `({N} unknown severity)`; exit 1.
- `src/vulnscout/api.py`: gate dict gains `unknown` count for failures; `failed`/`count` unchanged.

## Tests (red first)

- Update `tests/test_gate.py`: unknown severity fails `medium`, `high`, `critical` (not just `any`).
- Add `tests/test_cli.py::test_cli_gate_reports_unknown_severity`: scanning seeded pyspark fixture with `--fail-on high` exits 1 and stderr contains `unknown severity`.
- Add `tests/test_api.py::test_api_gate_reports_unknown_count`: scanning pyspark with `fail_on=high` returns `gate.failed is True` and `gate.unknown >= 1`.

## Verification

Targeted red then green; full `pytest -q`.
