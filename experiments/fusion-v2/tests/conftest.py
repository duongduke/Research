"""Shared fixtures: frozen artifacts loaded once, imports resolved to this directory."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

FUSION_ROOT = Path(__file__).resolve().parents[1]
REPO = FUSION_ROOT.parents[1]
for path in (FUSION_ROOT, REPO / "experiments" / "methods"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))


@pytest.fixture(scope="session")
def services():
    import cli

    return cli.Services()


@pytest.fixture(scope="session")
def v1_ctx(services):
    return services.ctx


@pytest.fixture(scope="session")
def cases_by_id(services):
    return {case["case_id"]: case for case in services.cases}


@pytest.fixture()
def run_case(services):
    """Run the coordinator for one pilot case -> (decision, result, request, knowledge)."""
    from adapters.benchmark import DEFAULT_CATALOG_VERSION
    from runtime.coordinator import Coordinator
    from runtime.executor import Executor
    from runtime.ledger import Ledger
    from cli import _allowed_paths

    counter = {"n": 0}

    def _run(case_id: str, *, providers=None, adapter=None, run_id=None, knowledge=None, request=None):
        counter["n"] += 1
        run_id = run_id or f"test-run-{counter['n']}"
        assessment_id = services.bridge.assessment_id(case_id)
        cve_id = services.bridge.case_view(assessment_id)["cve_id"]
        knowledge = knowledge or services.knowledge.get(cve_id)
        request = request or services.bridge.assessment_request(
            assessment_id, allowed_paths=_allowed_paths(knowledge), catalog_version=DEFAULT_CATALOG_VERSION
        )
        adapter = adapter or services.replay
        ledger = Ledger(run_id)
        coordinator = Coordinator(
            request=request,
            knowledge=knowledge,
            ledger=ledger,
            providers=providers or services.providers,
            executor=Executor(request, adapter, run_id, mode="offline"),
            replay_adapter=adapter,
            methods_ctx=services.ctx,
            bridge=services.bridge,
        )
        out = coordinator.run()
        return out.decision, out, request, knowledge

    return _run
