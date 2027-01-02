"""pytest-bdd bindings for @ci-tagged scenarios in features/library-api.feature."""

from pathlib import Path

import pytest
from pytest_bdd import given, parsers, scenario, then, when

from fw_audit import analyze
from fw_audit.api import AnalyzeResult

REPO_ROOT = Path(__file__).resolve().parents[2]

pytestmark = pytest.mark.ci

@scenario(
    "../../features/library-api.feature",
    "analyze returns structured listeners without writing artifacts",
)
def test_library_api_analyze_ci():
    """Bound @ci Gherkin scenario for functional CI."""


@pytest.fixture
def context():
    return {}


@given(parsers.parse('fixture export "{path}"'))
def fixture_export(context, path):
    context["fixture"] = (REPO_ROOT / path).resolve()


@when("the consumer calls `analyze(<fixture>)`")
def call_analyze(context, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    context["output_dir"] = tmp_path
    context["result"] = analyze(context["fixture"])


@then("the result is an AnalyzeResult with listeners including tcp/22 and tcp/80")
def check_analyze_result(context):
    result = context["result"]
    assert isinstance(result, AnalyzeResult)
    ports = {(ln.protocol, ln.port) for ln in result.listeners}
    assert ("tcp", 22) in ports
    assert ("tcp", 80) in ports


@then("`result.to_dict()` includes summary and listeners")
def check_to_dict(context):
    payload = context["result"].to_dict()
    assert "summary" in payload
    assert "listeners" in payload


@then("no files are written under the caller's output directory")
def no_output_files(context):
    assert list(context["output_dir"].iterdir()) == []