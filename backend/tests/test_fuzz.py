"""The fuzzer runs inside the test suite, so a crash it finds breaks the build."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import fuzz  # noqa: E402


def test_the_fuzzer_harness_has_a_valid_baseline():
    assert fuzz.check_baseline() == []


def test_no_fuzz_input_crashes_a_parser():
    result = fuzz.run(iterations=800, seed=11)
    assert result["failures"] == []
    mrt = result["stats"]["mrt"]
    assert mrt["read_clean"] + mrt["refused"] == 800
    assert mrt["records"] >= 800, "every input must reach the record loop"
    assert mrt["differing"] > 0, "mutations must change what the reader sees"
    assert result["stats"]["scenario"]["accepted"] > 0
    assert result["seconds"] < 20
