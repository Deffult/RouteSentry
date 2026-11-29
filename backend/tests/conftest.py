# RouteSentry
# Author: Ahmed A. Ahmed (Mr.Deffult)
# GitHub: https://github.com/Deffult

import pytest
from starlette.testclient import TestClient

from app.main import create_app
from app.simulator import ATTACKS
from app.topology import DEFAULT


def all_scenarios():
    """Every valid (attack, attacker, victim prefix) on the default topology."""
    return [(a, att, prefix) for a in ATTACKS for att in DEFAULT.asns
            for prefix, origin in DEFAULT.origins.items() if att != origin]


@pytest.fixture
def client(tmp_path):
    with TestClient(create_app(str(tmp_path / "t.db"), ui_dir=None)) as c:
        yield c
