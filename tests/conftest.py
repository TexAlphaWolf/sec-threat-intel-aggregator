from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from intelagg import demo, pipeline
from intelagg.store import Store


@pytest.fixture(scope="session")
def demo_data(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The demo feeds, stored: two snapshots per feed."""
    data = tmp_path_factory.mktemp("demo")
    demo.write(data)
    with Store(data / "intel.db") as store:
        results = pipeline.rebuild(store, data)
    assert not [r for r in results if r.status == "failed"]
    return data


@pytest.fixture()
def store(demo_data: Path) -> Iterator[Store]:
    s = Store(demo_data / "intel.db", readonly=True)
    yield s
    s.close()
