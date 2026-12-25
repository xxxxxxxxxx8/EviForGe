"""A browser says by itself where a request comes from. The test client has to be told."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(scope="session", autouse=True)
def like_our_pages():
    plain = TestClient.__init__

    def start(self: TestClient, *args, headers: dict[str, str] | None = None, **more) -> None:
        plain(self, *args, headers={"X-EviForge": "1", **(headers or {})}, **more)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(TestClient, "__init__", start)
        yield
