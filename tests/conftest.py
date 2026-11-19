from collections.abc import Iterator

import pytest

from tests import backends, netguard


def pytest_configure(config: pytest.Config) -> None:
    """Before any test module is imported: refuse to bind non-loopback addresses."""
    netguard.install()


@pytest.fixture(params=backends.BACKENDS)
def each_backend(request: pytest.FixtureRequest) -> Iterator[None]:
    """Run a test once per storage backend; new_store() follows the current one."""
    backends.kind = request.param
    yield
    backends.kind = "memory"
    while backends.opened:
        backends.opened.pop().close()
