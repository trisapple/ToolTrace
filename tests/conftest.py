import pytest

from tooltrace.demo import build


@pytest.fixture(scope="session")
def demo_case(tmp_path_factory):
    return build(str(tmp_path_factory.mktemp("demo")))
