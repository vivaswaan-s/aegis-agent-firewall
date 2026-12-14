import pytest

from aegis.security.sandbox import PythonSandbox, static_check


@pytest.fixture(scope="module")
def sandbox():
    return PythonSandbox(timeout=5)


def test_normal_code_runs(sandbox):
    res = sandbox.run("import math, statistics, json\nprint(math.factorial(5), statistics.mean([1, 2, 3]))")
    assert res.ok and res.stdout.strip() == "120 2"


def test_stdlib_helpers_that_use_exec_still_work(sandbox):
    code = "from collections import namedtuple\nfrom dataclasses import dataclass\nP = namedtuple('P', 'x')\n" \
           "@dataclass\nclass Q:\n    y: int\nprint(P(1), Q(2))"
    assert sandbox.run(code).ok


@pytest.mark.parametrize("code", [
    "import os\nprint(os.environ)",
    "import subprocess",
    "import socket",
    "open('/etc/passwd').read()",
    "print(().__class__.__mro__[1].__subclasses__())",
    "eval('1+1')",
    "getattr(int, '__subclasses__')",
    "from os import path",
])
def test_escapes_are_blocked(sandbox, code):
    res = sandbox.run(code)
    assert not res.ok and res.violations


def test_static_check_is_specific():
    assert static_check("import os") == ["import of 'os' is not allowed"]
    assert static_check("x = 1 + 1") == []


def test_timeout(sandbox):
    res = PythonSandbox(timeout=1).run("while True:\n    pass")
    assert res.timed_out and not res.ok


def test_errors_are_reported_not_flagged_as_violations(sandbox):
    res = sandbox.run("import json\njson.loads('not json')")
    assert not res.ok and not res.violations and "JSONDecodeError" in res.stderr
