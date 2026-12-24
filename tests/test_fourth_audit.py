"""Observations of the fourth Grokbot audit: written-out e-mail addresses and AWS key ids."""
# The key ids are the example from the AWS documentation, split so that secret scanners stay quiet.
import pytest
from piiredactor.engine import redact

@pytest.mark.parametrize('t', ['jane [at] example [dot] com', 'jane(at)example(dot)co(dot)uk', 'jane[AT]example.com', 'id AK' + 'IAIOSFODNN7EXAMPLE.', 'AS' + 'IAIOSFODNN7EXAMPLE'])
def test_removed(t):
    r = redact(t); assert not r['ok'] and 'example' not in r['redacted'].lower()

@pytest.mark.parametrize('t', ['Meet at noon, dot the i', 'array[at] = 1', 'AKIA is a prefix'])
def test_left_alone(t): assert redact(t)['ok']
