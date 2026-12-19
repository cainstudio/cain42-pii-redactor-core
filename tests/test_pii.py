from piiredactor.engine import redact
def test_redact():
    r=redact('email a@b.com ssn 123-45-6789')
    assert '[EMAIL]' in r['redacted']
    assert '[SSN]' in r['redacted']
    assert r['ok'] is False
