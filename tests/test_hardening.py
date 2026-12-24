import pytest
from piiredactor.engine import redact

@pytest.mark.parametrize('text,kind,secret', [
    ('ssn 123 45 6789','SSN','6789'), ('ssn 123456789','SSN','6789'), ('ssn 123\u201145\u20116789','SSN','6789'),
    ('ssn \uff11\uff12\uff13-45-6789','SSN','6789'), ('ssn 12\u200b3-45-6789','SSN','6789'), ('ssn_123-45-6789x','SSN','6789'),
    ('card 4111 1111 1111 1111','CREDIT_CARD','1111'), ('card 4111111111111111','CREDIT_CARD','1111'),
    ('a.b@example.co.uk','EMAIL','example'), ('call (212) 555-0147 now','PHONE','0147'), ('+44 212 555 0147','PHONE','0147')])
def test_variants_are_removed(text, kind, secret):
    r = redact(text)
    assert not r['ok'] and f'[{kind}]' in r['redacted'] and secret not in r['redacted']

def test_findings_never_contain_the_data():
    assert '6789' not in str(redact('ssn 123-45-6789')['findings'])

def test_surrounding_text_is_kept_and_overlaps_do_not_corrupt():
    assert redact('x 123-45-6789 y a@b.com z')['redacted'] == 'x [SSN] y [EMAIL] z'
    assert redact('version 1.2.3, year 2026')['ok']

def test_long_input_is_fast():
    redact('a' * 200000 + '@'); redact('1 ' * 100000)
