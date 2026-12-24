"""Pattern-based redaction. It finds common formats only; a clean result does not mean the text holds no personal data."""
from __future__ import annotations
import re, unicodedata

_SEP = r'[ .\-/]?'
_AT, _DOT = r'\s{0,3}[\[({]\s?at\s?[\])}]\s{0,3}', r'(?:\.|\s{0,3}[\[({]\s?dot\s?[\])}]\s{0,3})'
PATTERNS = [
    ('EMAIL', re.compile(rf'(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{{1,64}}{_AT}[A-Za-z0-9-]{{1,63}}(?:{_DOT}[A-Za-z0-9-]{{1,63}}){{1,5}}', re.I)),
    ('ACCESS_KEY', re.compile(r'(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])')),
    ('EMAIL', re.compile(r'(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,24}')),
    ('CREDIT_CARD', re.compile(r'(?<!\d)\d(?:[ .\-]{0,2}\d){12,18}(?!\d)')),
    ('SSN', re.compile(rf'(?<!\d)\d{{3}}{_SEP}\d{{2}}{_SEP}\d{{4}}(?!\d)')),
    ('PHONE', re.compile(r'(?<!\d)(?:\+?\d{1,3}[-. ]?)?\(?\d{3}\)?[-. ]{0,2}\d{3}[-. ]?\d{4}(?!\d)')),
]
_DASH = dict.fromkeys(map(ord, '\u2010\u2011\u2012\u2013\u2014\u2212'), '-')

def _plain(text: str):
    """The text without look-alike digits, odd dashes and invisible characters, and where each character came from."""
    out, where = [], []
    for i, ch in enumerate(text):
        if unicodedata.category(ch) in ('Cf', 'Mn'): continue
        for c in unicodedata.normalize('NFKC', ch).translate(_DASH):
            if c.isdecimal(): c = str(unicodedata.decimal(c))
            out.append(' ' if c.isspace() else c); where.append(i)
    return ''.join(out), where

def redact(text: str) -> dict:
    """Return {'ok', 'findings', 'redacted'}. Findings give type and position, never the personal data itself."""
    if not isinstance(text, str): raise TypeError('text must be a string')
    plain, where = _plain(text); taken = []
    for name, rx in PATTERNS:
        for m in rx.finditer(plain):
            a, b = where[m.start()], where[m.end() - 1] + 1
            if all(b <= x or a >= y for x, y, _ in taken): taken.append((a, b, name))
    out, at = [], 0
    for a, b, name in sorted(taken):
        out += [text[at:a], f'[{name}]']; at = b
    return {'ok': not taken, 'findings': [{'type': n, 'start': a, 'end': b} for a, b, n in sorted(taken)], 'redacted': ''.join(out) + text[at:]}
