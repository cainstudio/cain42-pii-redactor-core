from __future__ import annotations
import re

PATTERNS = [
    ('EMAIL', re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b')),
    ('SSN', re.compile(r'\b\d{3}-\d{2}-\d{4}\b')),
    ('CREDIT_CARD', re.compile(r'\b(?:\d[ -]*?){13,16}\b')),
    ('PHONE', re.compile(r'\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b')),
]

def redact(text:str) -> dict:
    redacted=text
    findings=[]
    for name, rx in PATTERNS:
        for m in rx.finditer(text):
            findings.append({'type':name,'match':m.group(0)})
            redacted = redacted.replace(m.group(0), f'[{name}]')
    return {'ok':len(findings)==0,'findings':findings,'redacted':redacted}
