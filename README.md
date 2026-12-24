# PII Redactor Core (Open Core)

## Security fixes, 24 December 2026 (version 0.2.0)

Version 0.1.0 should not be used. These problems were found and fixed by CAIN after an outside scan listed this repository as unchanged. **Nobody outside CAIN has retested it yet.** The attacks are kept in `tests/test_hardening.py`.

- Numbers written with spaces, no separators, odd dashes, full-width digits or invisible characters are now removed. So are card numbers of 13 to 19 digits, which could be left partly visible.
- **Breaking.** `findings` give type and position. They used to repeat the personal data.

**Limits.** It finds e-mail addresses, US social security numbers, card numbers and phone numbers. It does not find names, addresses or other personal data. A clean result does not mean the text is safe to share.
