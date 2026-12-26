# zip-audit

[![ZIP Deep Audit Tests](https://github.com/callmetobi94/zip-audit/actions/workflows/zip-deep-audit.yml/badge.svg)](https://github.com/callmetobi94/zip-audit/actions/workflows/zip-deep-audit.yml)

Tiefenprüfung für ZIP-Archive inklusive verschachtelter Unterordner und Verifikation über GitHub Actions.

## Unittests ausführen

`python3 -m unittest test_zip_deep_audit.py -v`

## Testarchiv erzeugen & CLI prüfen

`python3 make_test_zip.py --out /tmp/test_nested_audit.zip`
