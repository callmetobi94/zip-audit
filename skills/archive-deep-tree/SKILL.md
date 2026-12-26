---
name: archive-deep-tree
description: Listet ZIP-, TAR- und verschachtelte Unterarchive rekursiv als ungekuerzte Baum- und Pfadkette bis in die untersten Unterordner auf - ohne JSON-Report-Overhead.
---

# Archive Deep Tree

Nutze diesen Skill fuer einen lueckenlosen Tiefenscan von Ordner- und Archivstrukturen (inklusive Unter-Unterordnern und verschachtelter Archive), nicht fuer Sicherheits-JSON-Reports (dafuer zip-audit).

## Pflichtregeln

1. Vollstaendigen Tiefenscan vor Auswahl ausfuehren.
2. Originalpfade und Verschachtelungsketten unveraendert bewahren.
3. Keine JSON-Berichts- oder Exit-Code-2-Pflicht erzwingen.
