# INDEX verwenden

Diese Anleitung beschreibt INDEX 0.2.0 mit Detector Ruleset V5. Aktuell wird
Windows x64 als Paketplattform unterstützt. Andere native Pakete werden nicht
behauptet.

## INDEX starten

Verwenden Sie eine signierte Datei von der
[GitHub-Releases-Seite](https://github.com/OthmanAdi/index/releases) oder starten
Sie einen Entwickler-Build:

```powershell
pnpm install --frozen-lockfile
pnpm tauri -- dev
```

Die Anwendung öffnet TRUST und zeigt erkannte, unterstützte Agenten-Orte sowie
die Scan-Abdeckung. TRUST, GOVERN, PRECISION und OBSERVE sind sofort verfügbar.
Es gibt keinen Editionswechsel und keine Aktivierung.

## TRUST

- Die Zusammenfassung zeigt BLOCK, REVIEW, CLEAR und NOT SCANNED sowie Zähler
  für Artefakte, Agenten, übersprungene und fehlerhafte Eingaben.
- Artefakte werden nach Agent gruppiert. Jede Zeile trägt ein Urteil und eine
  stabile Referenznummer.
- Die Detailansicht zeigt Pfad, kopierbare Artefakt-ID und redigierte Funde.
  Erkannte Secret-Werte erreichen die Oberfläche nicht.
- Suche, Urteil und Artefakttyp können gefiltert werden.
- Ein fehlgeschlagener erneuter Scan lässt das letzte erfolgreiche Ergebnis
  sichtbar und ergänzt eine schließbare Fehlermeldung.
- Vet- und Deny-Aktionen fließen direkt in GOVERN ein.

Advisory-Funde ändern ein Urteil nicht allein. Auch Schulungs- und
Security-Material kann die Muster enthalten, die es erklärt. Der Kontext muss
deshalb geprüft werden. NOT SCANNED bedeutet nicht sicher oder unauffällig.

## GOVERN

- Enforcement-Modus, Quarantäneschwelle sowie Allow- und Deny-Listen festlegen.
- Ein Artefakt mit Vet als geprüft markieren oder mit Deny ablehnen.
- Unbekannte und nicht gescannte Artefakte werden standardmäßig quarantänisiert.
- Das Auditprotokoll erfasst Governance-Aktionen als Hash-Kette und benennt die
  genaue gebrochene Verknüpfung bei einer nachträglichen Änderung.
- Schreibvorgänge werden serialisiert; parallele Primärinstanzen dürfen die
  Kette nicht aufspalten.

## PRECISION

- Eine Aufgabe eingeben, um die kleinste geprüfte Skill-Menge mit vollständiger
  Abdeckung zu bestimmen.
- Die Auswahl verwendet deterministisches, exaktes Set-Cover auf Basis des
  letzten erfolgreichen lokalen Scans und schließt BLOCK-Artefakte aus.
- Die Reduktionszahl ist exakt. Tokenwerte bleiben als Schätzung gekennzeichnet,
  wenn kein exakter Tokenizer gilt.

## OBSERVE

- Unterstützte lokale Agenten-Historien nach bestätigten Skill-Ereignissen und
  Provider-Abdeckung auswerten.
- Unvollständige Abdeckung bleibt unbekannt und wird nicht als null dargestellt.
- Transkripttext wird weder angezeigt noch hochgeladen.

## Lokaler Zustand

INDEX speichert seinen Zustand im Betriebssystem-Konfigurationsverzeichnis in
einem Ordner `index`:

- `policy.json`
- `vetted.json`
- `audit.jsonl`
- OBSERVE-Cache und Wiederherstellungsdateien

Isolierte Smoke- und Acceptance-Läufe können `INDEX_STATE_ROOT` auf einen
absoluten lokalen Ordner setzen. Solange die Variable gesetzt ist, bleiben
Zustands- und Wiederherstellungsdateien dort. Ungültige Werte brechen ab und
fallen nicht auf das normale Benutzerprofil zurück.

## Release prüfen

Ein Paket gilt nur dann als vollständig, wenn das
[öffentliche Release](https://github.com/OthmanAdi/index/releases) die passende
signierte Windows-x64-Datei, Prüfsummenmanifest, Signaturnachweis, MPL-2.0-Lizenz,
Drittanbieterhinweise, CycloneDX-SBOM, Provenance-Receipt,
Compliance-Receipt und Release-Metadaten enthält.

```powershell
$expected = (Select-String -Path .\SHA256SUMS.txt -Pattern 'INDEX-0.2.0-windows-x64.exe').Line.Split(' ')[0]
$actual = (Get-FileHash .\INDEX-0.2.0-windows-x64.exe -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actual -ne $expected.ToLowerInvariant()) { throw 'INDEX checksum mismatch' }
Get-AuthenticodeSignature .\INDEX-0.2.0-windows-x64.exe | Format-List Status,StatusMessage,SignerCertificate
```

`Status` muss `Valid` sein. Bei abweichender Prüfsumme, ungültiger Signatur oder
nicht passenden Nachweisen darf die Datei nicht ausgeführt werden. Ein lokal
gebautes, unsigniertes Programm ist keine offizielle Distribution.

## Problem melden

[GitHub Issues](https://github.com/OthmanAdi/index/issues) ist für Fehler,
reproduzierbare False Positives und Supportfragen vorgesehen. Secrets,
Transkriptinhalte, personenbezogene Daten und rechnerbezogene Benutzerpfade vor
dem Veröffentlichen entfernen.
