# PY-Pass-Generator

Passwort- und Passphrasen-Generator mit Have-I-Been-Pwned-Abfrage.
Password and passphrase generator with Have I Been Pwned lookups.

Linux · macOS · Windows · Python 3.9+ · Standardbibliothek / standard library only

---

## Deutsch

### Funktionen

- **Passwort** von 8 bis 128 Zeichen. Klein- und Großbuchstaben plus Ziffern sind
  immer dabei, ASCII-Sonderzeichen werden abgefragt. Optional lassen sich
  mehrdeutige Zeichen (`Il1|O0`) ausschließen.
- **Passphrase** aus 8 bis 40 Wörtern, wahlweise aus einer deutschen oder einer
  englischen Diceware-Liste mit je 7776 Wörtern. Trennzeichen, Großschreibung und
  eine angehängte Ziffer sind einstellbar.
- **HIBP-Passwortprüfung** über die Pwned-Passwords-API. Kostenlos, kein API-Key.
- **HIBP-E-Mail-Prüfung** über `breachedaccount`. Benötigt einen API-Key.
- Entropie in Bit und eine grobe Schätzung der Suchdauer werden zu jedem
  Ergebnis mit ausgegeben.

### Installation

```bash
git clone https://github.com/bluhtsturm/PY-Pass-Generator.git && cd PY-Pass-Generator
python3 pwgen.py
```

Keine Abhängigkeiten nötig. Optional lässt sich `pyperclip` installieren; ohne
das Paket greift das Skript auf `wl-copy`, `xclip`, `xsel` (Linux), `pbcopy`
(macOS) bzw. `clip` (Windows) zurück.

### Aufrufparameter

Die Bedienung läuft über ein interaktives Menü. Zwei Flags nehmen Vorentscheidungen ab:

| Flag | Wirkung |
| --- | --- |
| `--lang de\|en` | Sprache der Oberfläche (Standard: aus der Locale erraten) |
| `--wordlist de\|en` | Wortliste vorwählen, die Rückfrage entfällt |

### HIBP-API-Key

Nur die **E-Mail-Prüfung** braucht einen Key, die Passwortprüfung nicht.
Der Key wird in dieser Reihenfolge gesucht:

1. Umgebungsvariable `HIBP_API_KEY`
2. `~/.config/pwgen/hibp_api_key` (Windows: `%APPDATA%\pwgen\hibp_api_key`)

Key beziehen: <https://haveibeenpwned.com/API/Key> (kostenpflichtiges Abo).

### Sicherheitshinweise

- Zufall kommt ausschließlich aus `secrets`, nie aus `random`.
- Zu prüfende Passwörter werden über `getpass` eingelesen und landen daher weder
  in der Shell-History noch in der Prozessliste. Es gibt bewusst **kein**
  Kommandozeilen-Flag, um ein Passwort zu übergeben. Lässt sich die Eingabe nicht
  verbergen, bricht die Prüfung ab, bevor etwas gelesen wird.
- Bei der Passwortprüfung verlassen nur die ersten fünf Zeichen des SHA-1-Hashes
  den Rechner (k-Anonymität). Der Abgleich passiert lokal. Der Header
  `Add-Padding: true` sorgt dafür, dass auch die Antwortgröße nichts verrät.
- Die Zeichenklassen werden per Rejection-Sampling garantiert, nicht durch feste
  Positionen im String. Das erhält die Gleichverteilung über alle gültigen Passwörter.
- Liefert HIBP keine auswertbare Antwort, meldet das Programm „Prüfung nicht
  möglich“ und nie eine Entwarnung.
- Die Zwischenablage wird beim Beenden geleert, sofern dort noch das kopierte
  Geheimnis steht. Inzwischen kopierte Inhalte bleiben erhalten. Lässt sich der
  Inhalt nicht prüfen, wird nichts überschrieben und ein Hinweis ausgegeben.
  Verlass dich nicht darauf, wenn das Programm hart abstürzt.
- **Einschränkung:** Python-Strings sind unveränderlich. Ein sicheres Überschreiben
  der Geheimnisse im Arbeitsspeicher ist nicht möglich. Für ein lokales CLI-Werkzeug
  ist das vertretbar, für ein Langläufer-Programm wäre es das nicht.

### Wortlisten

| Datei | Quelle | Wörter | Bit/Wort |
| --- | --- | --- | --- |
| `eff_large_wordlist_en.txt` | EFF Large Wordlist | 7776 | 12,9 |
| `de-7776-v1-diceware.txt` | dys2p/wordlists-de | 7776 | 12,9 |

Die deutsche Liste kommt bewusst ohne Umlaute und ohne ß aus, was Probleme mit
Tastaturlayouts und Eingabemasken vermeidet. In der englischen Liste stehen vier
Einträge mit Bindestrich (`t-shirt`, `yo-yo`, `drop-down`, `felt-tip`) – wenn du
`-` als Trennzeichen wählst, ist die Wortgrenze dort optisch mehrdeutig. Auf die
Entropie hat das keinen Einfluss.

Zur Einordnung: 8 Wörter ergeben bereits rund 103 Bit. Die Untergrenze lässt sich
über die Konstante `MIN_WORDS` im Skriptkopf anpassen, ebenso `MIN_PW_LENGTH`,
`AMBIGUOUS_CHARS` und `GUESSES_PER_SECOND`. Liegt ein Vorgabewert (`DEFAULT_*`)
danach außerhalb der Grenzen, gilt die nächstliegende Grenze.

### Tests

```bash
python3 -m unittest
```

---

## English

### Features

- **Password** from 8 to 128 characters. Lower case, upper case and digits are
  always included; ASCII symbols are offered as a prompt. Ambiguous characters
  (`Il1|O0`) can be excluded.
- **Passphrase** of 8 to 40 words from a German or English Diceware list of 7776
  words each. Separator, capitalisation and a trailing digit are configurable.
- **HIBP password check** via the Pwned Passwords API. Free, no API key.
- **HIBP email check** via `breachedaccount`. Requires an API key.
- Entropy in bits and a rough search-time estimate accompany every result.

### Installation

```bash
git clone https://github.com/bluhtsturm/PY-Pass-Generator.git && cd PY-Pass-Generator
python3 pwgen.py
```

No dependencies required. `pyperclip` is used if installed; otherwise the script
falls back to `wl-copy`, `xclip`, `xsel` (Linux), `pbcopy` (macOS) or `clip`
(Windows).

### Command line flags

The tool is driven by an interactive menu. Two flags pre-answer questions:

| Flag | Effect |
| --- | --- |
| `--lang de\|en` | UI language (default: guessed from the locale) |
| `--wordlist de\|en` | Preselect the wordlist and skip that prompt |

### HIBP API key

Only the **email check** needs a key; the password check does not.
The key is looked up in this order:

1. `HIBP_API_KEY` environment variable
2. `~/.config/pwgen/hibp_api_key` (Windows: `%APPDATA%\pwgen\hibp_api_key`)

Get a key at <https://haveibeenpwned.com/API/Key> (paid subscription).

### Security notes

- Randomness comes from `secrets` only, never from `random`.
- Passwords to be checked are read via `getpass`, so they never reach the shell
  history or the process list. There is deliberately **no** command line flag for
  passing a password. If the input cannot be hidden, the check stops before
  reading anything.
- During a password check only the first five characters of the SHA-1 hash leave
  the machine (k-anonymity); the comparison happens locally. The
  `Add-Padding: true` header keeps the response size from leaking anything.
- Character classes are guaranteed by rejection sampling rather than fixed
  positions, which preserves a uniform distribution over all valid passwords.
- If HIBP does not return a usable answer, the program reports "Check not
  possible" and never an all-clear.
- The clipboard is cleared on exit if it still holds the copied secret. Anything
  copied since then is kept. If the content cannot be checked, nothing is
  overwritten and a notice is printed. Do not rely on this if the program is
  killed hard.
- **Limitation:** Python strings are immutable, so secrets cannot be securely
  wiped from memory. Acceptable for a local CLI tool; it would not be for a
  long-running process.

### Wordlists

| File | Source | Words | Bits/word |
| --- | --- | --- | --- |
| `eff_large_wordlist_en.txt` | EFF Large Wordlist | 7776 | 12.9 |
| `de-7776-v1-diceware.txt` | dys2p/wordlists-de | 7776 | 12.9 |

The German list deliberately avoids umlauts and ß, which sidesteps keyboard
layout and input mask problems. The English list contains four hyphenated
entries (`t-shirt`, `yo-yo`, `drop-down`, `felt-tip`); with `-` as the separator
the word boundary there is visually ambiguous. Entropy is unaffected.

For context: 8 words already yield about 103 bits. Adjust the lower bound via the
`MIN_WORDS` constant at the top of the script, along with `MIN_PW_LENGTH`,
`AMBIGUOUS_CHARS` and `GUESSES_PER_SECOND`. If a default (`DEFAULT_*`) then falls
outside the bounds, the nearest bound is used.

### Tests

```bash
python3 -m unittest
```

---

## Lizenz / License

MIT für das Skript. Die Wortlisten stehen unter den Lizenzen ihrer jeweiligen
Projekte (EFF: CC-BY 3.0 US; dys2p/wordlists-de: siehe Projekt-Repository).

MIT for the script. The wordlists carry their own upstream licences (EFF:
CC-BY 3.0 US; dys2p/wordlists-de: see the project repository).
