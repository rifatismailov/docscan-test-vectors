# DocScan test vectors

> **WARNING: this repository's release assets contain LIVE MALWARE samples** (in password-protected zip archives).
> They exist only to test that a document scanner **detects** them. Never run, open or unpack them on a
> machine you care about. Unpack only inside a disposable environment (Windows Sandbox, a throw-away VM).
> Password: `infected` (the usual convention: it keeps antivirus and mail filters away from the archive, it is not a secret).

Test data for [DocScan](https://github.com/rifatismailov/yara-docscan) (a YARA-based document scanner): the samples
the CI uses to check detection, hostile-input handling and the critical-information search.

## Contents (release assets)

| Asset | What | Used by |
|---|---|---|
| `malware.zip` | 950 files: MalwareBazaar (255), InQuest malware-samples (495), theZoo (189), EICAR, a real-world XMRig miner infection set; `expected.txt` - the paths that must be detected | `ci/check_corpus.py --expect` (stage *malware*) |
| `seeds.zip` | 468 synthetic Office documents (doc/docx/xls/ppt/odt/rtf, true / false positives) for the critical-information pass. **All data is invented**, including the classification marks and unit names | `test-critical/hostile.py` (stage *hostile*), fuzz seeds |

`SHA256SUMS.txt` - checksums of the assets; `expected.txt` - a copy of the detection list (also inside `malware.zip`).

Public document corpora (Apache POI, pdf.js, Tika, oletools, ...) are not here: they are fetched from their own
repositories (`docscan-project/fuzz/fetch_corpus.sh` in DocScan).

## Use (inside Windows Sandbox / a disposable VM)

```powershell
powershell -ExecutionPolicy Bypass -File fetch.ps1 -Out C:\ci\tests            # both assets
powershell -ExecutionPolicy Bypass -File fetch.ps1 -Out C:\ci\tests -Only seeds
```

`fetch.ps1` downloads the assets of the release (`-Tag`, default `v1`), checks SHA256 and unpacks them into
`<Out>\malware` and `<Out>\seeds` with `tar.exe` (built into Windows 10/11).

## Sources and licences

- MalwareBazaar (abuse.ch) - samples are shared under CC0.
- InQuest/malware-samples, ytisf/theZoo - public research collections on GitHub, redistributed for the same purpose.
- EICAR - the standard antivirus test file.
- The miner set - from a real incident, kept for regression of its detection.

Purpose: defensive security research and testing of detection only. No sample here is used to attack anyone.
