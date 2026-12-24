# DocScan test vectors

> **WARNING: the release assets of this repository contain LIVE MALWARE** (7z, AES-256, encrypted file names).
> They exist only to test that a document scanner **detects** them. The password is **private** (kept in the team's
> password manager, not published anywhere): the archives cannot be opened without it, so this repository does not
> distribute working malware to anyone. Unpack them only inside a disposable environment (Windows Sandbox, a throw-away VM).
> Purpose: defensive security research and detection testing only.

Тести й тестові дані [DocScan](https://github.com/rifatismailov/yara-docscan), сканера документів на основі YARA. Проєкт і
тести розділені:

| | Де | Що |
|---|---|---|
| **Проєкт** | `rifatismailov/yara-docscan` | код (C-модуль, yara, Go-служби, інсталятор), правила, юніт-тести Go поруч зі своїм кодом |
| **Тести** | цей репозиторій | скрипти перевірок, малі тестові дані (git), великі тестові дані (архіви в релізах), запуск повного прогону |

Тести запускаються на **окремому ПК**: на ньому збирається коміт проєкту, а всі перевірки, зокрема зі справжнім
шкідливим ПЗ і фазингом, ідуть у **Windows Sandbox**, яка після закриття зникає разом з усім вмістом. Шкідливе ПЗ
завантажується й розпаковується лише всередині пісочниці, на диск самого ПК воно не потрапляє.

## Склад

### Релізи (великі дані, `fetch.ps1`)

| Архів | Розмір | Вміст | Етап |
|---|---|---|---|
| `malware.7z` (приватний пароль) | 877 МБ | 950 файлів: MalwareBazaar 255, InQuest malware-samples 495, theZoo 189, EICAR, набір реального зараження майнером XMRig; `expected.txt` — шляхи, які мають бути виявлені | malware |
| `seeds.7z` (приватний пароль) | 2 МБ | 468 синтетичних документів Office (doc/docx/xls/ppt/odt/rtf, справжні й хибні спрацювання) для третього проходу (пошук критичної інформації). **Усі дані вигадані**, зокрема грифи й назви частин | hostile, fuzz |
| `corpus.tar.gz` | 267 МБ | ~4 000 документів з публічних тестових корпусів: Apache POI, Mozilla pdf.js, plaso, LibreOffice, EricZimmerman/Lnk, pylnk, Apache Tika, oletools | corpus, fuzz |

`SHA256SUMS.txt` — контрольні суми архівів (їх перевіряє `fetch.ps1`); `expected.txt` — список виявлень, який перевіряє етап malware (саме цей, з git: копія в `malware.7z` не використовується). Рядок `<шлях> info:<ПРАВИЛО>` — очікуваний **індикатор**: правило в основі правил позначене `docscan_info` (не підвищує вердикт, напр. протектор .NET, яким користуються й легітимні програми), але має спрацювати. Кожна зміна списку — з коментарем-причиною поруч.

### Git (скрипти й малі дані, `tests/docscan-project/`)

Шляхи такі самі, як були в проєкті (`docscan-project/...`), тому скрипти працюють без змін:

| Тека | Що |
|---|---|
| `ci/` | `check_verdicts.py` / `.ps1` (75 зразків: вердикт, лікування, вердикт після лікування), `check_corpus.py` (корпус і шкідливе ПЗ), `install_smoke.ps1` (встановлення як на ПК, служби, вхід у веб, видалення), `clean_docscan.ps1`, `expected-verdicts.tsv` |
| `ci/` (стенди) | бойовий тест (`combat_setup.ps1`, `combat_feed.ps1`, `combat_cleanup.ps1`, `check_watcher.py`), навантажувальний тест термінального сервера (`loadtest/`), збірка й тести на macOS / Linux (`build-test-unix.sh`). Для окремих стендів, яких зараз немає; у пісочниці не запускаються |
| `test-samples/generated/` | 78 згенерованих зразків (макроси, DDE, OLE, вбудовані файли…) |
| `test-critical/` | третій прохід (`run_tests.py`, 299 перевірок), ворожі файли (`hostile.py` будує 35 файлів із seeds, `hostile_run.py` перевіряє) |
| `test-range/` | `gen_test_range.py` (генератор зразків, ним користується й `hostile.py`), `run_tests.ps1` / `gen_range.ps1` (регресія вручну на Windows) |
| `fuzz/` | фазери: розборщиків (`docscan_parsers_fuzzer.cc`, `build_windows.ps1`) і модуля (`docscan_fuzzer.cc`, `build.sh` для macOS / Linux), словник, `regressions/` (файли колись знайдених падінь), `fetch_corpus.sh` / `make_corpus.py` (звідки зібрано корпус) |

**Ніколи сюди не потрапляють** документи замовника: справжні документи, на яких колись була хибна тривога, і зразки, надані
замовником. Вони зберігаються окремо, приватно.

## Пароль архівів

`malware.7z` і `seeds.7z` зашифровані паролем, якого немає ні в цьому репозиторії, ні в релізі, ні в логах. Він
зберігається в менеджері паролів команди (KeePassXC, запис `CI/docscan-test-vectors`). Без нього архіви — випадкові
байти: ні вміст, ні навіть імена файлів не читаються. Тому репозиторій не є джерелом зараження: завантажити архів може
будь-хто, а розпакувати — лише той, кому пароль дали.

На тестовому ПК пароль зберігається зашифрованим для облікового запису Windows (DPAPI):

```powershell
powershell -ExecutionPolicy Bypass -File C:\ci\docscan-test-vectors\start-sandbox.ps1 -SavePassword   # один раз: ввести пароль
```

Під час прогону `start-sandbox.ps1` на мить кладе пароль у `C:\ci\out\archive-pw.txt` і запускає пісочницю. Усередині
`fetch.ps1` читає файл і **одразу видаляє** його; якщо пісочниця не забрала пароль за 15 хвилин, файл видаляє
`start-sandbox.ps1`. Без файлу `fetch.ps1` питає пароль у вікні пісочниці (введення не показується).

## Повний прогін

Потрібно на ПК: Windows 10/11 Pro з увімкненою Windows Sandbox
(`Enable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM -All`, перезавантаження),
git, Go, VS 2022 Build Tools (C++ x64 + Windows SDK), для фазингу — LLVM (компонент VS «C++ Clang tools for Windows»
або інсталятор LLVM). Пам'яті — від 8 ГБ: пісочниці дається 3 ГБ (`sandbox.wsb`), і перед стартом стільки має бути вільно — інакше пісочниця не довантажується, `start-sandbox.ps1` перевіряє це сам.

Розкладка на ПК:

```
C:\ci\docscan-test-vectors   git clone цього репозиторію
C:\ci\yara                   проєкт (host-build.ps1 клонує сам)
C:\ci\build                  збірка
C:\ci\tools\go               Go
C:\ci\out                    результати
```

Якщо на ПК працює антивірус, який видаляє тестові зразки, клонуйте репозиторій на ПК без них:
`git clone --filter=blob:none --sparse <url>` і `git sparse-checkout set --no-cone "/*" "!/tests/docscan-project/test-samples/" "!/tests/docscan-project/fuzz/regressions/"`.
Тоді `run-all.ps1` сам завантажить цей репозиторій на тому самому коміті вже всередині пісочниці (коміт записує
`host-build.ps1` у `build.json`).

**1. Збірка на ПК** (без запуску будь-яких зразків):

```powershell
powershell -ExecutionPolicy Bypass -File C:\ci\docscan-test-vectors\host-build.ps1 -Commit <коміт або гілка> -Fuzz
```

Клонує проєкт на коміті, збирає `yara64` / `yarac64` (MSBuild), пакет DocScan (`build_package.ps1`, Go-служби
збираються заново) і фазер (`-Fuzz`). Усе — у `C:\ci\build`. **Правил на ПК немає**: відкриті правила YARA антивірус ПК вважав би шкідливими, тож `run-all.ps1` завантажує їх уже в пісочниці — основу правил DocScan, редакцію `full` [Anthophila_Pollen](https://github.com/rifatismailov/Anthophila_Pollen) (`-RulesUrl` — інша).

**2. Прогін у пісочниці:** `powershell -ExecutionPolicy Bypass -File C:\ci\docscan-test-vectors\start-sandbox.ps1` (пароль архівів + `sandbox.wsb`). Пісочниця бачить `C:\ci` лише на
читання (як `C:\host`) і пише тільки в `C:\ci\out`. `run-all.ps1` стартує сам і проходить етапи:

| Етап | Що перевіряє |
|---|---|
| fetch | завантажує `malware.7z`, `seeds.7z`, `corpus.tar.gz`, звіряє SHA256, розпаковує (7zr.exe фіксованої версії з перевіркою SHA256) |
| gotest | `go test ./...` проєкту |
| verdicts | 75 зразків: вердикт, лікування, вердикт після лікування за `expected-verdicts.tsv`; оригінали не змінені |
| confine | `yara64 --docscan-confine-check`: процес-розборщик ізольований (job object, без привілеїв, без доступу до файлів і реєстру) |
| critical | третій прохід: 299 перевірок пошуку критичної інформації |
| hostile | 35 ворожих файлів (зламані, гігантські, глибока вкладеність): без падіння й зависання, у межах часу |
| corpus | ~4 000 публічних документів: без помилок; вердикти — у `corpus-verdicts.tsv` |
| malware | 950 справжніх зразків: кожен шлях з `expected.txt` виявлено. Лише сканування, нічого не запускається |
| fuzz | регресійні файли, потім фазинг `-FuzzSeconds` (типово 600 с); падіння — `fuzz-crashes.zip` |
| smoke | пакет встановлюється як на ПК: служби, вхід у веб лише адміністратора з його сеансу Windows, підтвердження паролем, аудит, портативна версія, видалення |

Результати в `C:\ci\out`: `<етап>.log` кожного етапу, `summary.txt` (стан кожного етапу і `RESULT: OK` / `FAIL`),
`corpus-verdicts.tsv`, `malware-verdicts.tsv`, `fuzz-crashes.zip` (якщо є). Пропустити етапи:
`run-all.ps1 -Skip fuzz,smoke`.

## Реліз проєкту

Реліз DocScan — лише з пакета, який пройшов повний прогін **зеленим** (`RESULT: OK`, усі етапи PASS). На Mac у
одну теку кладуться три файли з тестового ПК:

```
C:\ci\build\dist\DocScan-<версія>.zip   пакет, який тестували
C:\ci\build\build.json                   коміт і версія збірки
C:\ci\out\summary.txt                     результат прогону
```

і `go run -C docscan-project/ci/cirun . release <тека>` у проєкті: cirun перевіряє, що прогін зелений, що коміт пакета,
`build.json` і `summary.txt` збігаються і цей коміт уже на GitHub, і лише тоді публікує реліз (таблиця етапів — в описі
релізу).

## Оновлення даних

1. Нові або змінені файли → нові архіви: `7z a -t7z -mhe=on -p<пароль з KeePassXC> malware.7z .` (AES-256, імена файлів теж зашифровані; `benign/` і `clean.txt` — ніколи).
2. `SHA256SUMS.txt` і `expected.txt` — оновити, закомітити.
3. Новий реліз з новою міткою (`v3`, …) і архівами; типова мітка — у `fetch.ps1` (`-Tag`).

Скрипти перевірок змінюються тут, разом з очікуваннями (`expected-verdicts.tsv`, `expected.txt`), коли змінюються
правила або поведінка DocScan.

## Джерела і ліцензії

- MalwareBazaar (abuse.ch) — зразки поширюються на умовах CC0.
- InQuest/malware-samples, ytisf/theZoo — публічні дослідницькі колекції; тут — для тієї самої мети.
- EICAR — стандартний тестовий файл антивірусів.
- Набір майнера — з реального інциденту, для регресії його виявлення.
- Корпуси: Apache POI, Apache Tika, pdf.js (Apache-2.0), plaso (Apache-2.0), LibreOffice (MPL-2.0),
  EricZimmerman/Lnk (MIT), pylnk (LGPL-3.0), oletools (BSD-2). Файли без змін, лише документи (без коду цих проєктів).
