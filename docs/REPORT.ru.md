# Kairotopos — Proof of Presence: подробный обзор

Отчёт для читателя, который впервые слышит о **Proof of Presence** (доказательство
физического присутствия). После прочтения должно быть понятно: что это за продукт,
зачем он нужен, как устроен, что доказывает и — что важнее — **чего не доказывает**.

Точность сверена с кодом и документами на момент релиза **0.1.1** (2026-12-20):
25 крейтов, 18 провайдеров, 762 тест, uniffi 0.33 + 8 мостов в Swift/Kotlin.

---

## 1. Резюме (TL;DR)

**Kairotopos** — это SDK (библиотека) на языке **Rust** для проверки того, что
некоторый субъект (человек с телефоном) **физически находится в заданном месте
прямо сейчас**, а не просто «телефон сообщил координаты».

Ключевая мысль: **«телефон говорит, что он здесь» — ничего не стоит**, потому что
координаты, Wi-Fi, GPS-флаг и скриншоты легко подделать. Kairotopos собирает
**18 независимых факторов** (GPS, BLE, Wi-Fi, UWB, NFC, ультразвук, камера, QR,
биометрия, аттестация железа, свидетели и т.д.), сводит их в **политику**,
складывает в подписанный **payload** и отдаёт **серверу**, который перепроверяет
то, что может перепроверить, и выносит **авторитетное решение**.

Одна фраза из модели угроз: Kairotopos доказывает
*«устройство, владеющее ключом K, предъявило доказательства E в ответ на вызов C»* —
и сила этого утверждения целиком определяется тем, **какую часть E сервер может
независимо перепроверить**.

Что это даёт на практике:

- **Билеты / бутлегерство** — нельзя «проголосовать» или активировать билет из
  другого города, переслав скриншот.
- **Ставки / игры** — нельзя поставить из запрещённой юрисдикции, подменив GPS.
- **Курьеры / полевые сотрудники** — подтверждение, что человек был на объекте.
- **Голосования / кворумы** — независимые свидетели-устройства рядом.

Что это **не** обещает (см. §13): Kairotopos не делает координаты честными, не
закрывает релейные атаки «по-настоящему» без distance bounding, не заменяет
фактор аутентификации (пароль/биометрию), а является **риск-сигналом**, который
повышает уверенность решения *вместе* с настоящей аутентификацией.

---

## 2. Проблема: почему «телефон говорит, что он здесь» ничего не стоит

Классическая проверка присутствия выглядит так: приложение спрашивает у ОС
координаты (`GPS`), передаёт их серверу, сервер смотрит, попадают ли они в
геозону. Это ломается целым букетом способов:

- **Спуфинг локации** — на Android root-инструменты (LSPosed/Xposed) подменяют
  `Location.isMocked()` *и* сами координаты; на iOS сторонние спуферы, по
  сообщениям, не помечаются флагом «симулировано». Геолокация как отрасль
  фиксирует **новый вариант спуфинга каждые ~18 часов**.
- **Релеи** — challenge-response по каналу без измерения времени (BLE, NFC, QR,
  ультразвук) доказывает только, что «что-то ответило», а не что оно рядом: ответ
  можно ретранслировать по быстрому каналу.
- **Эмуляторы / виртуальные камеры** — всё приложение может работать в эмуляторе,
  а «живое» видео подменяться синтетическим потоком.
- **Пересылка** — скриншот, фото, QR-код или подписанный ответ можно переслать
  другому человеку в другом месте.

Где это важно (неполный список): букмекеры и игорные лицензии (гео-гейтинг),
билеты и пропуска (анти-бутлегерство, анти-перепродажа), доставка и полевые
работы (подтверждение визита), голосования и консенсусы (независимость
участников), финансовые транзакции и KYC/AML (гео-соответствие).

Нормативный ориентир: по NIST SP 800-63B-4 геолокация/IP — это **fraud-индикатор**,
а не фактор аутентификации; он «не влияет на AAL транзакции и не заменяет фактор».
Kairotopos честно принимает эту рамку: его результат — **риск-сигнал**, а не пароль.

---

## 3. Идея Kairotopos

Proof of Presence (PoP) = слить **несколько независимых факторов** в **политику**
и дать **серверу** перепроверить то, что можно перепроверить.

Три слоя идеи:

1. **Много факторов.** 18 провайдеров, сгруппированных в три класса доверия:
   - **self-asserted** (самозаявленные): GPS-координата, RSSI/Wi-Fi, сотовая
     ячейка, IMU/барометр/окружение, CV-совпадение лица — то, что устройство
     просто «говорит» и что сервер не может пересчитать.
   - **challenge-response** (ответ на вызов): QR+TOTP, BLE-GATT, ультразвук, VLC,
     NFC, P2P-свидетели — что-то отвечает на свежий nonce.
   - **distance-bounded / authenticated** (с привязкой к расстоянию/железу): BLE
     Channel Sounding, UWB secure ranging, аппаратная аттестация, ZK-геозона.

2. **Политика (Policy).** Рекурсивное дерево правил (`All`/`Any`/`Weighted`/
   `Threshold`) + порог confidence + fallback'и. «Нужен QR **и** хотя бы один
   location-фактор» — выражается декларативно.

3. **Сервер авторитетен.** Устройство подписывает payload, но **решение** (Accepted
   / Rejected / Insufficient) пересчитывает сервер: он хранит выданные challenge'и,
   потребляет nonce ровно один раз, перепроверяет доказательства, которые может
   перепроверить криптографически, и заново прогоняет политику.

Из этого следует важное следствие: **низкие потолки confidence для
self-asserted** провайдеров (≤ 0.45, ниже дефолтного порога 0.5) — чтобы
подделанное самозаявленное чтение не могло в одиночку пройти политику.

---

## 4. Глоссарий

| Термин | Значение |
| --- | --- |
| **challenge (вызов)** | Одноразовый запрос сервера: `id` + случайный `nonce` + срок жизни + (опц.) геозона. |
| **nonce** | Случайная одноразовая строка, привязывающая доказательство к одному вызову (анти-replay). |
| **provider (провайдер)** | Один сенсор/фактор (GPS, BLE, NFC…), реализующий трейт `PresenceProvider`. |
| **evidence (свидетельство)** | Вклад одного провайдера: `provider_id`, `confidence`, `raw` (детали), `anti_spoof` (флаги). |
| **confidence** | Число `[0,1]` — «насколько этот фактор убедителен» (считает устройство, каппируется). |
| **policy (политика)** | Дерево правил + порог + fallback'и: как сочетать провайдеров. |
| **rule (правило)** | `All` (min) / `Any` (max) / `Weighted` (взвешенное среднее) / `Threshold` (жёсткий фильтр) / лист `Provider`. |
| **payload** | Подписываемая структура: `challenge` + `result` (решение) + `issued_at`/`expires_at`. |
| **decision** | `Accepted` / `Rejected` / `Insufficient` (недостаточно факторов). |
| **degraded** | Выполнение с заменой недоступного провайдера на fallback (сервер по умолчанию **отклоняет** degraded). |
| **attestation** | Подтверждение «это настоящее приложение на настоящем железе» (App Attest / Play Integrity). |
| **JCS** | RFC 8785 JSON Canonicalization Scheme — детерминированная сериализация для подписи. |
| **ZK** | Zero-Knowledge — доказательство «точка внутри полигона» без раскрытия точки. |
| **SDM** | Secure Dynamic Message — криптографическая защита NFC-метки NTAG 424 DNA (AES-CMAC). |
| **SRS / trusted setup** | Разовый обряд генерации параметров Groth16; компрометация случайности = подделка доказательств. |

---

## 5. Архитектура: 25 крейтов, слои

Репозиторий — **Cargo workspace** из 25 крейтов. Каждый провайдер — отдельный
крейт, чтобы приложение тянуло только нужные сенсоры.

```
                     ┌──────────────────────────────────────────┐
  core (kernel)      │ kairotopos-core  (types, policy, verifier,│
                     │  signer, evidence, privacy)               │
                     │ kairotopos-geo   (математика)             │
                     │ kairotopos-totp  (RFC 6238, base32)       │
                     └───────────────┬──────────────────────────┘
                                     │ depends on
        ┌────────────────────────────┼────────────────────────────┐
        ▼                            ▼                            ▼
  providers (18)            server-side (2)                 bindings (1)
  provider-{qr,gnss,ble,     verifier  (stateful           ffi (uniffi 0.33,
   wifi,ip-net,cellular,      ServerVerifier)              8 *Source bridges)
   baro,imu,ambient,uwb,     attestation (App Attest/
   nfc,ultrasonic,vlc,cv,     Play Integrity)
   p2p-witness,tee-attest,   camara (CAMARA DLV)
   biometric,zk-location}
```

Слои:

| Слой | Крейты | Роль |
| --- | --- | --- |
| **Фундамент** | `core`, `geo`, `totp` | Доменные типы, `PresenceProvider`, `PolicyEngine`, `PresenceVerifier`, Ed25519-подпись, математика, TOTP. Нет ОС/железа/tokio. |
| **Провайдеры** | 18 × `provider-*` | Чистая логика проверки + инъектируемый `*Source` трейт (железо живёт в нативном слое/FFI). |
| **Сервер** | `verifier`, `attestation`, `camara` | Авторитетная перепроверка: challenge store, policy registry, evidence hooks, аппаратная аттестация, CAMARA-свидетельство. |
| **Биндинги** | `ffi` | uniffi 0.33 → Swift/Kotlin; 8 callback-мостов; сгенерированные исходники в `bindings/`. |

Главное правило графа зависимостей: `core` ни от чего не зависит; провайдеры
зависят от `core` (+ `geo`/`totp`); `ffi` зависит от `core` + тех провайдеров, чьи
`*Source` он мостит. Чистая логика отделена от железа инъекцией `*Source`.

Диаграмма потока данных (§6):

```
 backend            client (Rust core)                     server
   │ 1. issue challenge │                                    │
   ├────────────────────▶│ PresenceChallenge                  │
   │                     │ 2. run providers → evidence        │
   │                     │ 3. PolicyEngine → EvaluationResult │
   │                     │ 4. Ed25519 sign → SignedPayload    │
   │                     ├────────────────────────────────────▶│
   │                     │                    5. ServerVerifier│
   │                     │                        re-verify    │
   │                     │                        → decision   │
```

---

## 6. End-to-end сценарий одного присутствия

Конкретный пример: турникет по QR на входе в офис.

1. **Issue challenge.** Бэкенд создаёт `PresenceChallenge` (случайный nonce,
   TTL 60 с, аудитория `"office-east"`, опц. геозона) и **сохраняет** его в
   `ChallengeStore` вместе с `subject` (кто), `action` (что делает) и
   `policy_id`+`policy_hash` (какая политика). Клиенту уходит только challenge
   (и `policy_id` в metadata).
2. **Run providers.** Клиент прогоняет провайдеров, которые требует политика,
   например: `qr-dynamic` (скан QR с TOTP) **и** `gnss` (геозона). Каждый
   возвращает `PresenceEvidence { confidence, raw, anti_spoof }`.
3. **Fuse (policy).** `PolicyEngine` сворачивает evidence в один `confidence` и
   `decision` по дереву правил.
4. **Sign.** `PresencePayload` (challenge + result + времена) сериализуется по
   **RFC 8785 JCS** и подписывается **Ed25519** → `SignedPresencePayload`.
5. **Server verify.** `ServerVerifier` выполняет 12 шагов (§9): подпись → схема →
   поиск challenge в store → **потребление nonce** → свежесть → привязка
   audience/subject/action/policy → **перепроверка evidence** (ZK-хук) →
   **пересчёт политики** → degraded-обработка → решение. Решение клиента
   игнорируется; авторитетно только серверное.

Роли: **клиент** собирает и подписывает; **сервер** владеет жизненным циклом
challenge, ключами, политикой и решением. Клиент не может «наврать решение»,
потому что сервер пересчитывает; клиент не может повторить payload, потому что
nonce одноразовый.

---

## 7. Провайдеры (18 штук)

Классы доверия: **SA** = self-asserted (самозаявлено), **CR** = challenge-response,
**DB** = distance-bounded / authenticated (с привязкой к расстоянию/железу).

| # | Провайдер | Что доказывает | Класс | Потолок confidence |
| --- | --- | --- | --- | --- |
| 1 | `qr-dynamic` | скан динамического QR с TOTP | CR | `1.0` |
| 2 | `gnss` | координата внутри геозоны | SA | `0.45` (масштабируется вниз) |
| 3 | `ble` | близость маяка (RSSI / GATT / Channel Sounding) | SA→DB | `0.45` (passive/GATT) / `0.9` (CS) |
| 4 | `wifi` | близость к доверенным BSSID (RSSI / RTT) | SA→DB | `0.45` (RSSI/FTM) |
| 5 | `ip-net` | сетевой контекст (ASN, RTT, дата-центр) | SA | `0.45` |
| 6 | `cellular` | сотовая ячейка + timing advance | SA | `0.45` / `0.2` (без TA) |
| 7 | `baro` | барометрическая высота | SA | `0.45` |
| 8 | `imu` | шаги + движение | SA | `0.45` |
| 9 | `ambient` | шум/свет/температура | SA | `0.4` |
| 10 | `uwb` | ToF-расстояние + азимут, secure ranging | DB | `0.95` / `0.38` (без сессии) |
| 11 | `nfc` | касание метки ≤4 см, NDEF nonce + счётчик | CR | `0.95` |
| 12 | `ultrasonic` | приём ультразвукового nonce (18–22 кГц) | CR | `0.45` |
| 13 | `vlc` | световой код через камеру | CR | `0.45` |
| 14 | `cv` | совпадение лица + liveness + VPS | SA | `0.45` |
| 15 | `p2p-witness` | кворум Ed25519-свидетелей рядом | CR | `0.85` |
| 16 | `tee-attest` | целостность приложения/железа (App Attest / Play Integrity) | authenticated | `0.0` (потолок `0.49`) |
| 17 | `biometric` | владение устройством (Face ID / Touch ID / BiometricPrompt) | authenticated | `0.45` |
| 18 | `zk-location` | точка внутри полигона без раскрытия точки | SA + серверная перепроверка | `0.45` |

Кратко по каждому (source / анти-спуф / ограничения):

1. **`qr-dynamic`** — чистый софт (без сенсора), скан приходит через
   `metadata["qrPayload"]`. TOTP 6 цифр / 30 с / ±1 окно. Анти-спуф:
   `replay_detected` при несовпадении nonce/будущем времени/возрасте >60 с/неверном
   TOTP. Ограничение: реле — QR можно переслать; серверный хук
   `QrTotpEvidenceVerifier` перепроверяет TOTP и его привязку к challenge.
2. **`gnss`** — `GnssSource::current_fix()`. confidence = `0.45 × accuracy ×
   satellites × constellation × C/N0 × OSNMA`. Анти-спуф: `mock_location_detected`,
   `velocity_anomaly`; hints `osnma_authenticated`/`constellation_count`/
   `mean_cn0_dbhz` только понижают confidence. Ограничение: координата всё равно
   самозаявлена; `isMock` обходится.
3. **`ble`** — `BleSource::{scan, gatt_challenge, channel_sounding}`. Три режима
   (`BleRangingSecurity`): passive (RSSI), GATT (обладание секретом, **релеабельно**),
   Channel Sounding (PBR+RTT, **distance-bounded**). `distance_bounded=Some(true)`
   только при валидном аутентифицированном CS-измерении (0–150 м); иначе fallback
   ≤0.45. Ограничение: CS — контракт провайдера, нативный драйвер и FFI-мост пока отсутствуют.
4. **`wifi`** — `WifiSource::{scan, range}`. `WifiRange { distance_m, security }`
   сообщает фактический режим ранжирования. Только Secure FTM (802.11az) /
   Wi-Fi PD distance-bounded; обычный FTM/RSSI/NAN-RTT релеабелен (≤0.45).
   Анти-спуф: amplifier-эвристика, relay-детект (в `raw`).
5. **`ip-net`** — `IpNetSource::probe()`. Анти-спуф: дата-центр/хостинг ASN,
   аномальная задержка, нестабильный туннель (в `raw`). Ограничение: грубая эвристика.
6. **`cellular`** — `CellularSource::serving_cell()`. Доверенная ячейка +
   дистанция по timing advance; без TA — `0.2`. Анти-спуф: `untrusted_cell`,
   `ta_distance_exceeded`, `weak_signal` (в `raw`).
7. **`baro`** — `BaroSource::read_pressure()`. Высота по гипсометрической формуле,
   диапазон + детект «прыжка». Анти-спуф: `velocity_anomaly` на прыжок.
8. **`imu`** — `ImuSource::sample()`. Подсчёт шагов + гейт «движение/статика».
   Анти-спуф: `velocity_anomaly` при несоответствии цели шагов.
9. **`ambient`** — `AmbientSource::read()`. Кросс-чек шум/свет/температура.
   Слабый фактор (`0.4`), тривиально спуфится.
10. **`uwb`** — `UwbSource::{range_once, start_secure_session}`. ToF (±10 см) +
    азимут; secure session (непустой token) — защита от релея. `0.95` только при
    secure session; иначе `0.38`. Ограничение: «secure session» — прикладной token,
    а не PHY-level STS (см. §13).
11. **`nfc`** — `NfcSource::{read_tag, read_sun}`. UID + NDEF nonce + строго
    растущий счётчик + (опц.) keyed SUN. Анти-спуф: `replay_detected` на
    свежесть/счётчик/nonce. Ограничение: UID можно клонировать; полноценный
    NTAG 424 DNA SDM (AES-CMAC) — серверный `SdmVerifier` (P0-6, в коде).
12. **`ultrasonic`** — `UltrasonicSource::{play, capture}`. OOK-код 18–22 кГц с
    nonce. Анти-спуф: `replay_detected` + `timestamp_delta_ms`. Ограничение:
    «приём кода» — самозаявленный факт, релеабельно.
13. **`vlc`** — `VlcSource::capture_frames()`. OOK/Manchester-световой код через
    камеру. Аналогично ultrasonic.
14. **`cv`** — `CvSource::{capture_face, localize_scene}`. Косинусная близость
    эмбеддинга + порог liveness + (опц.) VPS-геозона. Анти-спуф: `replay_detected`
    на старый/будущий кадр и низкий liveness; `injection_detected` из источника.
    Ограничение: **не сертифицированный PAD**; эмбеддинг не уходит в `raw`.
15. **`p2p-witness`** — `WitnessSource::{discover_peers, exchange}`. Кворум
    доверенных устройств, подписывающих каноническое сообщение (nonce). `0.85`
    при `threshold_k` (по умолч. 2) валидных подписях. Ограничение: коллузия/Sybil
    не исключены (свидетели могут быть эмуляторами/сговором).
16. **`tee-attest`** — `TeeAttestSource::attest(nonce)`. Целостность приложения на
    железе. Клиент **не** верифицирует собственную аттестацию → `0.0` по умолчанию
    (потолок `0.49`). Полная проверка — серверная (`attestation`-крейт).
17. **`biometric`** — `BiometricSource::authenticate(reason)`. Явный `success` +
    разрешённая модальность + свежесть. `0.45`; владение устройством, не локация.
    Анти-спуф: `replay_detected`/`timestamp_delta_ms` на старый результат.
18. **`zk-location`** — `ZkLocationSource::{honest_location, witness}`. Groth16-
    доказательство «точка внутри полигона» **без раскрытия точки**; сервер
    перепроверяет через `ZkLocationVerifier`. `0.45`. Ограничение: скрывает
    координату, но не делает её честной; требует trusted setup (ceremony).

---

## 8. Политики и confidence

**Confidence** — число `[0,1]`, которое **вычисляет провайдер** (устройство), а
сервер только копирует, но не измеряет независимо. Поэтому высокий confidence у
self-asserted провайдера — всё ещё «самозаявленное число». Порог политики по
умолчанию `0.5`.

**Правила (Rule)** — рекурсивное дерево:

| Правило     | Семантика                                     |
| ----------- | --------------------------------------------- |
| `Provider`  | лист: берёт confidence провайдера (опц. вес). |
| `All`       | логическое **И** → минимум (слабое звено).    |
| `Any`       | логическое **ИЛИ** → максимум.                |
| `Weighted`  | взвешенное среднее.                           |
| `Threshold` | жёсткий фильтр: ребёнок ниже порога → 0.      |

Политика дополнительно имеет: `threshold` (по умолч. 0.5), `fallbacks` (замена
недоступного провайдера), `min_contributors` (минимум внёсших вклад), и (новое)
`privacy_profile` + `require_distance_bounded`.

Пример политики: `All([qr-dynamic, Any([gnss, ble])])`, `threshold=0.6`,
`fallbacks=[wifi]` — «QR **и** хотя бы один location-фактор, при недоступном GNSS
— Wi-Fi».

**Ключевой приём.** Self-asserted провайдеры имеют потолок **≤0.45** — ниже
дефолтного порога 0.5, поэтому **одна** подделанная самозаявленная величина не
может в одиночку дать `Accepted`. Высокий confidence (0.85–1.0) — только у
challenge-response / distance-bounded / authenticated факторов. Это правило
«потолков» — сердце модели доверия.

---

## 9. Серверная авторитетность

Клиент подписывает payload, но **решение принимает сервер** (`ServerVerifier`,
`crates/verifier/src/server.rs`). Клиентский `result.decision` никогда не читается.

12 шагов (каждый провал — короткое замыкание):

1. **Подпись** по зарегистрированному ключу субъекта (до всякой мутации состояния,
   чтобы мусорная подпись не «сожгла» nonce).
2. **Схема** `== PAYLOAD_SCHEMA`.
3. **Поиск challenge** — `payload.challenge.id` обязан существовать в store
   (самодельный/чужой challenge отклоняется).
4. **Потребление nonce** (атомарно, один раз) — повтор = replay.
5. **Свежесть** — структура + expiry (с допуском на clock skew).
6. **Audience** — анти-меж-RP-replay.
7. **Subject / action** — challenge должен быть выдан именно для этого субъекта/действия.
8. **Политика** — `policy_id` в allowlist, `policy_hash` совпадает (анти-подмены политики).
9. **Перепроверка evidence** — по `EvidenceVerifier`-хукам (§ниже).
10. **Пересчёт политики** по перепроверенной карте evidence.
11. **Degraded** — по умолчанию **отклоняется**.
12. **Решение** — авторитетно серверное `Accepted`.

**`ChallengeStore`** — хранилище выданных challenge'ей с одноразовым `consume()`
(атомарная пометка «использовано»). **`PolicyRegistry`** — allowlist политик +
канонический `policy_hash`.

**`EvidenceVerifier`-хуки** возвращают:

| Вердикт | Смысл | Эффект |
| --- | --- | --- |
| `Pass` | доказательство перепроверено криптографически | допускается |
| `Fail(reason)` | не прошло / нельзя проверить | **выбрасывается** (confidence 0) |
| `NotApplicable` | хука нет | допускается как **непроверенный клиентский хинт** |

Состояние хуков на 0.1.1: реальные серверные верификаторы существуют для
**`zk-location`** (`ZkLocationVerifier`), **`qr-dynamic`**
(`QrTotpEvidenceVerifier`), **`p2p-witness`** (`P2pWitnessEvidenceVerifier`),
**`tee-attest`** (`AppAttestVerifier`/`PlayIntegrityVerifier`) и **`nfc`**
(`SdmVerifier`); оператор внедряет их в hook map. В `verifier::hooks` остаются
только fail-closed заглушки `TeeAttestEvidenceVerifier` и `NfcSdmEvidenceVerifier`
(для развёртываний, не подключивших реальный верификатор). Все пассивные сенсоры
(GPS/BLE/Wi-Fi/… ) — `NotApplicable` (клиентские хинты).

`allow_unverified_hints` (по умолчанию **выкл**) разрешает непроверенным хинтам
сохранять их клиентскую confidence; иначе она обнуляется fail-closed.

**`CorroborationSource`** — серверный источник **нового** доказательства, которого
клиент не видел. Реализация — `camara` (CAMARA DLV): сервер спрашивает оператора
«этот MSISDN сейчас в этой зоне?» и получает коорд-independent вердикт
`TRUE`/`PARTIAL`/`FALSE`/`UNKNOWN` (confidence 0.75 / 0.40 / 0.0 / нет сигнала).
Это независимый от устройства фактор.

Итог: **сервер перепроверяет** то, что имеет криптографическую природу (ZK,
аттестация, SDM — когда подключено); **не перепроверяет** самозаявленные сенсоры —
их роль ограничена низкими потолками и слиянием с перепроверяемым фактором.

---

## 10. Криптография — доступно

| Механизм | Что делает | Где |
| --- | --- | --- |
| **Ed25519** | подпись payload (целостность + владение ключом). | `core/src/signer.rs` |
| **RFC 8785 JCS** (`serde_jcs`) | детерминированная сериализация для подписи: ключи отсортированы, числа в ECMAScript-формате. Схема `kairotopos.attestation/v2` (v1 подписи не валидны). | `core/src/payload.rs` |
| **Groth16 / BLS12-381** | ZK-доказательство «точка внутри полигона»: 660 R1CS-ограничений, 386 публичных входов, **192-байтный** сжатый proof, ~190 мс prove / ~75 мс verify (debug). | `provider-zk-location` |
| **AES-CMAC SDM** (NTAG 424 DNA) | подпись метки над UID‖счётчиком — аутентификация метки + свежесть касания. | `provider-nfc/src/sdm.rs` |
| **App Attest / Play Integrity** | X.509-цепочка (ECDSA **и** RSA-SHA256), JWS (ES256/RS256), `clientDataHash`/`requestHash`-привязка к payload. | `attestation`-крейт |
| **EAT / EAR** | отображение вердиктов аттестации в EAT-образные claims + EAR-подобный вектор доверия (маппинг, не полная конформность). | `attestation/src/eat.rs` |
| **SHA-256** | хэши привязки: `binding_hash` (nonce‖challenge_id‖issued_at), `polygon_hash`, `policy_hash`. | `core`, `provider-zk-location` |
| **HMAC-SHA256** | GATT challenge-response, NFC keyed SUN, TOTP (SHA1/SHA256/SHA512). | `provider-ble`, `provider-nfc`, `totp` |

Зачем JCS: подпись должна быть воспроизводима на любом языке (Swift/Kotlin/Python/
Go), чтобы третья сторона могла переканонизировать payload и проверить подпись.
`serde_json::to_string` (v1) зависел от порядка полей Rust; JCS — стандарт (RFC 8785)
с кросс-языковыми тест-векторами.

---

## 11. Аттестация устройств и ключей (P0-2)

Проблема: Ed25519-ключ, которым подписан payload, — это **софтверный** ключ.
«Полезная нагрузка подписана ключом K» ещё не значит «K принадлежит настоящему
устройству X» — ключ мог быть извлечён или приложение модифицировано.

Аттестация решает это в два слоя:

- **Layer A** — Ed25519-подпись (целостность + владение ключом).
- **Layer B** — платформенная аттестация «настоящее приложение на настоящем
  железе», **привязанная к payload** через App Attest `clientDataHash` /
  Play Integrity `requestHash`.

`attestation`-крейт (серверная сторона) умеет:

- **App Attest** — парсинг CBOR `attestation`/`assertion`, извлечение nonce-расширения
  и аттестованного P-256 ключа, проверка X.509-цепочки (ECDSA + RSA-SHA256) до
  закреплённого корня Apple, проверка ECDSA-P256 подписи assertion над
  `authData ‖ clientDataHash`.
- **Play Integrity** — парсинг JWS, проверка ES256/RS256 по закреплённым ключам
  и/или ротируемому `JwksProvider`, чтение вердиктов `deviceIntegrity`/
  `appIntegrity` + `requestHash`.
- **Key binding** — `AppAttestKeyStore` (счётчик чтений на ключ), `AttestedKeyRegistry`
  (`key_id → аттестованный ключ`, `retire`/`rotate`), `RevocationList`.
- **EAT/EAR** — сериализуемые claims + вектор доверия из исходов проверки.
- **Онлайн-швы** (без сети в крейте): JWKS-ротация (`JwksProvider` + TTL-кэш),
  DeviceCheck receipt exchange за `DeviceCheckTransport` + `DeviceCheckReceiptVerifier`
  (fail-closed `Disabled` по умолчанию). HTTP-клиенты поставляет оператор.

Нюанс честности: аттестация — это **фактор целостности**, а не фактор локации.
Она отвечает «настоящее ли приложение/железо», но не «где пользователь». Поэтому
`tee-attest` по умолчанию даёт `0.0` confidence (клиент не верифицирует собственную
аттестацию) с потолком `0.49` (< 0.5), и должна **сливаться** с location-фактором.

На 0.1.1: верификаторы аттестации **существуют** (P0-2 закрыт по коду), но
разрешение ключа субъекта в `ServerVerifier` по умолчанию — **операторская таблица**
(`KeyRegistry`), а внедрение `AppAttestVerifier`/`PlayIntegrityVerifier` в hook map —
задача оператора. Привязка ключа к железу «из коробки» — следующий уровень зрелости.

---

## 12. Приватность

Подписанный payload — это **портативный credential**: в offline/третьестороннем
режиме его может прочитать любой, кому его передали. Приватность — свойство того,
**что попадает в `PresenceEvidence.raw` до подписи**.

Модуль `core/src/privacy.rs` реализует три профиля (`Policy.privacy_profile`,
по умолчанию `Minimal`):

| Профиль | Поведение |
| --- | --- |
| `Minimal` (default) | **default-deny allowlist**: остаются только hook-required поля (ZK proof, `key_id`/`assertion`, SDM MAC/счётчик) + явный список не-идентифицирующих сводок (счётчики, дистанции, булевы флаги, тайминги). Всё остальное — включая неизвестные поля будущих провайдеров — **отбрасывается**. |
| `Standard` | дополнительно сохраняет грубые/производные поля (ASN, счёты, дистанции), но отбрасывает точные идентификаторы (IP, cell id, UID, peer id). |
| `Audit` | сохраняет всё (диагностика; никогда не по умолчанию). |

Что отбрасывается в `Minimal`: `source_ip`, `asn`, `serving_cell_id`/`lac_tac`,
`peer_id`, `bbox`, CV-скоры; `uid_hex` отбрасывается, **кроме** случая, когда в
evidence есть `sdm_mac` (тогда UID сохраняется для серверной SDM-проверки — MAC
покрывает `UID‖счётчик`). Что **остаётся всегда** (аудит-флор):
`provider_id`, `EvidenceKind`, `challenge_id`, `nonce`, `collected_at`, `confidence`,
булевы `AntiSpoofSignals`, hook-required крипто-материал.

Приватность **кооперативная**: злонамеренный клиент может вернуть PII в `raw` и
подписать. `Minimal` гарантирует «послушный клиент не сливает PII», а не «payload
не может содержать PII» (жёсткое серверное отклонение неизвестных ключей — P2).
Также: только `zk-location` даёт настоящую гарантию «координата не покидает
устройство»; аттестация/NFC привязаны к стабильным идентификаторам ключа/метки.

---

## 13. Модель угроз и что продукт НЕ обещает

Нормативный документ — [`docs/SECURITY-MODEL.md`](./SECURITY-MODEL.md). Если
какой-то документ обещает больше, чем он, — верит ему. (Прим.: отдельные его
строки — «подпись поверх serde_json», «хуки — stub'ы», «privacy P1-8» — уже
**устарели** относительно кода: реализованы JCS v2, верификаторы аттестации/SDM,
серверные хуки qr/p2p, privacy-pass. Ниже — актуальная картина по коду.)

Что Kairotopos **не** обещает в текущем виде:

1. **Правдивость координаты.** Программа может выдумать любую точку внутри
   геозоны. ZK прячет координату, но не делает её честной.
2. **Защиту от релеев.** challenge-response по BLE/NFC/QR/ультразвуку/VLC релеабелен;
   только **distance bounding** (BLE CS, UWB STS, 802.11az) закрывает реле, и оно
   в 0.1.1 реализовано лишь частично (BLE CS — контракт провайдера; UWB
   «secure session» — прикладной token, не PHY-STS).
3. **Железно-привязанную идентичность.** Софтверный ключ до полной связки P0-2 с
   аттестацией; разрешение ключа — операторская таблица.
4. **Перепроверку пассивных сенсоров.** Реальные хуки есть у `zk-location`,
   `qr-dynamic`, `p2p-witness`, `nfc` (`SdmVerifier`) и `tee-attest`
   (`AppAttestVerifier`/`PlayIntegrityVerifier`) — их внедряет оператор; пассивные
   сенсоры (GPS/BLE/Wi-Fi/…) остаются непроверенными клиентскими хинтами.
5. **Независимость свидетелей.** `p2p-witness` не мешает коллузии/Sybil.
6. **Сертифицированный PAD.** CV-«liveness» — не ISO/IEC 30107-3.
7. **Trusted setup Groth16.** Компрометация случайности обряда = подделка
   zk-доказательств; production требует ceremony + хранение ключей + pin `vk_id`.
8. **Глобальную приватность.** Гарантия «координата не уходит» — только у
   `zk-location`.

Ключевое: **presence — это риск-сигнал, а не фактор аутентификации** (NIST
800-63B-4). Вывод Kairotopos следует использовать как повышение уверенности
*вместе* с настоящим фактором (пароль/биометрия/ключ), а не вместо него.

---

## 14. FFI и мобильные биндинги

`kairotopos-ffi` (uniffi **0.33**, proc-macro mode) мапит домен core в
FFI-безопасные record/enum и экспортирует **8 callback-мостов** `*Source`:

| Мост | Callback | Экспорты |
| --- | --- | --- |
| GNSS | `GnssSourceCallback` | `gnss_check_availability`, `gnss_request_permissions`, `gnss_verify` |
| BLE | `BleSourceCallback` | `ble_*`, `ble_verify(_with_config)` |
| Wi-Fi | `WifiSourceCallback` | `wifi_*`, `wifi_verify(_with_config)` |
| UWB | `UwbSourceCallback` | `uwb_*`, `uwb_verify(_with_config)` |
| NFC | `NfcSourceCallback` | `nfc_*`, `nfc_verify(_with_config)` |
| TEE-attest | `TeeAttestSourceCallback` | `tee_attest_*`, `tee_attest_verify(_with_config)` |
| Ultrasonic | `UltrasonicSourceCallback` | `ultrasonic_*` (+ `play_nonce`) |
| Biometric | `BiometricSourceCallback` | `biometric_*`, `biometric_verify(_with_config)` |

Механика: uniffi не экспортирует Rust-трейты напрямую, поэтому на каждый `*Source`
есть `#[uniffi::export(callback_interface)]`-зеркало + тонкий `Callback*Source`
адаптер; Swift/Kotlin реализуют callback поверх реальных OS API, адаптер реализует
трейт, экспорты прогоняют неизменённый провайдер. Плюс доменные операции
(`create_challenge`, `evaluate_policy`, `sign_payload`, …) и legacy scaffold.

Сгенерированные исходники **закоммичены** в `bindings/swift` + `bindings/kotlin`
(см. [`docs/BINDINGS.md`](./BINDINGS.md)). Генерация:

```text
cargo install uniffi --version 0.33.0 --features cli
cargo build -p kairotopos-ffi --release
uniffi-bindgen generate --library target/release/libkairotopos_ffi.dylib \
    --language swift --out-dir bindings/swift
# (и --language kotlin)
```

Нюанс: BLE Channel Sounding и другие нативные только-железо пути пока **не**
в FFI-мосте (BLE mirror — 2 варианта: `Passive`/`GattChallengeResponse`; core
`ChannelSounding` мапится fail-closed в `GattChallengeResponse` до появления
нативного CS-callback).

---

## 15. Как запустить и использовать

```powershell
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
cargo build --workspace --release     # собрать всё
cargo test --workspace                # 762 тест
cargo fmt --all --check               # форматирование
cargo clippy --workspace --all-targets -- -D warnings   # линт
```

Подключить нужные крейты:

```toml
[dependencies]
kairotopos-core = "0.1"
kairotopos-provider-qr-dynamic = "0.1"
```

Минимальный скетч (клиент):

```rust
use kairotopos_core::challenge::ChallengeBuilder;
use kairotopos_core::policy::{Policy, Rule};
use kairotopos_core::provider::{PresenceProvider, ProviderRegistry};
use kairotopos_core::verifier::PresenceVerifier;

let secret = kairotopos_totp::base32_decode("JBSWY3DPEHPK3PXP")?;

let mut registry = ProviderRegistry::new();
registry.register(QrPresenceProvider::new(secret));
let verifier = PresenceVerifier::new(registry);

let challenge = ChallengeBuilder::new().ttl_ms(60_000).build()?;
let policy = Policy {
    id: "qr-only".into(),
    rule: Rule::provider("qr-dynamic"),
    threshold: None,
    fallbacks: vec![],
    min_contributors: None,
    privacy_profile: None,          // None → Minimal
    require_distance_bounded: false,
};
let payload = verifier.verify(&policy, &challenge, now_ms, None)?;
// payload.result.decision ∈ { Accepted, Rejected, Insufficient }
```

Серверная сторона (stateful, авторитетная) — через `ServerVerifier` +
`ChallengeIssuer` + `ChallengeStore` + `PolicyRegistry` + хуки `EvidenceVerifier`
(полный пример — [`docs/SERVER-VERIFICATION.md`](./SERVER-VERIFICATION.md); готовый
сквозной пример — `cargo run -p kairotopos-examples`, см.
[`docs/QUICKSTART.md`](./QUICKSTART.md)).

---

## 16. Как читать код: карта репозитория

```
kairotopos/
├── crates/
│   ├── core/                # ядро: types, policy, verifier, signer, payload,
│   │                        #   evidence (EvidenceVerifier/CorroborationSource),
│   │                        #   privacy (redaction), challenge, error, util
│   ├── geo/                 # haversine, geofencing, rssi→distance, altitude
│   ├── totp/                # RFC 6238/4226 + base32
│   ├── provider-*/          # 18 провайдеров (src/lib.rs = чистая логика + *Source)
│   │   ├── provider-gnss/   #   эталонный *Source-паттерн
│   │   ├── provider-zk-location/ # Groth16-схема, proof, verifier, polygon
│   │   └── provider-nfc/    #   sdm.rs = NTAG 424 DNA SDM (AES-CMAC)
│   ├── attestation/         # App Attest / Play Integrity, X.509, eat, jwks, keystore
│   ├── camara/              # CAMARA DLV (CorroborationSource)
│   ├── verifier/            # ServerVerifier, ChallengeStore, PolicyRegistry, hooks
│   └── ffi/                 # uniffi 0.33: mirror, bridge, 8 callback-мостов
├── examples/quickstart      # сквозной пример (cargo run -p kairotopos-examples)
├── bindings/swift, bindings/kotlin   # сгенерированные биндинги
├── docs/                    # 12+ дизайн-доков (см. §19)
├── scripts/gen-bindings.*   # генерация биндингов
└── fuzz/                    # proptest/fuzz (canonicalize, policy_eval, policy_hash)
```

Как читать «с нуля»: (1) `core/src/types.rs` — доменные типы; (2) `core/src/
provider.rs` + `provider-gnss/src/lib.rs` — контракт и эталон провайдера; (3)
`core/src/policy.rs` — движок политик; (4) `verifier/src/server.rs` — серверная
авторитетность; (5) любой другой провайдер — повторение того же паттерна.

---

## 17. Известные ограничения и отложенное

- **P1-2 BLE Channel Sounding** — контракт провайдера готов (native-Rust);
  нативный BLE_CS-драйвер и UniFFI-callback пока отсутствуют.
- **Операторские транспорты** — HTTP-клиенты для Google JWKS и Apple DeviceCheck
  `attestationData`, офлайн-парсинг PKCS#7 — трейты/швы есть, реализации отложены.
- **`tee-attest` / `nfc`** — реальные верификаторы есть, но требуют внедрения
  оператором; в `hooks.rs` остаются их fail-closed заглушки. (`qr-dynamic` и
  `p2p-witness` уже имеют реальные серверные верификаторы.)
- **P1-9 H3-ZK** — оценён и отложен (`docs/H3-ZK.md`).
- **CV не является сертифицированным PAD**; предпочитать платформенную биометрию.
- **Нет distance bounding «из коробки»** на уровне железа (см. §13).
- **Публикация** — только GitHub; **без crates.io** (по договорённости).

---

## 18. FAQ

1. **Можно ли подделать?** Самозаявленные факторы — да (это заложено в модель);
   но потолки (≤0.45) не дают им в одиночку пройти политику, а сервер перепроверяет
   то, что имеет криптографическую природу (ZK, аттестация, SDM).
2. **А если у пользователя root / jailbreak?** Тогда `isMock` и многие сенсоры
   ненадёжны; реальный барьер — аппаратная аттестация (App Attest / Play Integrity)
   и distance-bounded ranging, а не флаги ОС.
3. **Насколько точен ZK?** Классификация на целочисленной сетке (см-масштаб);
   точка в пределах одной ячейки сетки от ребра может «перевернуться». На ребре —
   «внутри». Proof 192 байта, ~190 мс prove / ~75 мс verify (debug).
4. **Зачем 18 провайдеров?** Ни один фактор не идеален; слияние независимых
   модальностей (радио + визуал + среда + социальное + крипто) повышает цену
   атаки и позволяет graceful degradation.
5. **Что если датчика нет?** Политика использует `fallbacks`: недоступный провайдер
   заменяется на следующий, а результат помечается `degraded` (сервер по умолчанию
   отклоняет degraded — оператор решает, разрешать ли).
6. **Кто принимает решение — клиент или сервер?** Сервер. Клиент собирает/подписывает;
   сервер пересчитывает политику по перепроверенным доказательствам.
7. **Это замена паролю?** Нет. Это **риск-сигнал** поверх настоящей аутентификации
   (NIST 800-63B-4: геолокация не меняет AAL).
8. **Что такое trusted setup и почему это важно?** Groth16 требует разового обряда
   генерации параметров; кто видел случайность — может подделывать доказательства.
   Production = ceremony + хранение ключей + pin `vk_id`.
9. **Релеабельна ли BLE/NFC/QR?** Да, как challenge-response по каналу без измерения
   времени. Закрывают реле только distance-bounded (BLE CS, UWB STS, 802.11az).
10. **Уходит ли моя координата на сервер?** По умолчанию (`Minimal`) — нет; `raw`
    редakтируется, координаты в нём не эмитятся, а `zk-location` вообще не раскрывает
    точку. Но сервер видит ваш IP на транспортном уровне.
11. **Что если злоумышленник модифицирует приложение?** Он может подписать любой
    `decision=Accepted`; поэтому сервер не доверяет клиентскому решению и
    перепроверяет доказательства.
12. **Почему у `tee-attest` confidence 0.0?** Клиент не может верифицировать
    собственную аттестацию; вердикт выносит сервер. По умолчанию клиентский вклад —
    ноль (потолок 0.49).
13. **Свидетели могут сговориться?** Да; `p2p-witness` — corroboration, а не proof,
    пока ключи свидетелей не аттестованы и не distance-bounded.
14. **Как это собрать под Android/iOS?** Через `kairotopos-ffi` (uniffi 0.33):
    нативные `*Source` реализуются на Swift/Kotlin, Rust-ядро остаётся общим.

---

## 19. Приложение: документы

| Документ | Что внутри |
| --- | --- |
| [`README.md`](../README.md) | обзор, таблица крейтов, roadmap, быстрый старт. |
| [`ARCHITECTURE.md`](../ARCHITECTURE.md) | кодовая архитектура, домен, `*Source`-паттерн, FFI-правила. |
| [`PLANNING.md`](../PLANNING.md) | milestones M0–M11 (все ✅) + post-milestone. |
| [`CHANGELOG.md`](../CHANGELOG.md) | история релизов 0.1.0 и 0.1.1. |
| [`docs/RELEASE.md`](./RELEASE.md) | чек-лист релиза, gate, генерация биндингов, ограничения. |
| [`docs/PROVIDERS.md`](./PROVIDERS.md) | справочник по провайдерам (source, config, confidence, анти-спуф). |
| [`docs/SERVER-VERIFICATION.md`](./SERVER-VERIFICATION.md) | спецификация серверной авторитетности. |
| [`docs/SECURITY-MODEL.md`](./SECURITY-MODEL.md) | **нормативная** модель угроз и границы обещаний. |
| [`docs/ATTESTATION.md`](./ATTESTATION.md) + [`docs/ATTESTATION-BREADTH.md`](./ATTESTATION-BREADTH.md) | аппаратная аттестация и её покрытие. |
| [`docs/PRIVACY.md`](./PRIVACY.md) | privacy-профили и редakция. |
| [`docs/SECURE-RANGING.md`](./SECURE-RANGING.md) | стратегия distance bounding (UWB/BLE/Wi-Fi). |
| [`docs/CAMARA.md`](./CAMARA.md) | CAMARA DLV-адаптер. |
| [`docs/ZK-LOCATION.md`](./ZK-LOCATION.md) | zk-location: дизайн + реализация (Groth16). |
| [`docs/H3-ZK.md`](./H3-ZK.md) | оценка H3-подхода к ZK (отложено). |
| [`docs/BINDINGS.md`](./BINDINGS.md) | сгенерированные Swift/Kotlin биндинги. |
| [`docs/RESEARCH.md`](./RESEARCH.md) | технологический ландшафт + приоритизированный список (P0/P1/P2). |
| [`docs/QUICKSTART.md`](./QUICKSTART.md) | быстрый старт с примерами. |
| [`docs/PUBLISHING.md`](./PUBLISHING.md) | публикация крейтов на crates.io (порядок, лимиты, скрипт). |
| [`docs/HABR.ru.md`](./HABR.ru.md) | статья-разбор для Хабра на базе этого отчёта. |

---

## English summary

Kairotopos is a **Rust SDK for multi-factor Proof of Presence**: it fuses 18
independent sensor modalities (GNSS, BLE/Wi-Fi/UWB ranging, NFC, QR+TOTP,
ultrasonic/VLC, camera, biometrics, hardware attestation, P2P witnesses, and a
zero-knowledge geofence proof) behind a declarative `Policy` engine, signs the
result as an Ed25519 `PresencePayload` (RFC 8785 JCS, schema v2), and hands it to a
**stateful, server-authoritative `ServerVerifier`** that owns the challenge
lifecycle, consumes nonces exactly once, re-verifies what it can (ZK proofs,
attestation, SDM), and re-evaluates the policy itself.

The central security idea: self-asserted sensors are capped at `≤ 0.45` (below the
default `0.5` accept threshold), so a fabricated "I am here" reading cannot pass a
policy alone; only challenge-response / distance-bounded / hardware-attested factors
reach high confidence. The project is deliberately honest about its limits — it does
**not** promise truthful coordinates, relay resistance without distance bounding, or
a replacement for a real authentication factor: presence is a **risk signal**, not an
AAL factor (NIST SP 800-63B-4). 25 crates, 762 passing tests, uniffi 0.33 with 8
Swift/Kotlin callback bridges.
