# Proof of Presence на Rust: почему «телефон говорит, что я здесь» ничего не стоит — и как 18 сенсоров превращаются в проверяемое доказательство

*Разбор открытого SDK **Kairotopos** — как собрать из GPS, BLE, UWB, NFC, QR, ультразвука, камеры и аппаратной аттестации единый Proof of Presence, которому сервер может верить ровно настолько, насколько он может его перепроверить.*

---

## TL;DR

Любое мобильное приложение может соврать, что оно «здесь»: координаты, Wi-Fi-точки,
сотовая ячейка и даже скриншот подделываются за минуты. **Kairotopos** — это Rust-SDK,
который:

- собирает **18 независимых факторов** (от GPS до zero-knowledge геозоны и аппаратной
  аттестации);
- сводит их в декларативную **политику** (`All`/`Any`/`Weighted`/`Threshold`);
- подписывает результат Ed25519 поверх **RFC 8785 JCS**;
- и отдаёт **серверу**, который перепроверяет то, что можно перепроверить
  криптографически, и выносит **авторитетное решение**.

Главная инженерная идея — **низкие потолки confidence для «самозаявленных» сенсоров**
(≤ 0.45, ниже дефолтного порога 0.5): подделанное «я здесь» не может в одиночку пройти
политику. А ещё проект честно формулирует, чего он **не** обещает.

Код — на GitHub: <https://github.com/KU-KUmber/kairotopos> (v0.1.1, 25 крейтов,
18 провайдеров, 762 теста).

---

## Проблема: «телефон говорит, что он здесь» — не доказательство

Классическая проверка присутствия — спросить у ОС координаты и сверить их с геозоной.
Это ломается десятком способов:

- **Спуфинг локации.** На Android root-инструменты подменяют и координаты, и флаг
  `Location.isMocked()`; на iOS сторонние спуферы, по сообщениям, не помечаются флагом
  «симулировано». Индустрия фиксирует новый вариант спуфинга примерно каждые 18 часов.
- **Релеи.** Challenge-response по каналу без измерения времени (BLE, NFC, QR, ультразвук)
  доказывает только «что-то ответило на nonce», а не «оно рядом»: ответ можно
  ретранслировать по быстрому каналу.
- **Скриншоты и пересылка.** QR-код, фото или подписанный ответ можно переслать другому
  человеку в другом месте.
- **Эмуляторы и виртуальные камеры.** Приложение целиком крутится в эмуляторе, а
  «живое» видео подменяется синтетическим потоком.

Где это важно: букмекеры и игорные лицензии (гео-гейтинг), билеты и пропуска
(анти-бутлегерство), доставка и полевые сотрудники (подтверждение визита), голосования
(независимость участников), финансовые KYC/AML (гео-соответствие).

Важная рамка из NIST SP 800-63B-4: **геолокация — это fraud-индикатор, а не фактор
аутентификации**. Она не меняет AAL транзакции и не заменяет пароль/биометрию. Kairotopos
честно принимает это: его результат — **риск-сигнал**, который повышает уверенность
решения *вместе* с настоящей аутентификацией.

---

## Идея: multi-factor Proof of Presence

Proof of Presence (PoP) = **несколько независимых факторов** + **политика** +
**серверная перепроверка**.

Три класса доверия, на которые делятся все факторы:

| Класс | Примеры | Сервер может перепроверить? |
| --- | --- | --- |
| **self-asserted** (самозаявлено) | GPS-координата, RSSI/Wi-Fi, сотовая ячейка, IMU/барометр, CV-совпадение лица | Нет — это «клиентские хинты» |
| **challenge-response** | QR+TOTP, BLE-GATT, ультразвук, VLC, P2P-свидетели | Частично (если есть хук) |
| **distance-bounded / authenticated** | BLE Channel Sounding, UWB secure ranging, аппаратная аттестация, ZK-геозона | Да (криптографически) |

Из этого деления вытекает всё остальное. Самозаявленный фактор — это число, которое
устройство само себе присвоило. Поэтому его **потолок confidence — 0.45** (ниже порога
0.5), и он не может в одиночку дать `Accepted`. Высокий confidence (0.85–1.0) — только у
факторов, которые сервер может перепроверить или которые distance-bounded.

---

## Архитектура: 25 крейтов и четыре слоя

Репозиторий — Cargo workspace из 25 крейтов (плюс пример `examples/quickstart`). Каждый
провайдер — отдельный крейт, чтобы приложение тянуло только нужные сенсоры.

```
┌───────────────────────────────────────────────────────────┐
│ core:  types, policy (PolicyEngine), verifier, signer,    │
│        evidence (EvidenceVerifier/CorroborationSource),   │
│        privacy (redaction)                                │
│ geo:   haversine, geofencing, rssi→distance, altitude     │
│ totp:  RFC 6238 + base32                                  │
└───────────────────────┬───────────────────────────────────┘
        ┌───────────────┼───────────────────────────────┐
        ▼               ▼                               ▼
 18 × provider-*   server-side (3)                ffi (uniffi 0.33,
  (чистая логика +   verifier (stateful          8 *Source-мостов)
   *Source-трейт)     ServerVerifier)             → Swift/Kotlin
                      attestation (App Attest/
                      Play Integrity)
                      camara (CAMARA DLV)
```

Ключевое архитектурное решение — **инъекция `*Source`**. Провайдер — это чистая,
детерминированная, тестируемая логика без единой строчки про ОС. Железо живёт в нативном
слое (Swift/Kotlin), который реализует трейт:

```rust
pub trait PresenceProvider: Send + Sync {
    fn id(&self) -> ProviderId;                       // "gnss", "qr-dynamic", …
    fn check_availability(&self) -> AvailabilityReport;
    fn request_permissions(&self) -> PermissionReport;
    fn verify(&self, challenge: &PresenceChallenge) -> Result<PresenceEvidence>;
}
```

Трейт `*Source` (например, `GnssSource`) — шов между чистой логикой и нативным слоем.
Это позволяет гонять провайдеры юнит-тестами с `Mock*Source`, а в проде подставлять
реальное железо через FFI.

---

## PolicyEngine: правила, confidence и почему потолки ≤ 0.45

Политика — это рекурсивное дерево правил:

```rust
pub enum Rule {
    Provider(ProviderRule),            // лист: берёт confidence провайдера
    All(Vec<Rule>),                    // AND → минимум («слабое звено»)
    Any(Vec<Rule>),                    // OR  → максимум
    Weighted(Vec<WeightedEntry>),      // взвешенное среднее
    Threshold { threshold: f64, rule: Box<Rule> }, // жёсткий фильтр
}

pub struct Policy {
    pub id: String,
    pub rule: Rule,
    pub threshold: Option<f64>,        // default 0.5
    pub fallbacks: Vec<ProviderId>,    // замена недоступного провайдера
    pub min_contributors: Option<usize>,
    pub privacy_profile: Option<PrivacyProfile>, // default Minimal
    pub require_distance_bounded: bool,
}
```

Пример политики: «QR **и** хотя бы один location-фактор, при недоступном GNSS — Wi-Fi»:

```rust
let policy = Policy {
    id: "front-door".into(),
    rule: Rule::All(vec![
        Rule::provider("qr-dynamic"),
        Rule::Any(vec![
            Rule::provider("gnss"),
            Rule::provider("ble"),
        ]),
    ]),
    threshold: Some(0.6),
    fallbacks: vec!["wifi".into()],
    min_contributors: None,
    privacy_profile: None,
    require_distance_bounded: false,
};
```

**Почему потолки.** `confidence` — число `[0,1]`, которое **вычисляет устройство**.
Сервер его каппирует, но не измеряет независимо. Если бы GPS давал 0.9, то подделанная
координата давала бы 0.9, и политика проходила бы в одиночку. Поэтому самозаявленные
сенсоры зажаты на `0.45` (ниже порога `0.5`), а высокий confidence остаётся только у
факторов, которые сервер может перепроверить. Это правило потолков — сердце модели
доверия, а не «защита от дурака».

---

## ServerVerifier: почему клиентскому decision нельзя верить

Ключевая граница системы: **устройство само вычисляет `decision` и само держит ключ
подписи**. Модифицированное приложение может подписать `decision = Accepted` для любого
мусора. Поэтому сервер **не доверяет** клиентскому `result.decision` и пересчитывает всё
сам.

`ServerVerifier` — это stateful слой из 12 шагов (каждый провал — короткое замыкание):

```
подпись → схема → поиск challenge в store → потребление nonce (одноразовое)
  → свежесть → audience → subject/action → policy (allowlist + hash)
  → перепроверка evidence → пересчёт политики → degraded → решение (серверное)
```

Сервер хранит выданные challenge'и в `ChallengeStore` (одноразовый `consume` — атомарная
пометка «использовано»), политики — в `PolicyRegistry` (allowlist + канонический
`policy_hash`, чтобы нельзя было подменить политику на более слабую).

Перепроверка evidence идёт через хуки `EvidenceVerifier`, которые возвращают:

| Вердикт | Смысл | Эффект |
| --- | --- | --- |
| `Pass` | перепроверено криптографически | допускается |
| `Fail(reason)` | не прошло | **выбрасывается** (confidence 0) |
| `NotApplicable` | хука нет | допускается как непроверенный клиентский хинт |

Минимальный скелет серверной стороны:

```rust
let store   = Arc::new(InMemoryChallengeStore::new());
let keys    = Arc::new(SingleKeyRegistry::new(subject, public_key));
let mut policies = PolicyRegistry::new();
policies.register(policy.clone());

let verifier = ServerVerifier::new(store.clone(), keys, policies)
    .with_evidence_verifier(zk_verifier.into_evidence_verifier()); // ZK-хук

let challenge = ChallengeIssuer::new(store.clone())
    .issue(&subject, &action, &policy_id, policy_hash, &audience, Some(geo), Some(ttl))?;

let outcome = verifier.verify(&envelope, &VerifyContext {
    expected_audience: audience, subject, action,
})?;
// outcome.valid — авторитетное решение сервера
```

`CorroborationSource` — отдельный серверный источник **нового** доказательства, которого
клиент не видел: например, CAMARA DLV, когда сервер спрашивает оператора «этот MSISDN
сейчас в этой зоне?» и получает независимый вердикт.

---

## 18 провайдеров: таблица и три разбора

| Провайдер | Что доказывает | Класс | Потолок confidence |
| --- | --- | --- | --- |
| `qr-dynamic` | скан QR с TOTP | challenge-response | 1.0 |
| `gnss` | координата в геозоне | self-asserted | 0.45 |
| `ble` | близость маяка (RSSI / GATT / CS) | SA→DB | 0.45 / 0.9 (CS) |
| `wifi` | близость к BSSID (RSSI / RTT) | SA→DB | 0.45 |
| `ip-net` | сетевой контекст (ASN, RTT) | self-asserted | 0.45 |
| `cellular` | сотовая ячейка + timing advance | self-asserted | 0.45 / 0.2 |
| `baro` / `imu` / `ambient` | высота / шаги / шум-свет | self-asserted | 0.45 / 0.45 / 0.4 |
| `uwb` | ToF-расстояние + азимут | distance-bounded | 0.95 / 0.38 |
| `nfc` | касание метки ≤4 см + nonce + счётчик | challenge-response | 0.95 |
| `ultrasonic` / `vlc` | ультразвуковой / световой nonce | challenge-response | 0.45 |
| `cv` | совпадение лица + liveness | self-asserted | 0.45 |
| `p2p-witness` | кворум подписанных свидетелей | challenge-response | 0.85 |
| `tee-attest` | целостность приложения/железа | authenticated | 0.0 (потолок 0.49) |
| `biometric` | владение устройством | authenticated | 0.45 |
| `zk-location` | точка внутри полигона без раскрытия точки | SA + серверная проверка | 0.45 |

### GNSS: самый честный «самозаявленный» фактор

GPS — эталонный пример самозаявленного сенсора. `GnssSource::current_fix()` возвращает
координату, а провайдер считает confidence как произведение факторов:

```
0.45 × accuracy × satellites × constellation × C/N0 × OSNMA
```

Интересно, что сигналы `osnma_authenticated` / `constellation_count` / `mean_cn0_dbhz`
могут только **понижать** confidence (например, незааутентифицированный OSNMA-фикс — ×0.5),
но никогда не поднимать потолок. И это правильно: самозаявленная координата остаётся
самозаявленной, даже если она выглядит правдоподобно.

### zk-location: Groth16-геозона без раскрытия координаты

Самый технически интересный провайдер. Он доказывает утверждение

```
∃ P : inside(G, P)  ∧  H = H(nonce ‖ challenge_id ‖ issued_at)
```

— точка `P` внутри публичного полигона `G`, **не раскрывая `P`**. Реализация — **Groth16
над BLS12-381** (arkworks): фиксированная схема на **64 треугольника** с 32-битными
координатами, **660 R1CS-ограничений**, 386 публичных входов и **192-байтный** сжатый
proof (~190 мс prove / ~75 мс verify в debug). Один ключ покрывает все полигоны ≤ 64
вершин. Сервер перепроверяет доказательство через `ZkLocationVerifier`.

Честная оговорка: ZK прячет координату, но **не делает её честной** — программа может
выдумать любую точку внутри геозоны. Плюс Groth16 требует **trusted setup** (обряд
генерации параметров; кто видел случайность — может подделывать доказательства).

### NFC NTAG 424 DNA: SDM и защита от клонирования

`provider-nfc` доказывает «касание метки ≤4 см»: UID + NDEF-nonce + строго растущий
счётчик чтений. Для криптографической аутентификации метки используется **SDM (Secure
Dynamic Message)** NTAG 424 DNA — AES-CMAC-подпись над `UID ‖ read_counter`, которую
сервер перепроверяет через `SdmVerifier`. Это отличает настоящую метку от клона (у клона
нет ключа), хотя и не защищает от релея касания.

### App Attest / Play Integrity: целостность, а не локация

`attestation`-крейт (серверная сторона) проверяет аппаратную аттестацию: для Apple —
CBOR `attestation`/`assertion`, X.509-цепочку (ECDSA **и** RSA-SHA256) до закреплённого
корня и подпись над `authData ‖ clientDataHash`; для Google — JWS (ES256/RS256) и вердикты
`deviceIntegrity`/`appIntegrity` + `requestHash`. Результат отображается в EAT/EAR-образные
claims.

Важно: аттестация отвечает «настоящее ли приложение на настоящем железе», а **не** «где
пользователь». Поэтому `tee-attest` по умолчанию даёт `0.0` (клиент не верифицирует
собственную аттестацию) с потолком `0.49` — и должна сливаться с location-фактором.

---

## Криптография без паники

| Механизм | Зачем |
| --- | --- |
| **Ed25519** | подпись payload: целостность + владение ключом |
| **RFC 8785 JCS** (`serde_jcs`) | детерминированная сериализация для подписи (ключи отсортированы, числа в ECMAScript-формате); схема `kairotopos.attestation/v2` |
| **Groth16 / BLS12-381** | ZK-геозона: 660 ограничений, 192-байтный proof |
| **AES-CMAC (SDM)** | аутентификация NFC-метки над UID‖счётчик |
| **X.509 / JWS / EAT** | аппаратная аттестация и её отображение |

Зачем JCS: подпись должна воспроизводиться на любом языке, чтобы третья сторона могла
переканонизировать payload и проверить её. `serde_json::to_string` зависел от порядка
полей Rust; JCS — стандарт с кросс-языковыми тест-векторами.

---

## Приватность: Minimal default-deny

Подписанный payload — это портативный credential; в offline-режиме его может прочитать
любая третья сторона. Поэтому приватность — свойство того, что попадает в
`PresenceEvidence.raw` **до подписи**.

`PrivacyProfile` имеет три уровня, по умолчанию **`Minimal`** — это default-deny
allowlist: остаются только hook-required поля (ZK proof, `key_id`/`assertion`, SDM MAC/счётчик)
плюс явный список не-идентифицирующих сводок (счётчики, дистанции, булевы флаги). Всё
остальное — включая неизвестные поля будущих провайдеров — отбрасывается. `Standard`
дополнительно сохраняет грубые поля (ASN), `Audit` — всё (диагностика).

Честная оговорка: редakция **кооперативная** — злонамеренный клиент может вернуть PII и
подписать. И только `zk-location` даёт настоящую гарантию «координата не покидает
устройство».

---

## Чего проект НЕ обещает

Это самое ценное в проекте — он честно формулирует границы (нормативный документ —
`SECURITY-MODEL.md`):

1. **Правдивость координаты** — программа может выдумать любую точку внутри геозоны.
2. **Защиту от релеев** — challenge-response релеабелен; distance bounding (BLE CS, UWB STS,
   802.11az) реализовано лишь частично.
3. **Железно-привязанную идентичность** — ключ софтверный, пока не связан с аттестацией.
4. **Перепроверку пассивных сенсоров** — GPS/BLE/Wi-Fi остаются клиентскими хинтами.
5. **Независимость свидетелей** — `p2p-witness` не мешает коллузии/Sybil.
6. **Сертифицированный PAD** — CV-«liveness» не проходил ISO/IEC 30107-3.
7. **Trusted setup Groth16** — компрометация обряда = подделка доказательств.

И главное: **presence — это риск-сигнал, а не фактор аутентификации**. Kairotopos
повышает уверенность решения *вместе* с паролем/биометрией, а не вместо них.

---

## Как запустить

Полный сквозной сценарий (сервер выдаёт challenge → клиент с GNSS доказывает присутствие
в геозоне и подписывает payload → сервер принимает; replay/подделка/отклонение политики —
отвергаются) запускается одной командой, без железа и API-ключей:

```bash
cargo run -p kairotopos-examples
```

Плюс:

```bash
cargo build --workspace --release     # собрать всё
cargo test --workspace                # 762 теста
cargo fmt --all --check               # форматирование
cargo clippy --workspace --all-targets -- -D warnings   # линт
```

Детальный разбор вывода и адаптируемый сниппет — в `docs/QUICKSTART.md`.

---

## Что дальше

- **crates.io** — публикация крейтов (пока только GitHub).
- **Native BLE Channel Sounding** — контракт провайдера готов, нужен нативный драйвер и
  UniFFI-callback.
- **EAT / COSE / CWT** — полная стандартная оболочка и interop.
- **H3-ZK** — альтернативная схема геозоны на H3-ячейках (оценена, отложена).
- **Distance bounding из коробки** — UWB P-STS, BLE CS, 802.11az.

---

## Ссылки

- Репозиторий: <https://github.com/KU-KUmber/kairotopos>
- Релизы: <https://github.com/KU-KUmber/kairotopos/releases>
- Полный обзор-погружение: [`docs/REPORT.ru.md`](https://github.com/KU-KUmber/kairotopos/blob/main/docs/REPORT.ru.md)
- Модель угроз: [`docs/SECURITY-MODEL.md`](https://github.com/KU-KUmber/kairotopos/blob/main/docs/SECURITY-MODEL.md)
- Серверная авторитетность: [`docs/SERVER-VERIFICATION.md`](https://github.com/KU-KUmber/kairotopos/blob/main/docs/SERVER-VERIFICATION.md)
- Быстрый старт: [`docs/QUICKSTART.md`](https://github.com/KU-KUmber/kairotopos/blob/main/docs/QUICKSTART.md)
- Справочник провайдеров: [`docs/PROVIDERS.md`](https://github.com/KU-KUmber/kairotopos/blob/main/docs/PROVIDERS.md)

> Статья написана на основе кода и документации Kairotopos v0.1.1. Все цифры (25 крейтов,
> 18 провайдеров, 660 R1CS-ограничений, 192-байтный proof, потолки confidence) сверены с
> исходниками.
