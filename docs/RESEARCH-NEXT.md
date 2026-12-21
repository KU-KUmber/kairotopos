# Kairotopos — Research Addendum: следующий горизонт (2026-12)

**Срез:** 2026-12-22 · **автор:** `researcher` · только этот файл, код не менялся. Дополнение к
[`RESEARCH.md`](./RESEARCH.md) и [`H3-ZK.md`](./H3-ZK.md).
**Контекст (v0.1.1):** 25 крейтов, 18 провайдеров, 762 теста, uniffi 0.33; уже есть JCS v2, stateful
`ServerVerifier` (12 шагов, `ChallengeStore`, `PolicyRegistry`, `EvidenceVerifier`-хуки,
`CorroborationSource`), крейт `attestation` (App Attest / Play Integrity / key attestation /
DeviceCheck / EAT-EAR / JWKS), CAMARA, privacy-профили, `require_distance_bounded`, расширенный
`AntiSpoofSignals`. Вендорские цифры помечены; оценки и предложения — мои.

## 0. TL;DR

| Тема | Главный вывод | Что делать | Приор. |
| --- | --- | --- | --- |
| 1. Риск-скоринг | Rules + ML + разметка + reasons; score — **ранг, не вероятность**; регуляторы требуют объяснимости. | ML не в ядро; сначала `EvidenceVector` + reason codes; риск-слой — опционально поверх политики. | P1 подгот./P2 |
| 2. Стандарты | Набор проверяемых evidence (AR4SI/EAR, V-PEA WHAT+WHERE, OID4VP/HAIP, mdoc, SD-JWT VC), а не один confidence. | `contributions` → `EvidenceVector` с trust-классами; политика на классах; экспорт EAT/EAR/COSE. | **P1** |
| 3. Привязка ключа | App Attest/Key Attestation зрелые, но: сеть 4–8 с, RKP-only с Android 16, revocation, iOS 27 signals, Play-токен — окно. | `AttestationProfile` (`require_attestation` + `require_key_bound`), счётчики, revocation-sync, degradation. | **P1** |
| 4. Офлайн / relay | Офлайн = trust list + status snapshot + окно; QR/BLE handover — транспорт, не близость (hybrid relay). | Server-signed `PresenceReceipt` («accepted в T»); trust anchors; per-action TTL/offline-window. | P2 |
| 5. Ёмкость | Ed25519 — мкс, Groth16 — мс (у нас 75 мс debug); доминируют сеть/БД/аттестация. | Cost model, лимиты, квоты, 429/`Retry-After`, circuit breaker; zk — opt-in. | **P1** |
| 6. Retry/idempotency | Nonce сжигается на шаге 4 **до** проверок; потерянный ответ/сбой → «replay». | Двухфазный consume, idempotent-кэш `(challenge_id, payload_hash)`, retryable-вердикт хуков. | **P1** |
| 7. Distance bounding | Доступно: Android 14+ UWB P-STS, Android 16 `BLE_CS`, iOS 27 BLE CS (аксессуары), 802.11bk-2025/PD; «из коробки» нет. | `security_mode` в UWB (P-STS = `distance_bounded`), BLE CS native+UniFFI, `require_distance_bounded`. | **P1** |

## 1. Адаптивный / риск-скоринг PoP и anti-fraud

### Что известно
- **GeoComply Core:** 1.2 млрд проверок/мес, 99% pass; GPS/GSM/Wi-Fi/IP; «rules engine запускает
  сотни проверок location data, device integrity и identity fraud на каждой транзакции»;
  real-time + история; «ML and human intelligence» — **правила первичны, ML поверх**
  ([GeoComply](https://www.geocomply.com/anti-fraud-and-geolocation-solutions/geocomply-core/)).
- **Radar RF-1** (нояб. 2026): ML-скор 0–100 на проверку (Location Intelligence Graph, >100 млрд
  наблюдений/год), обучение на labels; факторы видны; suggested if-then rules + backtesting;
  **«score ранжирует риск, а не вероятность»**; 0–39 / 40–69 / 70+ ([RF-1](https://radar.com/blog/introducing-rf-1)).
  Risk-токен: `risk.level`, `risk.reasons`, `jti`, single-use, привязка к сессии; «unknown risk takes
  the location path» ([docs](https://docs.radar.com/fraud/overview)).
- **Incognia:** «location signature» GPS+Wi-Fi+BT+cell → уникальные окружения + поведенческий
  «location fingerprint» + risk scoring model
  ([PDF](http://www.incognia.com/hubfs/resources/how-to-series/evidence-list/Incognia_How-To%20Series_Risk%20Assessments%20and%20Evidence.pdf)).
  **reCAPTCHA Enterprise:** скор 0.0–1.0 с шагом 0.1, пороги — на стороне сайта
  ([doc](https://firebase.google.com/docs/app-check/web/recaptcha-enterprise-provider)).
- **ITU-T X.1283 (09/2024) Risk-Based Authentication:** риск-уровни из отклонений поведения,
  «уровень → мера аутентификации», adaptive/step-up, мониторинг
  ([ITU-T](https://www.itu.int/rec/T-REC-X.1283)). **NIST 800-63B-4:** геолокация/IP — fraud
  indicator; не меняет AAL и не заменяет фактор ([800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html)).
- **Регулируемая risk-based логика:** EBA RTS (EU) 2018/389 ст. 18–19 — SCA можно не применять,
  если fraud rate ≤ reference и сумма < ETV, а совокупный fraud rate по исключениям ≤ reference
  ([RTS](https://eba.europa.eu/sites/default/files/documents/10180/1894900/12ac9aa0-acc8-4138-88ac-d33bdf34574b/RTS%20on%20SCA%20and%20CSC%20-%20amended%20by%20EBA%20-%20June%202017.pdf),
  [Q&A](https://eba.europa.eu/single-rule-book-qa/qna/view/publicId/2018_4043)). CFPB: причины
  adverse action — конкретные, не «широкие бакеты» ([CFPB](https://files.consumerfinance.gov/f/documents/cfpb_guidance-compendium_2025-01.pdf)).
  AI Act: credit scoring — high-risk, Art. 13; SR 11-7 / NIST AI RMF — model governance; гибрид
  «правила + XGBoost» — типовая аудируемая практика
  ([AI Act](https://eur-lex.europa.eu/eli/reg/2024/1689/oj), [SR 11-7](https://www.federalreserve.gov/supervisionreg/srletters/sr1107.htm),
  [AI RMF](https://www.nist.gov/itl/ai-risk-management-framework), [обзор 2026](https://doi.org/10.1007/s10462-026-11645-z)).

### Что это значит для нас
- Policy-gate детерминирован и аудируем — плюс; ML в ядро не нужен. Но `EvaluationResult` = скаляр
  `confidence` + строка `reason` (+ `contributions`): нет reason codes, trust-классов, риск-тира,
  калибровки, labels/backtest.
- Покупатель (fintech/iGaming) ждёт risk tier + reasons + step-up; но скор без разметки — фикция.
  Периметр: кредит/страховка/найм → high-risk AI Act + adverse-action; платежи → TRA; iGaming →
  geo-аудит; везде нужны reason codes, версии политик, аудит-лог, human review.

### Рекомендация
- **P1:** `EvidenceVector` + стабильные `reason_code` (§2) — фундамент для всего остального.
- **P2:** опциональный `RiskAssessment { risk_tier, reasons[], recommended_action, model_version }`;
  не `probability` без калибровки; hard gates раньше и моделью не переопределяются; скор не
  «добирает» отсутствующий verified-фактор.
- **P2:** labels → backtest → suggested rules; калибровка (isotonic/Platt) только при метках;
  мониторинг FPR/TPR/дрейфа; model card (SR 11-7), human review, DPIA; геолокация — не единственное
  основание отказа. **Не делать:** универсальный ML на чужих данных; смешивать `confidence` и
  `risk`; заменять policy-gate средним скором.

**Источники:** [GeoComply Core](https://www.geocomply.com/anti-fraud-and-geolocation-solutions/geocomply-core/) · [Radar RF-1](https://radar.com/blog/introducing-rf-1) · [Radar docs](https://docs.radar.com/fraud/overview) · [Incognia](http://www.incognia.com/hubfs/resources/how-to-series/evidence-list/Incognia_How-To%20Series_Risk%20Assessments%20and%20Evidence.pdf) · [reCAPTCHA](https://firebase.google.com/docs/app-check/web/recaptcha-enterprise-provider) · [NIST 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html) · [ITU-T X.1283](https://www.itu.int/rec/T-REC-X.1283) · [EBA RTS](https://eba.europa.eu/sites/default/files/documents/10180/1894900/12ac9aa0-acc8-4138-88ac-d33bdf34574b/RTS%20on%20SCA%20and%20CSC%20-%20amended%20by%20EBA%20-%20June%202017.pdf) · [EBA Q&A](https://eba.europa.eu/single-rule-book-qa/qna/view/publicId/2018_4043) · [CFPB](https://files.consumerfinance.gov/f/documents/cfpb_guidance-compendium_2025-01.pdf)

## 2. Многофакторное доказательство и стандарты: набор проверенных факторов

### Что известно
- **RATS** (RFC 9334): Attester → Verifier → Relying Party; Evidence отделено от Attestation
  Result; freshness — nonce/timestamp/epoch (§10). **EAT** (RFC 9711, апр. 2025); **RFC 9783**
  (PSA, июнь 2025) — nonce или epoch handle.
- **EAR** (`draft-ietf-rats-ear-04`, май 2026) + **AR4SI** (`-ar4si-11`, окт. 2026): `ear.status` +
  **trustworthiness vector** по 8 аспектам: instance-identity, configuration, executables,
  file-system, hardware, runtime-opaque, storage-opaque, **`sourced-data`** — буквально «насколько
  можно верить источнику данных».
- **V-PEA** (`draft-ietf-rats-verifiable-proof-of-environment-01`, нояб. 2026): одна Evidence-
  структура (`lah-bundle`, TPM quote) связывает **WHAT** (железо/платформа/бинарник) и **WHERE**
  (location claims, в т.ч. ZKP): «integrity without residency» и «residency without integrity»
  одинаково недостаточны.
- **OID4VP 1.0 Final** (10.07.2025) + **HAIP 1.0** (draft 06, нояб. 2025; conformance 08.2026):
  DCQL — несколько credential/claims; `transaction_data` привязывает к действию, хэши идут в KB-JWT
  (`transaction_data_hashes`); wallet/verifier attestation. **SD-JWT VC** (`-sd-jwt-vc-16`, апр.
  2026; RFC 9901): selective disclosure, KB-JWT с nonce/aud/transaction_data_hashes.
- **ISO/IEC 18013-5 mDL:** `IssuerSigned` + device-signed `DeviceAuthentication` над
  **SessionTranscript**; DIS 2-го изд. (2026); EUDI-пилот mDL; кошелёк ЕС к концу 2026 (eIDAS 2.0),
  LoA High. **W3C VC 2.0** Rec 15.05.2025; **Digital Credentials API** Chrome 141 (03.10.2025),
  iOS 26; **OpenID Federation 1.0** Final 17.02.2026; **WebAuthn L3** Rec 25.08.2026; **DBSC** WD.
  Итог: «multi-factor» = набор independently verifiable evidence + holder/device binding + action
  binding + trust anchors + status + appraisal vector.

### Что это значит для нас
- `contributions`/`evidence`/`anti_spoof` — уже де-факто evidence vector, но без trust-класса,
  issuer/provenance, reason codes и политики на классы. `Weighted` может усреднить verified-фактор
  с hint; `min_contributors` не различает типы. В стандартах многофакторность — конъюнкция
  независимых факторов с разными корнями доверия; наш `All`/`Threshold` ближе к стандарту, чем `Weighted`.
- `sourced-data` — готовый термин для provenance: os_location / raw_gnss / mno_network /
  uwb_ranging / zk_membership / attested_key.

### Рекомендация
- **P1:** `EvidenceVector` (per-factor): `{ provider_id, factor_class, verification:
  server_verified|attested|client_hint|failed|missing, trust_tier, confidence, age_ms, source,
  reasons[] }`; включить в `EvaluationResult` рядом с `contributions`; `confidence` — для
  ранжирования/телеметрии.
- **P1:** политика на **required classes/tiers** (attested_integrity + location_claim +
  challenge_response; `require_distance_bounded`); `Weighted` — только внутри trust-класса или
  ranking-only; `min_contributors` — по классам; `reason_code` enum + `policy_version` +
  `evidence_vector_hash`.
- **P2:** экспорт COSE/CWT + EAT-claims; EAR-подобный результат (маппинг в `attestation::eat` уже
  есть); SD-JWT VC/mdoc-обёртка; приём внешних EAR/V-PEA; trust anchors через OpenID-Federation-
  совместимый список. Не строить свой кошелёк/OID4VP — только адаптер.

**Источники:** [RFC 9334](https://www.rfc-editor.org/rfc/rfc9334) · [RFC 9711](https://www.rfc-editor.org/info/rfc9711/) · [RFC 9783](https://www.rfc-editor.org/info/rfc9783/) · [EAR](https://datatracker.ietf.org/doc/draft-ietf-rats-ear/) · [AR4SI](https://datatracker.ietf.org/doc/draft-ietf-rats-ar4si/11/) · [V-PEA](https://datatracker.ietf.org/doc/draft-ietf-rats-verifiable-proof-of-environment/) · [OID4VP 1.0 Final](https://openid.net/specs/openid-4-verifiable-presentations-1_0-final.html) · [HAIP](https://www.openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-06.html) · [SD-JWT VC](https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/) · [ISO 18013-5 DIS](https://www.iso.org/cms/live/live/fr/sites/isoorg/contents/data/standard/09/10/91081.html)

## 3. Железная привязка ключа: Secure Enclave / StrongBox / App Attest / Play Integrity

### Что известно
- **App Attest:** ключ в Secure Enclave, один на пользователя; не переживает reinstall/restore;
  сервер валидирует attestation (цепочка, nonce, key id, RP id) и хранит receipt; assertion
  локальный, счётчик **строго растёт**; **fraud metric** — ~30-дневное число уникальных
  аттестованных ключей на устройстве; не блокировать на `isSupported=false` и новом ключе;
  assertions — только для чувствительных операций
  ([integrity](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity),
  [fraud risk](https://developer.apple.com/documentation/devicecheck/assessing-fraud-risk)).
- **iOS 27 / macOS 27 (WWDC26):** в authenticator data — **launch validation category** и
  **bundle version**; на macOS 27 — App Attest и проверка **ACL Blob OID** (full security/SIP);
  `isSupported` проверять ([WWDC26-201](https://developer.apple.com/videos/play/wwdc2026/201/)).
  Latency: `attestKey` 4–5 с dev / 7–8 с prod, `generateAssertion` ≈80 мс
  ([forum](https://developer.apple.com/forums/tags/app-attest)).
- **Android Keystore / Key Attestation:** ключ в TEE/StrongBox (`getSecurityLevel()`); цепочка
  коренится в Google hardware roots; проверять **на сервере**; **revocation status list**
  (`android.googleapis.com/attestation/status`, JSON, `Cache-Control`); расширения валидны только
  при **первом** появлении (не обязательно leaf); **Android 16 RKP-only** (Android 15 — опционален);
  не-Play устройства — другие корни; Kotlin-библиотека Google рекомендуется
  ([Key Attestation](https://developer.android.com/privacy-and-security/security-key-attestation),
  [Keystore](https://developer.android.com/privacy-and-security/keystore)).
- **Play Integrity:** standard — **сотни мс** (нагрев API; replay-защита делегируется Play),
  classic — секунды; `MEETS_DEVICE_INTEGRITY` (Android 13+ hardware-backed verified boot),
  `MEETS_STRONG_INTEGRITY` (свежие обновления), `MEETS_BASIC_INTEGRITY` (physical + key
  attestation), `PLAY_RECOGNIZED`; нужен Google Play (HMS/AOSP → Huawei SafetyDetect / только key
  attestation); опц. appAccessRisk, Play Protect. Токен переиспользуется в окне → freshness-окно,
  не per-proof уникальность ([verdicts](https://developer.android.com/google/play/integrity/verdicts),
  [2025](https://developer.android.com/google/play/integrity/improvements), [latency](https://developer.android.com/google/play/integrity/classic)).
- **Rust/uniffi:** `octet-attest-verify` 2.6.0 (Apache-2.0) — офлайн App Attest + Android key
  attestation + Play Integrity helpers; у нас `kairotopos-attestation` (appattest, play_integrity,
  keystore, devicecheck, jwks, trust, eat); `uniffi` 0.33.0 (20.11.2026). Нативных API
  генерации/аттестации ключа в Rust нет — Swift/Kotlin → FFI. **«Не из коробки»:** key→subject по
  умолчанию — операторский `KeyRegistry`; verifier'ы внедряются оператором; привязка к железу не
  обязательна; revocation/RKP-sync не автоматизированы.

### Что это значит для нас
- `tee-attest` честно 0.0/потолок 0.49; следующий уровень — **аттестованный ключ как требование
  высокорискового профиля** (`REPORT.ru.md` §11 это признаёт).
- Аттестация сетевая и дорогая (4–8 с / сотни мс): не на каждое событие → «attest once / assert per
  action»; Play даёт окно, не per-proof привязку. iOS 27/macOS 27 — новые сигналы; старые ОС их не
  пишут → проверки версионные.

### Рекомендация
- **P1 — `AttestationProfile`:** `require_attestation`, `min_device_verdict`, `require_key_bound`,
  `allow_software_key_fallback`; высокорисковые — по умолчанию attested, низкорисковые — degradation
  до ограниченного доступа (не жёсткий блок).
- **P1 — жизненный цикл:** key-id → attestation → `AttestedKeyRegistry` → счётчики/ротация →
  revocation (Android status list с TTL; новые ключи / fraud metric / аномалии счётчика — risk
  signals); хранить receipt; один ключ на пользователя.
- **P1 — iOS 27 / macOS 27:** `bundle version`, `launch validation category`, ACL Blob OID; не
  ломать iOS ≤26; `isSupported` → деградация. Latency: аттестация раз на установку/период;
  assertions — на чувствительные; Play standard + warming; timeout/circuit breaker (§5).
- **P2 — совместимость:** сверять проверки с `octet-attest-verify` на тест-векторах; документировать:
  key attestation = «ключ в TEE + boot state», не «app unmodified»; App Attest / `PLAY_RECOGNIZED` —
  app integrity.

**Источники:** [App Attest integrity](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity) · [fraud risk](https://developer.apple.com/documentation/devicecheck/assessing-fraud-risk) · [WWDC26-201](https://developer.apple.com/videos/play/wwdc2026/201/) · [isSupported](https://developer.apple.com/documentation/devicecheck/dcappattestservice/issupported) · [Apple forum](https://developer.apple.com/forums/tags/app-attest) · [Android Key Attestation](https://developer.android.com/privacy-and-security/security-key-attestation) · [Keystore](https://developer.android.com/privacy-and-security/keystore) · [Builder](https://developer.android.com/reference/kotlin/android/security/keystore/KeyGenParameterSpec.Builder) · [Play verdicts](https://developer.android.com/google/play/integrity/verdicts) · [2025 changes](https://developer.android.com/google/play/integrity/improvements)

## 4. Офлайн-верификация, relay и посредники

### Что известно
- **Офлайн-верификация — норма:** верификатор не звонит issuer'у; проверяет issuer-подпись +
  device/holder-подпись над **SessionTranscript**, срок, trust list и status. Так работают
  ISO/IEC 18013-5 mDL, EUDI-кошелёк, OID4VP/HAIP, SD-JWT VC, W3C VC
  ([EUDI mDL](https://ec.europa.eu/digital-building-blocks/sites/download/attachments/930448024/MDL%20-%20RDW.pdf)).
- **Статус без звонка:** Token Status List (`draft-ietf-oauth-status-list`, 2026), короткоживущие
  credential'ы, DID deactivation ([TSL](https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/),
  [survey](https://ieeexplore.ieee.org/document/11320238)). Trust anchors — OpenID Federation 1.0
  (Final 17.02.2026) или ETSI-профиль EAA
  ([ETSI TR 119 479-2](https://www.etsi.org/deliver/etsi_tr/119400_119499/11947902/01.01.01_60/tr_11947902v010101p.pdf)).
- **RATS freshness:** nonce/timestamp/epoch (§10 RFC 9334); RFC 9783 — nonce или epoch handle;
  RATS security-considerations (нояб. 2025) — replay устаревшего evidence между/внутри соединений;
  меры — nonce и привязка к соединению/эпохе
  ([sec-cons](https://datatracker.ietf.org/meeting/124/materials/slides-124-rats-sessb-guideline-for-security-consideration-of-rats-00)).
  **Офлайн-аттестация:** App Attest и Android key attestation — офлайн по закреплённым корням;
  Play Integrity — нет (decode привязан к Cloud-проекту); revocation list и fraud metric —
  периодический онлайн. «Офлайн» = без звонка на каждый запрос, а не без trust/статуса
  ([octet-attest-verify](https://crates.io/crates/octet-attest-verify)).
- **Транспорт ≠ близость:** ISO 18013-5 engagement (QR/NFC) → BLE/Wi-Fi Aware/NFC + `SessionTranscript`;
  Digital Credentials API (Chrome 141, iOS 26); **WebAuthn hybrid (QR+BLE)** в принципе релеабелен —
  обсуждение W3C (окт. 2025) про relay BLE-анонсов
  ([W3C](https://lists.w3.org/Archives/Public/public-webauthn/2025Oct/0127.html)). **Store-and-forward:**
  EMV — Offline Data Authentication, floor limits, deferred authorization: офлайн-риск ограничен
  суммой и сверяется позже ([Visa](https://technologypartner.visa.com/download.aspx?id=32)).
- **TTL/clock:** RFC 7519 — `exp`/`nbf` + leeway «обычно не более нескольких минут»; RFC 8725 —
  проверять `exp`/`aud`/`iss`/`typ`, ограничивать lifetime; DPoP (RFC 9449) — серверный nonce.
  У нас 60/30/5 с; `ServerVerifier` skew=0 по умолчанию.

### Что это значит для нас
- Нет офлайн-проверяемого артефакта: третья сторона не может проверить «сервер принял в T» без
  доступа к нашему `ChallengeStore`. QR/BLE-хендовер — только транспорт; мы уже пишем, что
  challenge-response по QR/BLE/NFC/ультразвуку/VLC релеабелен; повторять это и в handover-сценариях.
- Посредники — норма (Octet, Radar, GeoComply, CAMARA); RATS разделяет Verifier и Relying Party →
  можно принимать EAR/appraisal от посредника, но доверяем ему и его anchors; нужен trust list.
- TTL глобальные; «офлайн-окна» и лимита для офлайн-принятия нет.

### Рекомендация
- **P2 — `PresenceReceipt` (server-signed, offline-verifiable):** подпись сервера + `key_id`/JWKS;
  `policy_id`+hash, `evidence_vector_hash`, `decision`, `challenge_hash`, `issued_at`/`expires_at`,
  `venue_root`/`epoch`; семантика **«сервер принял в T»**, не «человек здесь сейчас»; проверка по
  trust list + status snapshot; `max_offline_age`, лимиты по действию/сумме; сверка позже.
- **P2 — trust anchors:** JWKS с ротацией; OpenID-Federation-совместимый trust list; принимать
  внешний EAR как отдельный вход `EvidenceVector` с закреплённым issuer; не доверять trust-данным
  от prover'а.
- **P1 — транспортная привязка:** в QR/BLE-хендовере — `challenge_id` + action hash + `audience` +
  хэш transcript'а; документировать hybrid-relay; близость — только distance bounding (§7).
- **P1 — TTL/clock:** per-action TTL/skew (высокорисковые — короче), серверное время, monotonic для
  возраста, future-dated отклонять, мониторить аномалии часов; офлайн — `received_at`,
  `max_offline_age`, `OfflineProfile` (allowed actions, value cap, обязательные факторы, журнал).

**Источники:** [ISO 18013-5 DIS](https://www.iso.org/cms/live/live/fr/sites/isoorg/contents/data/standard/09/10/91081.html) · [EUDI mDL](https://ec.europa.eu/digital-building-blocks/sites/download/attachments/930448024/MDL%20-%20RDW.pdf) · [Digital Credentials API](https://developer.chrome.com/blog/digital-credentials-api-shipped) · [WebAuthn hybrid relay](https://lists.w3.org/Archives/Public/public-webauthn/2025Oct/0127.html) · [RFC 9334](https://www.rfc-editor.org/rfc/rfc9334) · [RFC 9783](https://www.rfc-editor.org/info/rfc9783/) · [RATS sec-cons](https://datatracker.ietf.org/meeting/124/materials/slides-124-rats-sessb-guideline-for-security-consideration-of-rats-00) · [Token Status List](https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/) · [revocation survey](https://ieeexplore.ieee.org/document/11320238) · [OpenID Federation](https://openid.net/openid-federation-1-0-final-specification-approved/)

## 5. Производительность и anti-DoS для verify-эндпоинтов

### Что известно
- **Ed25519:** verify 46 мкс (Skylake i9-7900X, без AVX2), 33 мкс с AVX2; sign ~16 мкс
  ([benches](https://docs.rs/crate/ed25519-dalek/0.9.1)). **P-256/ES256:** verify ≈0.1 мс (Apple M1),
  на слабых ARM — порядка миллисекунды ([PNNL](https://www.pnnl.gov/main/publications/external/technical_reports/PNNL-35760.pdf)).
  Классическая подпись — мкс–сотни мкс, не узкое место.
- **Groth16:** ZKLP (BN254) verify ≈0.58 мс, prove 0.26 с (сервер); ориентир BN254 — 0.6–0.9 мс на
  пейринг, ~565 верификаций/с/ядро ([ZKLP](https://eprint.iacr.org/2024/1842),
  [7blocklabs](https://www.7blocklabs.com/blog/what-kind-of-throughput-benchmarks-should-i-expect-from-leading-batch-verification-sdks-validating-thousands-of-proofs-per-block)).
  У нас BLS12-381 + 386 public inputs: **~75 мс verify / ~190 мс prove в debug**.
- **Сеть:** Play Integrity standard — сотни мс, classic — секунды + warm-up
  ([Play](https://developer.android.com/google/play/integrity/classic)); App Attest `attestKey` 4–8 с,
  assertion ≈80 мс ([Apple forum](https://developer.apple.com/forums/tags/app-attest)). Один внешний
  вызов на запрос = потолок QPS по конкурентности.
- **Anti-DoS:** OWASP API4:2023 — лимиты размера/числа ресурсов, частоты, конкурентности
  ([OWASP](https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption/));
  NIST 800-63B-4 — ≤**100** последовательных неудач на аутентификатор/аккаунт
  ([800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b/authenticators/)); `RateLimit`/`Retry-After`
  ([draft-11](https://datatracker.ietf.org/doc/draft-ietf-httpapi-ratelimit-headers/11/)); SRE —
  adaptive throttling/retry budget ([SRE](https://sre.google/sre-book/handling-overload/)); AWS —
  таймауты, backoff с jitter ([Builders' Library](https://aws.amazon.com/builders-library/timeouts-retries-and-backoff-with-jitter/)).

### Что это значит для нас
- Горячий путь: JCS+Ed25519 дёшево → `consume` challenge → evidence-хуки → пересчёт политики.
  **Дорого:** store, внешние verifier'ы (Google/Apple/CAMARA), Groth16 (если `zk-location`), загрузка
  JWKS/revocation/`vk`. В `verifier` нет rate limiting, квот на challenge, лимитов на contributions/
  evidence/raw/свидетелей/тело; `InMemoryChallengeStore` — не для масштаба. `zk-location` с 386
  public inputs тяжелее нужного; не в дефолтную политику. Без квот verify — бесплатный CPU/сетевой
  оракул.

### Рекомендация
- **P1 — cost model + бенчмарк:** release; (a) Ed25519+JCS, (b) +attestation, (c) +zk-location,
  (d) +CAMARA; p50/p99, RSS, размеры ключей/`vk`; опубликовать sizing guide.
- **P1 — лимиты:** body, contributions, evidence, witnesses, вершины полигона, `raw`, TTL; early
  reject; cheap-first (уже); single-flight/dedupe по сигнатуре; bounded concurrency для Groth16/
  аттестации; timeout + circuit breaker на Apple/Google/CAMARA; кэш `vk`/JWKS/status/CAMARA.
- **P1 — rate limiting:** квоты на challenge и verify (subject/IP/device/key), ≤100 неудач, `429` +
  `Retry-After` + `RateLimit`-заголовки, adaptive throttling. **P2:** async для тяжёлых evidence
  (202 + polling/webhook); `zk-location` — opt-in.

**Источники:** [ed25519-dalek](https://docs.rs/crate/ed25519-dalek/0.9.1) · [OpenSSL speed](https://www.pnnl.gov/main/publications/external/technical_reports/PNNL-35760.pdf) · [ZKLP](https://eprint.iacr.org/2024/1842) · [7blocklabs](https://www.7blocklabs.com/blog/what-kind-of-throughput-benchmarks-should-i-expect-from-leading-batch-verification-sdks-validating-thousands-of-proofs-per-block) · [Play classic](https://developer.android.com/google/play/integrity/classic) · [Apple forum](https://developer.apple.com/forums/tags/app-attest) · [X.509 chain study](https://ieeexplore.ieee.org/document/11806827) · [OWASP API4:2023](https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption/) · [NIST 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b/authenticators/) · [RateLimit headers](https://datatracker.ietf.org/doc/draft-ietf-httpapi-ratelimit-headers/11/)

## 6. Помехоустойчивость: retry / idempotency / replay при потерях и повторах

### Что известно
- **Idempotency:** `Idempotency-Key` (`draft-ietf-httpapi-idempotency-key-header-08`, 2025) делает
  неидемпотентные POST/PATCH отказоустойчивыми; Stripe хранит статус/тело первого запроса по ключу;
  очереди + идемпотентность — базовая связка
  ([IETF](https://datatracker.ietf.org/doc/draft-ietf-httpapi-idempotency-key-header/),
  [Stripe](https://docs.stripe.com/api/idempotent_requests), [blog](https://stripe.dev/blog/because-nobody-likes-being-charged-twice)).
- **Retry:** backoff + jitter, лимит попыток, дедлайн, `Retry-After`, не ретраить неретраибельное;
  при перегрузке — retry budget (~10% у SRE) и adaptive throttling
  ([AWS](https://aws.amazon.com/builders-library/timeouts-retries-and-backoff-with-jitter/), [SRE](https://sre.google/sre-book/handling-overload/)).
- **Replay vs retry:** DPoP (RFC 9449) — серверный nonce + `jti`; одноразовые challenge (WebAuthn);
  NIST — replay resistance и rate limiting; Radar risk-токен с `jti` вставляется один раз, повтор
  → 409, привязка к сессии. **TOTP:** RFC 6238 — шаги/окно, дрейф, пересинхронизация.
- **Наш код (факт):** `ServerVerifier` на шаге 4 вызывает `store.consume(challenge_id)` **до**
  freshness/audience/policy/evidence; комментарий: «the challenge is burned even if a later step
  fails» (`crates/verifier/src/server.rs:242-246`). Повтор → `"replay: challenge already consumed"`.
  `EvidenceVerdict` = только `Pass | Fail(String) | NotApplicable`
  (`crates/core/src/evidence.rs:19-27`); `CorroborationSource::Err` молча = «нет сигнала».

### Что это значит для нас
- Потерянный ответ (сервер закоммитил, клиент не дождался) или транзиентный сбой **после** шага 4 →
  повтор получает «replay»: ложные отказы, новые challenge'ы, шум в метриках.
- Наивно принимать повторы — ослабить single-use. Нужно различать: дубликат **того же** запроса →
  тот же результат; **другой** payload → reject; протух → expired.
- Хуки не могут сообщить «временно недоступно»: это `Fail` (challenge сожжён) или `NotApplicable`;
  CAMARA `Err` тихо = «фактора нет» → возможен отказ и сжигание challenge. TTL 60 с хватает на 2–3
  ретрая с backoff; после истечения — новый challenge.

### Рекомендация
- **P1 — двухфазный lifecycle:** `issued → in_flight(lease) → consumed(final)`; финализация — только
  при терминальном решении; retryable-ошибка → lease освобождается / `503` + `Retry-After`;
  одна попытка на challenge (single-flight).
- **P1 — idempotent-кэш:** `(challenge_id, sha256(canonical_payload))` (или `Idempotency-Key`), TTL =
  challenge TTL + skew; тот же payload → закэшированный вердикт/receipt (`200`); другой payload →
  `409`/replay; истёк → `410`. Кэш не продлевает доказательство и не создаёт второе принятие.
- **P1 — `EvidenceVerdict::Error(retryable)`** (или отдельный вариант) для хуков/appraiser'ов;
  `CorroborationSource::Err` — явный retryable-сигнал.
- **P1 — клиент:** backoff+jitter (0.5 → 1 → 2 с), `Retry-After`, тот же payload/ключ, лимит попыток
  ≤ TTL; истёк — новый challenge; метрики `replay`/`retry`/`expired`/`transient_error`.
  **P2:** per-action TTL; single-use кэш TOTP-шага; офлайн-очередь; тесты: lost response, double
  submit, in-flight retry, transient hook error, expired retry, replay с другим payload.

**Источники:** [Idempotency-Key](https://datatracker.ietf.org/doc/draft-ietf-httpapi-idempotency-key-header/) · [Stripe](https://docs.stripe.com/api/idempotent_requests) · [Stripe blog](https://stripe.dev/blog/because-nobody-likes-being-charged-twice) · [AWS Builders' Library](https://aws.amazon.com/builders-library/timeouts-retries-and-backoff-with-jitter/) · [SRE](https://sre.google/sre-book/handling-overload/) · [RFC 9449 DPoP](https://www.rfc-editor.org/rfc/rfc9449) · [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519) · [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725) · [NIST 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b/authenticators/) · [Radar docs](https://docs.radar.com/fraud/overview)

## 7. Distance bounding / relay: актуальное состояние (2026)

### Что известно
- **FiRa Core 4.1** (20.10.2026): DS-TWR security — responder-specific sub-session keys, 256-битные
  ключи для Dynamic/Provisioned STS; DL-TDoA (этажи/якоря), OWR AoA, данные во время ranging
  ([FiRa](https://www.firaconsortium.org/news/press-releases/2026/10/fira-consortium-launches-core-4-1-specifications-and-enhanced)).
- **UWB / 802.15.4z:** STS — основа secure ranging; безопасность достижима при корректном приёмнике
  ([IEEE 10646848](https://ieeexplore.ieee.org/document/10646848)). Android: **provisioned STS** — на
  UWB-устройствах с Android 14+, 16-байтный `sessionKeyInfo`; статический STS помечен как **уязвимый
  к replay/relay**, provisioned — митигирует; OOB через BLE; AndroidX `RangingParameters` —
  static/provisioned/P-STS individual ([UWB guide](https://developer.android.com/develop/connectivity/uwb),
  [RangingParameters](https://developer.android.com/reference/kotlin/androidx/core/uwb/RangingParameters)).
- **BLE Channel Sounding (Core 6.0; 6.x):** PBR + RTT со скремблированными пакетами (distance
  bounding); Android 16 `RangingManager` → `BLE_CS`; **iOS 27** — Core Bluetooth/`NearbyInteraction`
  для аксессуаров (`supportsFeatures(.channelSounding)`); phone-to-phone пока ограничен
  ([WWDC26-369](https://developer.apple.com/videos/play/wwdc2026/369/), [Bluetooth SIG](https://www.bluetooth.com/learn-about-bluetooth/feature-enhancements/channel-sounding/)).
  2026 IEEE-работа показывает обход NADM-детекции; CS — молодой стандарт
  ([IEEE 11599570](https://ieeexplore.ieee.org/document/11599570)).
- **Wi-Fi:** классический FTM (802.11mc) — расстояние меняется commodity-железом
  ([Schepers 2021](https://dl.acm.org/doi/10.1145/3448300.3467828)); 802.11az secure FTM чувствителен
  к конфигурации ([arXiv 2603.18687](https://arxiv.org/abs/2603.18687)); **802.11bk-2025** — 320 MHz
  positioning; **Wi-Fi Alliance Proximity Detection** (2025) — PHY-защита для доверенных peer'ов;
  Android 15 — 802.11az NTB, Android 17 — `WIFI_PD`/DL-TDoA/antenna modes
  ([Wi-Fi Alliance](https://www.wi-fi.org/system/files/Proximity_Detection_Highlights_202502.pdf),
  [RangingManager](https://developer.android.com/reference/android/ranging/RangingManager)).
- **Apple / экосистема:** U1/U2, `NearbyInteraction` (телефон-телефон и аксессуары через
  `NINearbyAccessoryConfiguration`: UWB или BLE CS); raw STS недоступен. **Aliro 1.0** (26.02.2026):
  NFC / BLE / BLE+UWB, кошельки Apple/Google/Samsung; CCC Digital Key 3.0.
  **Что реально доступно:** Android 14+ UWB P-STS (UWB-устройства фрагментированы); Android 16
  `RangingManager` UWB/BLE CS/Wi-Fi NAN RTT; Android 15+ 802.11az NTB, Android 17 Wi-Fi PD (от
  инфраструктуры); iOS — NI UWB (ключи Apple) и BLE CS **аксессуары** (iOS 27); phone-to-phone BLE
  CS массово ещё нет. У нас distance bounding частичен: контракт BLE CS есть, драйвера/UniFFI-
  callback нет; UWB «secure session» — прикладной токен, не PHY-STS
  ([`SECURE-RANGING.md`](./SECURE-RANGING.md), `REPORT.ru.md` §17).

### Что это значит для нас
- `Policy.require_distance_bounded`, `distance_bounded`, `relay_detected` уже есть, но аппаратный
  путь частичный. «Relay-proof» — только там, где реально есть P-STS / BLE CS RTT / secure FTM +
  инфраструктура; иначе честное «challenge-response, релеабельно».
- Практический путь: **Android-first UWB P-STS** + **BLE CS** (Android 16; iOS 27 аксессуары);
  Wi-Fi — вспомогательно и только 802.11az/PD; Apple NI — iPhone-to-iPhone/аксессуары. P-STS требует
  аутентичного OOB (BLE GATT) и привязки к challenge.

### Рекомендация
- **P1 — UWB:** `UwbRange.security_mode` (`None | StaticSts | ProvisionedSts |
  ProvisionedIndividualSts | Unknown`); высокий confidence/`distance_bounded=true` — только P-STS;
  ключи — через аутентичный BLE OOB, привязанный к nonce/challenge; static STS и app-token не считать
  distance bound.
- **P1 — BLE CS:** довести P1-2 до нативного драйвера + UniFFI callback (Android `BLE_CS` через
  `RangingManager`; iOS 27 — аксессуары); не позиционировать как phone-to-phone, пока платформа не даёт.
- **P1 — политика/доки:** `require_distance_bounded` по умолчанию для высокорисковых действий;
  `distance_bounded` — только при P-STS/CS RTT/secure FTM; в SECURITY-MODEL: relay resistance требует
  измерения канала; QR/BLE/NFC/ultrasonic/VLC релеабельны; collusion/terrorist fraud остаются.
- **P2:** Wi-Fi — 802.11az NTB + Wi-Fi PD как отдельный `security_mode`, классический FTM не secure;
  Aliro/CCC, 802.15.4ab NB-MMS; `pica` (Google, FiRa UCI 2.0 + CCC 3.0/Aliro 1.0) — стенд без железа.

**Источники:** [FiRa 4.1](https://www.firaconsortium.org/news/press-releases/2026/10/fira-consortium-launches-core-4-1-specifications-and-enhanced) · [802.15.4z](https://ieeexplore.ieee.org/document/10646848) · [802.15.4ab D04](https://ieeexplore.ieee.org/document/11387001) · [Bluetooth CS](https://www.bluetooth.com/learn-about-bluetooth/feature-enhancements/channel-sounding/) · [Ezurio 6.x](https://www.ezurio.com/resources/blog/bluetooth-core-6-0-and-onward-what-changes-in-the-bluetooth-specification-really-mean-for-developers) · [BLE CS attack](https://ieeexplore.ieee.org/document/11599570) · [WWDC26-369](https://developer.apple.com/videos/play/wwdc2026/369/) · [Android ranging](https://developer.android.com/develop/connectivity/ranging) · [Android UWB+STS](https://developer.android.com/develop/connectivity/uwb) · [AndroidX RangingParameters](https://developer.android.com/reference/kotlin/androidx/core/uwb/RangingParameters)

## 8. Что делать первым (сводно)

1. **P1 — `EvidenceVector` + reason codes + политика на trust-классах** (§2): фундамент для
   объяснимости, риск-слоя, стандартов и аудита.
2. **P1 — Retry-safe lifecycle** (§6): двухфазный consume, idempotent-кэш, retryable-вердикты хуков —
   точечная правка `ServerVerifier`, снимающая ложные «replay».
3. **P1 — `AttestationProfile` + жизненный цикл ключа** (§3): `require_attestation`/
   `require_key_bound`, счётчики, revocation-sync, iOS 27 signals, latency-политика.
4. **P1 — ёмкость и защита** (§5): cost model/бенчмарк release, лимиты, квоты/rate limit/429,
   circuit breaker для Apple/Google/CAMARA, bounded concurrency для Groth16/аттестации.
5. **P1 — distance bounding по-честному** (§7): UWB `security_mode` (P-STS только), BLE CS
   native+callback, `require_distance_bounded` для высокорисковых действий; handover ≠ близость.
6. **P2 — риск-слой** (tier/reasons/step-up/feedback/backtest) поверх `EvidenceVector` — после
   разметки и юр. оценки (§1).
7. **P2 — офлайн/посредники:** `PresenceReceipt`, trust list, status snapshot, offline-profile,
   приём внешних EAR/appraisal (§4); **экспорт** COSE/CWT/EAT, EAR-вектор, SD-JWT VC/mdoc (§2).

## 9. Открытые вопросы

1. Нужен ли Kairotopos **собственный** риск-скор, или достаточно deterministic policy + reasons,
   а ML-скор отдаётся оператору/партнёру?
2. Кто основной покупатель (attendance/field-service vs fintech/iGaming) — что важнее:
   объяснимость или risk-tier/step-up?
3. Нужен ли офлайн-проверяемый `PresenceReceipt`, кто третья сторона-верификатор, какой
   допустимый возраст status/revocation в офлайне?
4. Какие действия требуют железно-привязанного ключа и что считается допустимой деградацией
   (`isSupported=false`, нет GMS, старый Android)?
5. Целевые p99/QPS и допустимая latency; должен ли `zk-location` быть в дефолтной политике?
6. Принимаем ли внешний appraisal (EAR/V-PEA) от партнёров — и каким trust anchors доверяем?
7. Какие целевые устройства реально имеют UWB P-STS/BLE CS (Android 14+/16, iOS 27)?
