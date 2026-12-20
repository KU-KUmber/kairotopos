# Kairotopos — Technology Landscape & Research

**Snapshot date:** 2026-12-20 · **Author:** `researcher` · **Write scope:** this file only.

**Purpose.** Give the team an evidence-based view of the standards, academic
results, competing products and Rust crates that bear on multi-factor Proof of
Presence (PoP), and translate that into a prioritised action list.

**Method & caveats.**

- Primary sources are preferred: standards bodies, IETF/W3C/NIST, vendor
  security documentation, IEEE/ACM/USENIX/IACR papers. Vendor marketing claims
  are labelled *vendor-published* and are not independently audited (the
  competitor comparison used here even says so about its own market).
- Statuses (RFCs, crate versions, product releases) are as of December 2026 and
  move quickly; re-check anything marked *new* or *draft* before relying on it.
- The repository was being edited concurrently while this was written. Code
  references were taken at commit `7115752` plus the uncommitted
  `provider-zk-location` work (≈11:40). Where docs and code disagree, that is
  called out explicitly.
- Line references such as `crates/verifier/src/lib.rs:61` point at the code as
  observed on the snapshot date.

---

## 0. TL;DR — the ten findings that matter most

| # | Finding | Why it matters for Kairotopos |
| --- | --- | --- |
| 1 | **A client-computed verdict is not evidence.** Apple states plainly that "you can't rely on your app's logic to perform security checks on itself because a compromised app can falsify the results" ([App Attest](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity)). The closest commercial analogue to Kairotopos (Octet) signs a *device-side* verdict with a Secure Enclave / StrongBox key and ships the attestation chain so a relying party can verify it offline ([Octet](https://octetproof.com/)). | Today the server verifies *who signed* and *that the client said Accepted* — not that the claim is true. The trust anchor must become a hardware-bound key + verified attestation, with the server owning the policy and re-checking evidence. See §6.1 and P0-1/P0-2. |
| 2 | **The verifier is stateless and self-referential.** `PresencePayloadVerifier::verify` checks algorithm, signature, schema, challenge structure/freshness, expiry and `decision == Accepted` — and nothing else (`crates/verifier/src/lib.rs:61-128`). It never checks that the challenge was *issued by this verifier*, is *unused*, matches the expected `audience`, or that the server's policy was applied. | A captured payload can be replayed until both TTLs expire; a payload issued for audience A can be accepted by B; a client can pick a weaker policy or mint its own challenge. Need a server-side `ChallengeStore` and server-owned policy. See §6.2 and P0-1. |
| 3 | **`serde_json::to_string` is not a canonicalization standard.** Cross-language verifiers cannot reproduce it reliably; field order, float formatting and map ordering are Rust/serde details. | The interoperability implied by calling the signature "canonical" is not real today: a Swift/Kotlin/Python/Go verifier cannot be relied on to reproduce the bytes. Switch to RFC 8785 JCS ([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)) or COSE/CWT ([RFC 9052](https://www.rfc-editor.org/rfc/rfc9052), [RFC 8392](https://www.rfc-editor.org/rfc/rfc8392)); add domain separation and registered claims. See §2.1 and P0-3. |
| 4 | **Mock-location flags are a speed bump, not a control.** Root/LSPosed tooling spoofs `isMock()` *and* Wi-Fi BSSIDs, cell data, satellites and sensors ([LocationSpoofer](https://github.com/XiaoCoding08/LocationSpoofer)); Apple's own `CLLocationSourceInformation.isSimulatedBySoftware` has been reported not to flag a third-party spoofer on iOS 18 ([Apple forum](https://developer.apple.com/forums/thread/803179)); GeoComply reports a new location-spoofing variant every 18 hours (root, jailbreak, emulators, VPN, DNS proxies) ([GeoComply](https://www.geocomply.com/blog/compliance-readiness-playbook-why-your-geolocation-signal-is-the-foundation-under-every-compliance-control/)). | GNSS `base_confidence = 0.9` (`crates/provider-gnss/src/lib.rs:96`) is too high for a self-asserted, trivially spoofable coordinate. Lower self-asserted caps, add raw-measurement consistency checks and signal authentication (OSNMA), and surface spoof signals to the server. See §3.1, §6.8. |
| 5 | **Only distance bounding / secure ranging closes relay attacks.** RSSI and classical FTM ranging are relayable; Wi-Fi FTM permits attacker-chosen distance reduction/enlargement with commodity hardware ([Schepers et al., WiSec 2021](https://dl.acm.org/doi/10.1145/3448300.3467828)). STS-based UWB, Bluetooth Channel Sounding (PBR + RTT), 802.11az/bk secure FTM and Wi-Fi Alliance Proximity Detection are the purpose-built primitives — each with real deployment pitfalls and mixed commodity support ([arXiv 2603.18687](https://arxiv.org/abs/2603.18687)). | Our `uwb` "secure session" is an application-level token with `has_secure_session()` = non-empty check (`crates/provider-uwb/src/lib.rs:67-76, 371`), not PHY-level distance bounding. Either implement a real secure-ranging profile (FiRa 4.1 / Android 16 RangingManager / BLE CS) or state relay resistance as out of scope. See §2.2, §3.2, P0-5/P1-1. |
| 6 | **GNSS signal authentication is now operational but narrow.** Galileo OSNMA's Initial Service went operational on 24 July 2025; it authenticates the navigation message (ephemerides, clocks, status) with TESLA MACs, not the receiver's computed position or the absence of replay, and Galileo recommends pairing it with other anti-spoofing ([Galileo OSNMA, Navipedia](https://gssc.esa.int/navipedia/index.php?title=Galileo_Open_Service_Navigation_Message_Authentication)). GPS Chimera remains experimental (AFRL/NTS-3) ([DTIC](https://apps.dtic.mil/sti/pdfs/AD1169384.pdf)). | A credible GNSS hardening story is: OSNMA-aware receiver + raw measurement consistency + cross-sensor checks, not `isMock`. It will not fit ordinary phones unless the GNSS chipset exposes OSNMA status. See §2.4 and P1-3. |
| 7 | **The chosen PLONK crate does not exist on crates.io.** `ark-plonk` is absent from crates.io; the only `ark-plonk` repository is a 2022-era ZK-Garage fork. The in-progress `provider-zk-location` already pivoted to **Groth16 over BLS12-381** (fixed-shape 64-triangle circuit, ~660 constraints, `base_confidence = 0.45`), while `docs/ZK-LOCATION.md` still says PLONK / `0.9` — **docs are stale**. | Sync the design doc and decision log; keep the honesty caveat front and centre. Evaluate the H3-hexagon + floating-point approach (ZKLP, IEEE S&P 2025, 0.26 s proofs) or H3 cell/ring Merkle membership as a simpler circuit; wire `ZkLocationVerifier` into the server. See §5, §6.16, P0-7, P1-9. |
| 8 | **Regulated "where are you" is already a network service.** GSMA Open Gateway / CAMARA exposes a **Device Location Verification** API that answers yes / no / partially / unknown from operator network data, without GPS or exact coordinates ([GSMA](https://open-gateway.gsma.com/docs/device-location-verification); [Telefónica](https://developers.opengateway.telefonica.com/v0/docs/devicelocation)). At the same time GeoComply reports 25.6B geolocation checks/year and octet/Radar/Locance/Xpoint all ship signed verdicts. | The market is consolidating around "signed verdict, verified by the relying party". Kairotopos' differentiators (open source, Rust, multi-modal, privacy, no vendor trust) only matter if the verdict is actually verifiable. CAMARA DLV is a cheap, independent, server-side corroborating factor — a potential new provider/adapter. See §4, P1-4. |
| 9 | **Rust is strong for proofs, crypto and offline parsing, weak for mobile radio.** `halo2_proofs` 0.4.2, `ark-groth16` 0.6.0, SP1 4.2, RISC Zero 2.0.2 and Plonky3 (`p3-*` 0.3.0) are active. BLE central is covered by `btleplug` 0.12; UWB crates (`dw3000-ng`, `dw3xxx`, `pica`) target embedded / FiRa UCI simulation. There is **no mature Rust crate for mobile UWB, Wi-Fi RTT or BLE Channel Sounding** — those stay native behind FFI (Android 16 `RangingManager`, AndroidX UWB P-STS, Apple NearbyInteraction). `uniffi` is at 0.32.2; the workspace pins 0.28. | Don't try to own radios in Rust; define the `*Source` traits around what Android 16 / iOS 27 actually expose. Upgrade `uniffi`; add FFI bridges beyond GNSS. See §5, P1-7, P1-8. |
| 10 | **The most under-covered risk is not spoofing — it is the human and the pipeline.** Presentation/injection attacks (deepfakes, virtual cameras, replayed video) bypass "liveness" that is really screen-replay detection ([NIST IFPC 2025](https://pages.nist.gov/ifpc/2025/presentations/09.pdf)); witness quorums are collusion-prone; NFC relays are now mass-market malware ([2025 NFC relay campaign](https://www.thaicert.or.th/en/2025/10/31/android-users-warned-of-new-nfc-relay-malware-that-fakes-tap-to-pay-transactions-to-steal-credit-card-data/)). | Add a PAD/injection section to the threat model, require ISO/IEC 30107-3 tested PAD for CV, and model collusion/relay explicitly for p2p-witness, NFC, ultrasonic and VLC. See §3.4, §6.2, P1-6. |

---

## 1. Framing: what a "proof of presence" can actually prove

Three different claims get conflated in the docs. Separating them makes the
whole roadmap cleaner:

1. **Device integrity** — "this is a genuine app on a genuine, unmodified device."
   *Evidence:* App Attest / Play Integrity / Android Key Attestation / RATS-EAT
   attestation. **Does not say where the device is.**
2. **Location claim** — "the device's location source reports P." *Evidence:*
   GNSS fix, Wi-Fi scan, BLE beacon, cell ID. **Self-asserted unless the source
   is hardware-authenticated (OSNMA, operator network, attested ranging).**
3. **Physical proximity / presence** — "the subject (device *and* a human, where
   relevant) is within distance d of the verifier's point, right now."
   *Evidence:* distance-bounded ranging (UWB STS, BLE CS RTT, secure FTM,
   acoustic ToF), an authenticated local channel (NTAG 424 DNA, QR/TOTP subject
   to relay), a witness, or a trusted third party (MNO, venue). **Never**
   provided by a raw coordinate alone.

The NIST position is instructive: in SP 800-63B-4, an unexpected geolocation or
IP block is explicitly a **fraud indicator**, and using fraud indicators "does
not impact or change the AAL of a transaction or substitute for an
authentication factor" ([NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html)).
Presence is a *risk signal / step-up signal*, not a fourth authentication
factor. Kairotopos should say so in its own docs — it avoids over-claiming and
aligns with how auditors and compliance teams think.

**A useful mental model (trust boundary):**

```text
TODAY (inside the untrusted app)                      SERVER TODAY
sensor → provider checks → confidence → PolicyEngine  check sig? schema? time?
       → result.decision = Accepted → Ed25519 sign    decision == Accepted?
       → SignedPresencePayload                        ⇒ ACCEPT

SHOULD BE
server issues challenge (stored, single-use, audience, user, action)
   ↓
device: hardware-bound key + attestation over (challenge ‖ evidence); sensors → raw observations
   ↓
server: verify sig & attestation → consume nonce → apply SERVER policy → re-verify
        evidence (ZK proof, SDM MAC, attestation assertions, TOTP) → decide
```

**"So what for Kairotopos":** the SDK's provider logic is useful for *client-side
consent UX and early rejection*, but the security boundary is the server. Every
recommendation below is ordered by what changes the server-side trust story, not
by adding another weak sensor.

---

## 2. Standards & specifications

### 2.1 Authentication assurance, credentials and attestation plumbing

| Standard / spec | Status (Dec 2026) | Core content | Relevance to Kairotopos |
| --- | --- | --- | --- |
| **NIST SP 800-63B-4**, Digital Identity Guidelines — Authentication & Authenticator Management | Final 2025 ([link](https://pages.nist.gov/800-63-4/sp800-63b.html)) | AAL1–3; AAL2 must *offer* a phishing-resistant option; AAL3 requires a phishing-resistant, non-exportable public-key authenticator, replay resistance and authentication intent; syncable authenticators excluded at AAL3; geolocation/IP = fraud indicator, not a factor | Use as the vocabulary for "presence is a risk/step-up signal". Mirror AAL3 properties where possible: non-exportable key, replay resistance, verifier-impersonation (phishing) resistance. |
| **W3C WebAuthn Level 3** | W3C Recommendation, 25 Aug 2026 ([W3C](https://www.w3.org/TR/webauthn-3/), [FIDO](https://fidoalliance.org/webauthn-level-3-is-now-a-w3c-recommendation/)) | Attested, scoped public-key credentials bound to an RP ID; `clientDataJSON` binds challenge, origin, RP ID; attestation & UV flags | Not a location standard. Borrow the **binding pattern**: `challenge + audience/RP + origin` inside signed data, and attestation chains. Also sets user expectations: passkeys ≠ presence. |
| **FIDO CTAP / DBSC** | CTAP 2.x; Device Bound Session Credentials is a W3C Web Application Security WG First Public Working Draft (Aug 2025) ([W3C TR](https://www.w3.org/TR/dbsc/)) | DBSC binds browser sessions to a securely stored device key (TPM / secure element), so stolen cookies can't be replayed elsewhere | Direct precedent for "bind the session/action to a hardware device key, not a bearer token". Mirrors our key-binding gap. |
| **ISO/IEC 29115:2013**, Entity authentication assurance framework | 2013; edition 2 in CD (`30.60`, Dec 2025) ([ISO](https://www.iso.org/standard/89526.html)) | Four levels of assurance; criteria, mapping, exchange of results | No location/presence concept; useful only as assurance-level mapping for enterprise customers. |
| **IETF RATS** (RFC 9334), **EAT** (RFC 9711, Apr 2025), **EAR** (`draft-ietf-rats-ear-02`) | RFCs / active draft ([RFC 9334](https://www.rfc-editor.org/rfc/rfc9334), [RFC 9711](https://www.rfc-editor.org/info/rfc9711/), [EAR](https://datatracker.ietf.org/doc/html/draft-ietf-rats-ear-02)) | Roles (Attester, Verifier, Relying Party), Evidence/Attestation Results, EAT/CWT claims, AR4SI-style trustworthiness vectors | The right shape for our attestation objects: keep evidence separate from appraisal; the server is the Verifier/Relying Party. Use EAT/EAR claim names where they map, instead of inventing a closed schema. |
| **IETF V-PEA** — Verifiable Proof of Environment Attestation Profile (`draft-ietf-rats-verifiable-proof-of-environment-01`, 15 Nov 2026) | Active IETF RATS WG draft ([datatracker](https://datatracker.ietf.org/doc/draft-ietf-rats-verifiable-proof-of-environment/)) | Binds **WHAT** (hardware provenance, platform & workload integrity via TPM quote) and **WHERE** (location claims + optional ZKP) into one Evidence structure; §6.2 "Fundamental Limitation: Sensor Data Provenance" | Almost exactly the "integrity + location" profile Kairotopos needs. It confirms our direction (bind what+where, allow ZK) and names the unsolved part (sensor provenance). Align schema/terminology so enterprise buyers can map us onto it. |
| **ISO/IEC 30181:2024** | Published 2024 ([IEC webstore](https://webstore.iec.ch/en/publication/73207)) | *Internet of Things (IoT) — Functional architecture for resource identifier interoperability* | **Not a presence, location, ranging or authentication standard.** It is about converting/mapping IoT resource IDs and URIs. Do not cite it in Kairotopos materials as a relevant standard. |
| **ISO/IEC 18013-5:2021**, mDL application | 2021; edition 2 at DIS stage (2026) ([ISO DIS](https://www.iso.org/cms/live/live/fr/sites/isoorg/contents/data/standard/09/10/91081.html)) | Device engagement (QR / NFC), data transfer (BLE, Wi-Fi Aware, NFC), session transcript, issuer-signed mdoc + device-signed presentation | Best existing model of a **standardised proximity transaction**: engagement → channel → transcript-bound signed response. Worth copying for our QR/NFC/BLE flows (and for `audience`/transcript binding). |
| **RFC 8785 JSON Canonicalization Scheme (JCS)**, **COSE** (RFC 9052/9053), **CWT** (RFC 8392) | RFCs | Cross-language canonical JSON; CBOR signing with `COSE_Sign1`; CBOR claims | Fixes our canonicalization/interoperability blocker (P0-3). `serde_jcs` 0.4.0 exists in Rust. |
| **ISO/IEC 30107-1:2016 / -3:2023** (PAD) | -3 second edition 2023 ([ANSI](https://webstore.ansi.org/standards/csa/csaisoiec301072024); [ISO glossary](https://committee.iso.org/files/live/sites/jtc1sc27/files/resources/CD%206%20-%20Glossary%2020250902.pdf)) | PAD framework; attack presentation classification; testing & reporting (APCER/BPCER) | CV provider must not call an ad-hoc liveness score "PAD". Require ISO/IEC 30107-3-tested PAD (or vendor attestation of it) and add injection-attack coverage (§3.4). |

**So what for Kairotopos:** NIST says location is a risk signal, not an
authenticator; WebAuthn/mDL/RATS show how to bind challenge, audience and
device; JCS/COSE fix the wire format; V-PEA is the emerging profile to align
with. ISO/IEC 30181 should be removed from any "relevant standards" list.

### 2.2 Proximity, ranging and physical access

| Spec / programme | Status | What it does | What it does **not** do |
| --- | --- | --- | --- |
| **IEEE 802.15.4z-2020** (HRP UWB) | Published 2020; secure-ranging analysis continues ([IEEE 10646848](https://ieeexplore.ieee.org/document/10646848)); Android implementation notes ([UWB guide](https://developer.android.com/develop/connectivity/uwb)) | Adds the **Scrambled Timestamp Sequence (STS)** — an encrypted waveform that makes time-stamp forgery hard; HRP "secure ranging". Android docs distinguish **static STS** (passive observation, amplification mitigated; **replay/relay vulnerable**) from **provisioned STS** (per-session key; replay/relay mitigated), supported on UWB devices on Android 14+ with a 16-byte `sessionKeyInfo` | STS must be implemented with a sound receiver; key provisioning and clock sync are hard; old phones/modules lack it. STS stops *distance reduction*, not all attacks. Static STS is not enough for a relay-resistance claim. |
| **IEEE 802.15.4ab** (UWB enhancements) | Draft D04, Dec 2025 ([IEEE](https://ieeexplore.ieee.org/document/11387001)); not final | Higher link budget, new channels, narrow-band assisted UWB (NB-MMS), better accuracy/density | Not a shipping standard yet; Android 17 already references `UWB_4AB_NB_MMS` in `RangingManager`, so watch it. |
| **FiRa Consortium — Core 4.1** | Released 20 Oct 2026 ([FiRa](https://www.firaconsortium.org/news/press-releases/2026/10/fira-consortium-launches-core-4-1-specifications-and-enhanced)) | DS-TWR security certification expanded: **responder-specific sub-session keys**, **256-bit key testing for Dynamic and Provisioned STS**; DL-TDoA floor encoding; authenticated data during ranging | Certification ≠ automatic app exposure. Phone APIs decide which STS modes an app may use. |
| **CCC Digital Key 3.0** | Whitepaper (2022) ([CCC](https://carconnectivity.org/wp-content/uploads/2022/11/CCC_Digital_Key_Whitepaper_Approved.pdf)) | UWB + BLE + NFC hands-free, location-aware keyless access | Vehicle-specific; shows the architecture (BLE OOB + UWB secure ranging + NFC fallback). |
| **Aliro 1.0** (Connectivity Standards Alliance) | Released 26 Feb 2026 ([CSA](https://csa-iot.org/newsroom/introducing-aliro-1-0-a-unified-standard-to-transform-the-access-control-ecosystem/)) | Asymmetric-credential access standard: NFC tap, BLE user-initiated, **BLE + UWB** hands-free; Apple/Google/Samsung wallets; certification | Competes with / supersedes homegrown "proximity unlock". If we add wallet-grade UWB, Aliro is the interoperability target. |
| **Bluetooth 5.1 direction finding (AoA/AoD)** | Since 2019 | Angle of arrival/departure via antenna arrays and CTE; meter-level-ish RTLS | Gives *angle*, not authenticated distance; needs multi-antenna anchors; spoofable. Not a relay defence by itself. |
| **Bluetooth Core 6.0 Channel Sounding** (+ 6.1–6.3 revisions) | 6.0 in 2024; 6.x revisions through 2026 ([Bluetooth SIG](https://www.bluetooth.com/learn-about-bluetooth/feature-enhancements/channel-sounding/), [Ezurio](https://www.ezurio.com/resources/blog/bluetooth-core-6-0-and-onward-what-changes-in-the-bluetooth-specification-really-mean-for-developers)) | **Phase-based ranging (PBR)** for cm-level accuracy + **RTT** with cryptographically scrambled packets as a secure-distance-bounding cross-check; ±20 cm early, up to 150 m; no standard distance algorithm (apps/vendors implement it); Ranging Profile in development | 6.x still evolving; independent research reports new attack models that bypass NADM-based detection ([IEEE 11599570](https://ieeexplore.ieee.org/document/11599570)); hardware support only from ~2025 devices. |
| **IEEE 802.11mc / 802.11-2016 FTM** | Since 2016; Android 9 (API 28) `WifiRttManager` | Round-trip-time ranging to APs / Wi-Fi Aware peers | **No security.** Full distance manipulation with commodity hardware ([Schepers et al. 2021](https://dl.acm.org/doi/10.1145/3448300.3467828)). |
| **IEEE 802.11az** (Next Generation Positioning, finalised 2023) + **802.11bk** | 802.11az finalised 2023; 802.11bk adds bandwidth toward cm-level ([arXiv 2603.18687](https://arxiv.org/abs/2603.18687)) | Secure FTM (authentication, integrity, encrypted/secure LTF), trigger-based & NTB ranging; Android 15 adds 802.11az NTB ranging ([Android Wi-Fi RTT docs](https://developer.android.com/develop/connectivity/wifi/wifi-rtt)) | 2026 security analysis finds common WPA2/WPA3-Personal and standalone PASN deployments can yield **unauthenticated ranging, downgrade and DoS**; waveform predictability and symbol repetition issues; limited commodity support. "Secure FTM" is only secure with correct infrastructure config. |
| **Wi-Fi Alliance Wi-Fi Proximity Detection (Wi-Fi PD)** | 2025 ([Wi-Fi Alliance](https://www.wi-fi.org/system/files/Proximity_Detection_Highlights_202502.pdf)) | PHY-layer security for device-to-device ranging between trusted peers (device finder, unlock); high-integrity ranging | Newest option; Android 17 (API 37) exposes `WIFI_PD` in `RangingManager` ([reference](https://developer.android.com/reference/android/ranging/RangingManager)). Little independent security analysis yet. |
| **NFC: ISO/IEC 14443 / NFC Forum Type 4; NXP NTAG 424 DNA SDM** | AN12196 Rev 2.0, Mar 2025 ([NXP](https://www.nxp.com.cn/docs/en/application-note/AN12196.pdf)) | Secure Dynamic Messaging returns a **tap-unique** NDEF/URL: AES-128 CMAC over PICC data (UID + read counter) + optional encrypted file data; backend recomputes CMAC; TagTamper variant | Not challenge-response by itself (counter + UID + MAC), and **not a proof that the reader is near the tag** — relays still work. NFC relay malware is mass-market (760+ apps tracked since Apr 2024) ([Zimperium via ThaiCERT](https://www.thaicert.or.th/en/2025/10/31/android-users-warned-of-new-nfc-relay-malware-that-fakes-tap-to-pay-transactions-to-steal-credit-card-data/)). 2026 cryptanalysis breaks NTAG 223/224 DNA, MIFARE Ultralight AES/C via relay + partial key overwrite ([ePrint 2026/100](https://eprint.iacr.org/2026/100)); NTAG 424 DNA is a different design but the lesson stands: don't let a tag be the sole factor. |
| **iBeacon / Eddystone** | iBeacon = de-facto Apple format (`CLBeaconIdentityConstraint`, iOS 13+, [Apple](https://developer.apple.com/documentation/corelocation/clbeaconidentityconstraint)); **Eddystone discontinued** by Google ([Nordic](https://devzone.nordicsemi.com/f/nordic-q-a/121680/eddystone-unlock-lock-characteristics-testing/536638)) | Passive UUID/major/minor (iBeacon) or UID/URL/EID/TLM broadcasts; RSSI-based proximity | No authentication, no distance bound, replayable/amplifiable. Keep parsing for compatibility, but do not present them as security factors. |

**So what for Kairotopos:** the only standards-backed relay-resistant
proximity primitives are STS-UWB (FiRa / Aliro / CCC), BLE 6.x Channel
Sounding RTT, secure 802.11az/bk FTM and Wi-Fi PD. Our current `uwb` provider
should be re-labelled or rebuilt around those. The platform APIs that expose
them are Android 16 `RangingManager` (+ AndroidX UWB P-STS) and Apple
NearbyInteraction; see §2.4.

### 2.3 Device & app attestation

| Mechanism | Status | What the server gets | Limits |
| --- | --- | --- | --- |
| **Apple App Attest** (`DCAppAttestService`) | iOS 14+, iPadOS 14+, macOS 11+, tvOS 15+, visionOS 1+, watchOS 9+; `isSupported` must be checked ([Apple](https://developer.apple.com/documentation/devicecheck/dcappattestservice/issupported)) | Hardware key in Secure Enclave; `attestKey(clientDataHash:)` → attestation object; `generateAssertion(clientDataHash:)` → assertion; server validates with Apple root CA. Keys don't survive reinstall/migration/restore. **Fraud-risk metric**: count of unique attested keys per device over 30 days via DeviceCheck ([Apple](https://developer.apple.com/documentation/devicecheck/assessing-fraud-risk)) | Attests **app instance integrity on genuine Apple hardware**, not location; a modified OS can bypass (Apple says so); key-sharing across users is the fraud it watches via risk metric. |
| **Google Play Integrity API** | Standard requests (recommended, low latency) and Classic requests ([overview](https://developer.android.com/google/play/integrity/overview), [verdicts](https://developer.android.com/google/play/integrity/verdicts)) | `requestDetails.requestHash` + package + timestamp (must be checked), `appIntegrity` (`PLAY_RECOGNIZED`), `deviceIntegrity` (`MEETS_DEVICE_INTEGRITY`, optional `MEETS_STRONG_INTEGRITY`, `MEETS_BASIC_INTEGRITY`), `accountDetails.appLicensingVerdict`; optional `recentDeviceActivity`, `deviceRecall` (beta), `appAccessRiskVerdict` (screen capture / overlays / control), `playProtectVerdict`, `deviceAttributes.sdkVersion` | Requires Google Play Store + Play services (not on Huawei HMS / AOSP). Not location. Android 13+: verdicts are hardware-backed. **May 2025 changes**: `MEETS_DEVICE_INTEGRITY` requires hardware-backed verified-boot verdict; `MEETS_STRONG_INTEGRITY` additionally requires a security update within the last year (~14.5% fewer strong verdicts); `MEETS_BASIC_INTEGRITY` requires platform key attestation ([improvements](https://developer.android.com/google/play/integrity/improvements)). |
| **Android Platform Key Attestation** | Available to any developer; attestation record verified against Google's root public certs | Hardware-backed key + verified boot state; can be used directly for a hardware-bound signing key | Requires server-side X.509 chain validation; hardware support varies (StrongBox). Play Integrity wraps this ([improvements](https://developer.android.com/google/play/integrity/improvements)). |
| **Huawei Safety Detect / SysIntegrity** | HMS devices ([Huawei](https://developer.huawei.com/consumer/en/hms/huawei-safetydetectkit/)) | `checkSysIntegrity` with a nonce → JWS result | Needed if the product must support HMS-only devices; no Play Integrity there. Flutter plugin `device_integrity` wraps GMS, HMS, DeviceCheck & App Attest ([pub.dev](https://pub.dev/packages/device_integrity)). |
| **RATS/EAT/EAR/V-PEA** | See §2.1 | Appraisal results separate from raw evidence; can encode trustworthiness vectors; V-PEA binds WHAT+WHERE | Emerging; implement mapping rather than full conformance now. |

**So what for Kairotopos:** reframe `provider-tee-attest` as **two separate
pieces**: (a) an *attestation-backed signing key* that binds this payload to a
hardware key and verified app/device state, and (b) an *evidence field* whose
attestation object is preserved for server verification. `provider-tee-attest`
already says the verdict is server-side and caps confidence at 0.49
(`crates/provider-tee-attest/src/lib.rs:51-75, 211`) — good. What is missing
is the **binding**: the attestation must cover the exact challenge *and* the
evidence bytes, and the signing key must be the attested key (or be certifiable
by it). Otherwise a genuine attestation can be replayed alongside a fabricated
payload.

### 2.4 Location APIs, mock detection and platform capabilities

| Platform capability | Status / details | Consequence for provider design |
| --- | --- | --- |
| **Android `Location.isMock()`** | API 31+ (`isFromMockProvider` deprecated at 31); system marks test-provider locations ([Android reference](https://developer.android.com/reference/android/location/Location#isMock())) | Good first filter, but root/LSPosed hooks remove the flag and forge Wi-Fi/cell/sensor context ([LocationSpoofer](https://github.com/XiaoCoding08/LocationSpoofer)). |
| **iOS `CLLocationSourceInformation`** | iOS 15+; `isSimulatedBySoftware`, `isProducedByAccessory` ([Apple](https://developer.apple.com/documentation/corelocation/cllocationsourceinformation)) | Developer-mode / Xcode GPX simulation flagged; third-party spoofers reported **not** flagged on iOS 18 ([Apple forum](https://developer.apple.com/forums/thread/803179)). No public "mock" boolean on `CLLocation`. |
| **Android raw GNSS** | `GnssMeasurement` (raw code/Doppler/carrier-phase measurements, C/N0, clock biases), `GnssStatus`, `GnssNavigationMessage`, `GnssAntennaInfo`, `GnssCapabilities` ([GnssMeasurement](https://developer.android.com/reference/android/location/GnssMeasurement), [GnssAntennaInfo](https://developer.android.com/reference/android/location/GnssAntennaInfo), [GnssCapabilities](https://developer.android.com/reference/android/location/GnssCapabilities)) | Enables pseudorange-residual/Doppler/clock/ephemeris consistency checks, AGC/C/N0 checks, multi-constellation cross-checks and (with chipset support) OSNMA status. This is the credible GNSS anti-spoof path on phones. |
| **Android 16 (API 36) Ranging module** | Unified `RangingManager`: UWB, **BLE Channel Sounding**, Wi-Fi NAN RTT, BLE RSSI ranging, fused-location ranging; Android 17 adds Wi-Fi PD and antenna modes; the API also exposes 802.15.4ab NB-MMS and `WIFI_STA_RTT` (36.1), plus technology filtering ([guide](https://developer.android.com/develop/connectivity/ranging), [RangingManager](https://developer.android.com/reference/android/ranging/RangingManager)) | The native layer should target this, not only legacy `WifiRttManager` / `UwbManager`. |
| **AndroidX UWB `RangingParameters` / UWB guide** | Pre-defined configs include STATIC STS and **PROVISIONED STS** (multicast / individual controlee key mode), plus `CONFIG_PROVISIONED_INDIVIDUAL_MULTICAST_DS_TWR` ([reference](https://developer.android.com/reference/kotlin/androidx/core/uwb/RangingParameters)); UWB guide: provisioned STS for each session via `sessionKeyInfo` (16 bytes), supported on UWB devices on Android 14+, OOB parameter exchange via BLE GATT, optional ARCore sensor-fusion AoA ([guide](https://developer.android.com/develop/connectivity/uwb)) | This is the real "secure session": STS keys provisioned OOB (e.g., BLE), not an app-level token. Hardware/OEM support still varies. |
| **Android Wi-Fi RTT** | Android 9+ `WifiRttManager`; Android 15 supports 802.11az NTB ranging; foreground only, location permission required, scan throttling; Android 13+ `NEARBY_WIFI_DEVICES` for Wi-Fi APIs ([RTT docs](https://developer.android.com/develop/connectivity/wifi/wifi-rtt), [Wi-Fi permissions](https://developer.android.com/develop/connectivity/wifi/wifi-permissions)) | Real but permission-heavy, Android-only, and insecure unless 802.11az + correct AP config. |
| **Apple NearbyInteraction / UWB** | iPhone 11+ (U1/U2); `NISession` with `NIDiscoveryToken`; third-party accessories via `NINearbyAccessoryConfiguration` (UWB or Bluetooth Channel Sounding; docs mention BLE CS accessories from iOS 27+) ([NearbyInteraction](https://developer.apple.com/documentation/nearbyinteraction), [NINearbyAccessoryConfiguration](https://developer.apple.com/documentation/nearbyinteraction/ninearbyaccessoryconfiguration)) | Apple controls STS keys; third-party apps cannot construct arbitrary UWB peers. Practical UWB presence = iPhone-to-iPhone or certified accessory. |
| **Apple Wi-Fi RTT** | No public iOS API for FTM/802.11mc or 802.11az ranging (Android-only capability; see [discussion](https://www.volcengine.com/article/3287970)) | `provider-wifi` RTT path is effectively Android-only. Don't advertise cross-platform Wi-Fi RTT. |
| **AR visual positioning** | Apple `ARGeoTrackingConfiguration` (outdoors, GPS + map + compass; iOS 14+) ([Apple](https://developer.apple.com/documentation/ARKit/ARGeoTrackingConfiguration)); ARCore Geospatial API (VPS; sub-metre accuracy claims where Street View coverage exists) ([Google](https://developers.google.com/ar/develop/geospatial)) | A useful *additional* CV/VPS signal, but coverage-limited and not an anti-spoof control; still needs attestation + beacon/UWB. |
| **Find My / Find Hub / AirDrop / Quick Share** | Consumer proximity ecosystems using BLE + UWB + crowdsourced location | Not presence-verification products; evidence that platform UWB is available, but not to arbitrary verifiers. |

**So what for Kairotopos:** design `*Source` traits around the 2026 platform
realities: Android 16 `RangingManager` and AndroidX provisioned-STS UWB; Apple
NearbyInteraction (UWB, BLE CS accessories); raw GNSS only on Android; no iOS
Wi-Fi RTT. Keep the pure-logic providers, but let the native layer report
*which primitive* produced a distance (RSSI vs FTM vs secure STS vs BLE CS RTT)
so confidence can be evidence-grade rather than hard-coded per provider.

---

## 3. Academic & industry literature

### 3.1 GNSS spoofing detection

- **Foundations.** Psiaki & Humphreys, "Civilian GNSS Spoofing, Detection, and
  Recovery" ([Wiley chapter](https://onlinelibrary.wiley.com/doi/abs/10.1002/9781119458449.ch25)),
  is the standard survey: signal-power/AGC monitoring, correlation-peak
  anomalies, multi-receiver cross-checks, inertial/Doppler consistency, and
  recovery after an attack.
- **Crowdsourced detection.** Crowd-GPS-Sec (Jansen et al., IEEE S&P 2018,
  [IEEE](https://ieeexplore.ieee.org/document/8418651)) cross-checks aircraft
  reported positions against crowdsourced ADS-B receivers to detect and
  localise GPS spoofing at scale. Lesson: independent receivers / cross-checks
  beat single-device heuristics.
- **Smartphone-grade detection.** "GNSS Spoofing Detection Based on Opportunistic
  Position Information" (PADS, IEEE IoT Journal, Sept 2025,
  [IEEE](https://ieeexplore.ieee.org/abstract/document/11045003)) combines
  network position (Wi-Fi/cellular/BLE) and IMU with a probabilistic
  regression/uncertainty framework — explicitly aimed at consumer devices.
  Raw-measurement studies show pseudorange residual/clock/Doppler
  consistency can flag spoofing, but noise, multipath, device heterogeneity
  and gradual ("low-and-slow") spoofing cause false positives and misses.
- **Signal authentication.** Galileo OSNMA (Initial Service, 24 Jul 2025,
  [Navipedia](https://gssc.esa.int/navipedia/index.php?title=Galileo_Open_Service_Navigation_Message_Authentication);
  [Q4 2025 performance report](https://www.gsc-europa.eu/sites/default/files/sites/all/files/Galileo-OSNMA-Quarterly-Performance_Report-Q4-2025.pdf))
  authenticates E1 navigation data via TESLA MACs with >30 s delayed key
  disclosure; needs accurate time; authenticates *data*, not position; Galileo
  recommends combining with other measures. Mandated in EU smart tachographs
  since Dec 2025, ICAO target 2028. GPS **Chimera** (encrypted signature on
  L1C) is experimental (AFRL/NTS-3, [DTIC](https://apps.dtic.mil/sti/pdfs/AD1169384.pdf)).
- **How easy is spoofing?** `gps-sdr-sim` generates GPS baseband for HackRF /
  bladeRF / USRP ([GitHub](https://github.com/osqzss/gps-sdr-sim)); no longer
  requires exotic hardware. Rooted-device tooling can also make a *fake
  consistent world* (Wi-Fi, cell, satellites, sensors).

**So what for Kairotopos:** drop any claim that `isMock` + a 250 m/s velocity
bound (`crates/provider-gnss/src/lib.rs:91`) constitutes spoof detection. A
smooth spoof can walk anywhere at walking pace. Recommended: lower GNSS cap,
add *raw-measurement consistency* (pseudorange residual, Doppler vs computed
velocity, clock drift, C/N0/AGC, multi-constellation agreement), cross-check
against IMU/baro/Wi-Fi/cell, add an optional OSNMA flag when the receiver
exposes it, and evaluate server-side trajectory coherence. Also note that
`velocity_anomaly` is a trajectory sanity check, not an anti-spoof signal.

### 3.2 Relay attacks and distance bounding

- **Classic distance bounding.** Brands & Chaum, "Distance-Bounding Protocols"
  (EUROCRYPT '93, [Springer](https://link.springer.com/chapter/10.1007/3-540-48285-7_30))
  introduced the speed-of-light round-trip bound; Hancke & Kuhn, "An RFID
  Distance Bounding Protocol" ([IEEE](https://ieeexplore.ieee.org/document/1607560))
  applies it to RFID; Sastry, Shankar & Wagner, "Secure Verification of Location
  Claims" (WiSe '03, [ACM](https://dl.acm.org/doi/10.1145/941311.941313)) and
  Capkun & Hubaux, "Secure Positioning in Wireless Networks" (JSAC 2006,
  [IEEE](https://ieeexplore.ieee.org/document/1589104)) formalise secure
  location verification and verifiable multilateration. **Practical takeaway:**
  proximity proofs require a timed challenge-response with a tight processing
  budget; cryptography plus "it's close" is not enough.
- **Relay attacks are practical.** Francillon, Danev & Capkun relayed passive
  keyless entry/start on 10 car models with cheap wired/wireless relays
  ([ETH](https://www.research-collection.ethz.ch/bitstream/handle/20.500.11850/42365/eth-4572-01.pdf)).
  NFC relay malware is now mass-market ([ThaiCERT/Zimperium 2025](https://www.thaicert.or.th/en/2025/10/31/android-users-warned-of-new-nfc-relay-malware-that-fakes-tap-to-pay-transactions-to-steal-credit-card-data/)).
  Any challenge-response over BLE GATT / ultrasonic / VLC / QR can be relayed
  unless the verifier measures the *channel* time bound.
- **Wi-Fi ranging is broken unless secure FTM is configured correctly.**
  Schepers, Singh & Ranganathan (WiSec 2021,
  [ACM](https://dl.acm.org/doi/10.1145/3448300.3467828)) achieve arbitrary
  distance reductions/enlargements on Wi-Fi FTM with commodity hardware.
  The 2026 analysis of 802.11az/bk ([arXiv 2603.18687](https://arxiv.org/abs/2603.18687))
  finds unauthenticated ranging, downgrade and DoS in common deployments, and
  waveform-predictability issues at PHY level. A 2026 survey of secure indoor
  ranging for Bluetooth/UWB/Wi-Fi ([IEEE 11488266](https://ieeexplore.ieee.org/document/11488266))
  catalogues overshadow, early-path injection and relay attacks across
  industry protocols.
- **UWB STS is the strongest open primitive.** 802.15.4z STS security analysis
  ([IEEE 10646848](https://ieeexplore.ieee.org/document/10646848)) shows secure
  ranging is achievable with an adequate receiver design; it is not automatic.
  FiRa 4.1 hardens DS-TWR keying (256-bit STS, responder sub-session keys).
- **BLE Channel Sounding security is still being tested.** PBR is the accurate
  part; RTT with scrambled packets is the distance-bounding cross-check
  ([Bluetooth SIG](https://www.bluetooth.com/learn-about-bluetooth/feature-enhancements/channel-sounding/)).
  A 2026 IEEE paper introduces an attack model that bypasses the current
  NADM-based detection ([IEEE 11599570](https://ieeexplore.ieee.org/document/11599570)).
  Treat BLE CS as good but young.
- **Novel physical anchors (research frontier).** A Nov 2026 IACR ePrint uses
  **lunar parallax**: a single phone RAW photo of the Moon against stars +
  capture time pins the camera to tens–hundreds of km, with a ZK proof binding
  the pixels; 6 RAW frames gave positions, full pipeline ≈10 min on zkVMs
  ([IACR](https://iacr.org/news/item/30677)). The paper itself notes a photo of
  a laptop screen showing a rendered sky is accepted — i.e. still not a complete
  proof of location. Useful to watch; not production.

**So what for Kairotopos:** add a `distance_bounded` / `relay_resistant`
evidence dimension and stop treating "challenge-response over an untimed
channel" as proximity. Provide a clear matrix per provider: *authenticates
tag/peer?*, *binds time?*, *bounds distance?*, *relayable via network?*.

### 3.3 Sensor fusion and indoor localization

- Zafari, Gkelias & Leung, "A Survey of Indoor Localization Systems and
  Technologies" (IEEE COMST 2019, [DOI](https://doi.org/10.1109/COMST.2019.2911558))
  is the general taxonomy (infrared, acoustic, RF, visible light, inertial,
  magnetic, etc.).
- Commercial geomagnetic + RF fusion exists: IndoorAtlas reports a patented
  sensor-fusion engine using magnetic-field observations plus Wi-Fi/BLE
  fingerprinting ([IndoorAtlas](https://support.indooratlas.com/support/solutions/folders/36000171611)).
  ARKit/ARCore VPS adds visual localization (§2.4).
- IMU + UWB fusion is the strongest combination in recent surveys; IMU + pressure
  helps floor detection ([IEEE 11535003](https://ieeexplore.ieee.org/abstract/document/11535003)).
- Industry fused-location providers (Fused Location Provider, HERE, Mapbox,
  Situm, Pointr, NextNav terrestrial PNT) deliver accuracy, **not** adversarial
  assurance. NextNav's terrestrial 3D PNT is a complementary network PNT
  proposal, not a verifiable presence SDK
  ([FCC filing discussion](https://www.fcc.gov/ecfs/document/10209194826407/1)).

**So what for Kairotopos:** the "fusion" that matters for PoP is not accuracy
fusion (Kalman filter of coordinates) but **independence-weighted evidence
fusion**: pick modalities whose failure modes are uncorrelated (GNSS spoof vs
UWB distance bound vs local tap vs MNO network verification). Add a
"common-mode failure" notion to the policy engine — today `All`/`Weighted`
assume independence without saying so.

### 3.4 Presentation attack detection (PAD), liveness and injection attacks

- ISO/IEC 30107-1/-3 define presentation attacks and require APCER/BPCER-style
  reporting from ISO 30107-3 testing ([ANSI](https://webstore.ansi.org/standards/csa/csaisoiec301072024)).
- Surveys of face anti-spoofing cover print/replay/3D-mask attacks and
  generalisation failures ([ScienceDirect 2026](https://www.sciencedirect.com/science/article/abs/pii/S1047320326002476)).
- **Injection attacks** are now the dominant digital threat in remote
  verification: an attacker injects a synthetic video stream directly into the
  capture pipeline, bypassing "screen presentation" detection entirely
  ([NIST IFPC 2025](https://pages.nist.gov/ifpc/2025/presentations/09.pdf)).
  Screen-replay detection ("liveness" in many SDKs) does not detect this.
- The platform-owned biometrics (Face ID / Android `BiometricPrompt` with
  `BIOMETRIC_STRONG`) are the only "biometric" signal a third-party app can
  obtain with genuine hardware assurance — and even then the app only gets a
  success/failure, not an embedding. Custom face-match/liveness is a
  self-asserted score unless a certified vendor is involved.

**So what for Kairotopos:** `provider-cv`'s `min_liveness_score`/`min_cosine_similarity`
are client-chosen thresholds over client-computed scores; that is fine as a
*UX gate* only. For any actual assurance: require ISO 30107-3-tested PAD +
injection-attack detection at the capture layer, and document that CV output
is not server-verifiable. Prefer platform biometrics (`provider-biometric`) for
"the device owner is present", and treat CV as "a face matched locally".

### 3.5 Zero-knowledge location and privacy-preserving proofs

- **State of the art: ZKLP** — "Zero-Knowledge Location Privacy via Accurate
  Floating-Point SNARKs" (Ernstberger et al., IEEE S&P 2025, pp. 3440–3459,
  [UCL](https://discovery.ucl.ac.uk/id/eprint/10211442/), [DOI](https://doi.org/10.1109/SP61157.2025.00057),
  [TUM summary](https://www.eurekalert.org/news-releases/1084016)). Uses a
  **hierarchical hexagonal grid (H3)** and IEEE-754 floating-point circuits;
  flexible granularity; 15.9×/12.2× fewer constraints than integer baselines;
  **0.26 s to prove** (non-)proximity for peer-to-peer testing, ≈470 peers/s
  verification on the verifier side. This is directly comparable to our
  `zk-location` but much lighter than a general point-in-polygon circuit.
- **Industry direction.** A Google patent application, "Privacy-preserving
  location verification system and method" (US20260005865A1, published 2026,
  [Google Patents](https://patents.google.com/patent/US20260005865A1)), describes
  **H3/geohash grid-ring membership**: the device computes its private cell and
  a Merkle path to a published ring root; a SNARK proves membership against
  `(root, venue_id, epoch)`; optional TEE, differential privacy and multi-modal
  positioning. This is a strong signal that *cell-set membership*, not arbitrary
  polygon geometry, is the industry-friendly circuit shape.
- **Honesty caveat is universal.** ZKLP, the TUM press release, our
  `docs/ZK-LOCATION.md` §1.2 and the in-progress crate docs all state that ZK
  hides the coordinate but does not make the witness honest. A prover can
  always choose a point inside the polygon. Fusion + attestation is mandatory.
- **No production hardware root of location yet.** V-PEA (§2.1) explicitly
  flags the sensor-provenance gap; OSNMA authenticates data, not position;
  the lunar-parallax work is a research attempt at an infrastructure-free
  physical anchor and is not complete.

**So what for Kairotopos:** the current pivot to a fixed-shape Groth16 circuit
is reasonable and already better than the stale design doc. Next step is to
consider an **H3-based membership statement** (prove "my cell ∈ committed set
of cells covering the venue / ring") — dramatically simpler than polygon
topology, matches ZKLP and the patent direction, and avoids triangulation
edge cases. Keep the polygon mode for arbitrary geofences if needed. Also
remember that the *verifier* must actually call `ZkLocationVerifier`;
that integration is still missing in `kairotopos-verifier` (see §6.16).

### 3.6 Collusion, witnesses and Sybil resistance

- p2p-witness quorums assume trusted witnesses are independent and physically
  co-located. Neither is enforced: a witness app can run on an emulator or a
  remote server; witnesses can collude; one operator can run many witnesses.
- Secure multi-party location claims and witness co-presence need the same
  distance-bounding and attestation primitives as the main proof, plus
  independence checks (device diversity, operator diversity, attested keys,
  pairwise ranging).
- Academic literature on location proofs and collusion resistance is
  fragmented; there is no off-the-shelf "witness quorum" standard. Treat
  p2p-witness as a **corroboration** signal that must be bound to attested keys
  and preferably to mutual distance-bounded ranging.

**So what for Kairotopos:** document p2p-witness's threat model (collusion,
Sybil, remote witness) and cap it accordingly; require each witness proof to
include attestation evidence, and ideally a distance-bounded measurement to the
subject, before counting it in a quorum.

---

## 4. Competitors & adjacent products

> Competitor data is vendor-published unless noted; no independent accuracy
> audits were found ([Octet comparison](https://octetproof.com/location-verification-vendors/) says the same).

| Product / family | Signals & model | Who verifies | Relevance / lesson for Kairotopos |
| --- | --- | --- | --- |
| **GeoComply** (Core, GeoGuard, Digital Identity Platform) | GPS, GSM, Wi-Fi, IP + device integrity checks; vendor-side decision; 25.6B checks/yr; 200M devices; threat intel reports rooted/jailbroken/emulators/VPN/DNS proxy variants ([blog](https://www.geocomply.com/blog/compliance-readiness-playbook-why-your-geolocation-signal-is-the-foundation-under-every-compliance-control/), [news](https://www.geocomply.com/news/dabble-introduces-geocomplys-digital-identity-platform-achieving-90-kyc-pass-rates-and-gaining-deeper-fraud-visibility-through-device-and-location-intelligence/)) | Vendor | The incumbent in regulated iGaming. Signals are similar to ours; moat = data network, rules, device intel, process. Can't out-data them early — out-open them. |
| **Xpoint** (Verify) | GPS, connections, device info via native SDK; client-side SDK produces a **signed JWT verdict** carried in a header (`Api-Request-Geo`) ([Shinobi write-up](https://shinobi.security/resources/blogs/betting-on-compliance-controls)) | Customer backend must check token | **Case study of our exact architecture failing**: a licensed sportsbook accepted a DENIED verdict because the backend never enforced it. The SDK was "working"; presence ≠ enforcement. |
| **Radar** (Location platform / Radar Protect) | GPS, Wi-Fi, IP, Bluetooth, sensors; `Radar.trackVerified()`; signed token; fraud flags (mocked, proxy); docs describe customer verification with a key Radar issues; default 20-min token ([docs](https://docs.radar.com/sdk/android.md), [comparison](https://octetproof.com/location-verification-vendors/)) | Customer (with Radar key) | Closest "general platform" competitor with a verified-location check. Note: verifier trusts Radar's signature — not a hardware root. |
| **Locance** (incl. LocationSmart) | GPS, Wi-Fi, cell, platform data, IP; web JS with no install + native SDKs; allow/deny/confidence/reason codes; "no software installation" browser option ([Locance](https://www.locance.com/)) | Vendor | Shows demand for web/no-install presence and for network-assisted location. Browser cannot use hardware attestation. |
| **Octet** | Device-side verdict signed by **Secure Enclave / StrongBox** key; ships attestation chain; open-source `octet-verify`; no coordinates leave device; OIDC "LFA"; positions itself as "cryptographic proof of physical presence" ([Octet](https://octetproof.com/), [vendor comparison](https://octetproof.com/location-verification-vendors/), [SEC crypto-task-force memo, Apr 2026](https://www.sec.gov/file/ctf-memo-octet-variant-fund-arktouros-pllc-042126)) | **Anyone, offline** (attestation roots) | **The closest analogue to Kairotopos' architecture and the benchmark to beat.** They solved exactly what we have not: hardware-bound signing key + attestation chain + offline verifiability + privacy. Note they still rely on device-reported sensors; attestation says the device ran the app, not that the sensor is honest. |
| **Incognia** | "Location behavior" + device intelligence; address validation, scam/fraud prevention; location as behavioural signal rather than a one-shot presence proof ([Incognia](https://www.incognia.com/), [2026 blog](https://www.incognia.com/blog/introducing-incognias-real-time-scam-prevention-grounded-in-the-physical-world)) | Vendor | Adjacent: risk-scoring over time, not a signed presence proof. Their success shows historical/behavioural location is valuable when one-shot proof is weak. |
| **GSMA Open Gateway / CAMARA Device Location Verification** | Network-based check: is this MSISDN inside an area? `POST /verify` → yes / no / partial / unknown; no exact coordinates; sandbox v1.0.0 from CAMARA r1.2 ([GSMA](https://open-gateway.gsma.com/docs/device-location-verification), [Telefónica](https://developers.opengateway.telefonica.com/v0/docs/devicelocation), [GSMA NBI API report](https://www.gsma.com/solutions-and-impact/technologies/networks/wp-content/uploads/2012/10/NBI-APIs-Realisation-in-the-SBI.pdf)) | Operator API / app backend | **Direct competitor and best complement.** Doesn't rely on GPS, works on feature phones, but is coarse and operator-consent-gated. Should become a server-side corroborating factor/provider. |
| **setsig** | "Physical Presence & Verification IaaS": dynamic presence QR tokens (venue, TTL 60 s) + telemetric presence/attestation; Python SDK published Dec 2026 ([PyPI](https://pypi.org/project/setsig-sdk/1.0.0/)) | setsig backend | A new, small entrant doing QR-first presence. Validates the QR+TTL pattern but not a relay-resistant one. |
| **FOAM / XYO** | Blockchain "proof of location": FOAM geo-data markets / tokenised map ([whitepaper](https://foam.space/publicAssets/FOAM_Whitepaper_May2018.pdf)); XYO claims cryptographic proof of location ([XYO](https://xyo.network/fr/blog/proof-of-location-fr)) | On-chain / network | Decentralised, incentive-based; not a phone SDK. Treat as adjacent narrative, not a technical competitor. Both predate today's attestation/secure-ranging primitives. |
| **POAP** | Attendance NFTs minted by event issuers ([POAP](https://help.poap.xyz/hc/en-us/articles/9494654007437-What-is-POAP)) | Issuer | "Proof of attendance" is attestation by an issuer, not proof of presence. Shows the event-market use case Kairotopos could serve with actual proof. |
| **Platform access: Aliro 1.0, CCC Digital Key** | Wallet-based NFC/BLE/UWB access with certification | Platform + reader | The high-assurance proximity market is being standardised by Apple/Google/Samsung; Kairotopos should interoperate with (or be the SDK layer for) these rather than fight them. |
| **Indoor positioning: IndoorAtlas, NextNav, HERE, Mapbox, Situm, Pointr** | Accuracy-focused positioning (geomagnetic, terrestrial PNT, fingerprinting, VPS) | Customer | Complementary sensors; they don't claim adversarial presence proof. A `VPS`/`indoor-position` provider could wrap them for the CV/VPS factor. |

**So what for Kairotopos:** the market already has "signed geolocation verdicts".
Nobody's differentiator is "we have more sensors" — it is (a) **who can verify
the result** (Octet: anyone offline; Radar: customer with vendor key; GeoComply:
vendor), and (b) **who bears the trust**. Kairotopos can occupy "open,
self-hostable, multi-modal, hardware-anchored, privacy-preserving" — but only
after fixing the verifier and attestation binding. Also: the xPoint incident
is a free argument for a server-side enforcement helper / reference
integration in `kairotopos-verifier`.

---

## 5. Rust crate landscape

> Versions observed on crates.io/docs.rs, Dec 2026. "Where it runs" is my
> assessment from docs; mobile maturity is the deciding factor.

### 5.1 Zero-knowledge proofs & privacy

| Crate | Latest (observed) | Notes | Verdict for Kairotopos |
| --- | --- | --- | --- |
| `ark-plonk` | **Not on crates.io** ([crates.io](https://crates.io/crates/ark-plonk) returns "not found") | Only `heliaxdev/ark-plonk` (ZK-Garage, 2022-era, [GitHub](https://github.com/heliaxdev/ark-plonk)) | **Cannot be used as written in `docs/ZK-LOCATION.md`.** Already replaced by Groth16 in the in-progress crate. |
| `ark-groth16` | 0.6.0 ([crates.io](https://crates.io/crates/ark-groth16)) | Mature; circuit-specific trusted setup; small proofs, fast verify | **Current choice** for `zk-location`; fine for a fixed circuit. Plan the key ceremony. |
| `ark-bls12-381`, `ark-r1cs-std`, `ark-relations`, `ark-serialize` | 0.6.x | Mature, pure Rust | Good; used by `zk-location` (r1cs-std not currently a dep). |
| `halo2_proofs` | 0.4.2 (Nov 2026) ([crates.io](https://crates.io/crates/halo2_proofs)) | Zcash-maintained PLONK-ish (UltraPLONK + lookups), KZG SRS, active | Best "PLONK-like" fallback if an upgrade path from Groth16 is wanted. |
| `p3-*` (Plonky3) | 0.3.0 ([GitHub](https://github.com/Plonky3/Plonky3)) | Fast STARK/Plonky3 toolkit; steeper learning curve; larger proofs | Alternative for hash-based membership circuits; not drop-in. |
| SP1 (`sp1-sdk`, `sp1-core-*`) | 4.2.0 ([crates.io](https://crates.io/crates/sp1-sdk)) | zkVM; write Rust, prove in zkVM; GPU prover path | Good for complex/prototype proofs and "monthly key rotation"-style statements; prover heavier than a tiny circuit. |
| RISC Zero (`risc0-zkvm`) | 2.0.2 ([crates.io](https://crates.io/crates/risc0-zkvm)) | zkVM; mature docs; mobile prover is the open question | Same as SP1. |
| `serde_jcs` | 0.4.0 (Nov 2026) ([crates.io](https://crates.io/crates/serde_jcs)) | RFC 8785 canonical JSON for serde | **Adopt** for payload canonicalization (P0-3). |
| `earcutr` | 0.5.0 ([crates.io](https://crates.io/crates/earcutr)) | Port of MapBox earcut triangulation | Already relevant to polygon approach; keep if polygon mode retained. |
| `h3o` | 0.11.x ([docs.rs](https://docs.rs/h3o)) | H3 hexagonal index in pure Rust; supports `geo`/GeoJSON conversion | **Use** for an H3 cell/ring ZK membership mode (P1-9). |

### 5.2 BLE, UWB, Wi-Fi

| Need | Crate / finding | Verdict |
| --- | --- | --- |
| BLE central / GATT | `btleplug` 0.12 — async, Windows/macOS/Linux/**iOS/Android**, central only; peripheral via `bluster`/`ble-peripheral-rust` ([crates.io](https://crates.io/crates/btleplug)) | Usable for BLE scanning/GATT (including mobile); but iBeacon region monitoring / background modes still native (CoreLocation / Android). |
| UWB embedded | `dw3000-ng` 1.0.2 ([GitHub](https://github.com/ProfFan/dw3000-ng)), `dw3xxx` 0.2.0, `dwm1001` 0.6.0 ([crates.io keyword](https://crates.io/keywords/uwb?sort=recent-updates)) | Embedded DW3xxx drivers only — not phone UWB. |
| UWB testing | `pica` 0.1.7 — Google's virtual UWB subsystem + spatial simulator implementing FiRa UCI 2.0; powers UWB in the Android Emulator; supports CCC 3.0 and Aliro 1.0 profiles ([crates.io](https://crates.io/crates/pica)) | **Excellent FiRa/UCI test harness** for the native layer; not a radio/production implementation. |
| Mobile UWB / BLE CS / Wi-Fi RTT | **No Rust crate.** Use Android 16 `RangingManager` + AndroidX UWB P-STS, Android 15 802.11az NTB, Apple NearbyInteraction | Native/FFI only; define `*Source` accordingly. |
| BLE → Wi-Fi ranging result semantics | `RangingDevice` / `RangingSession` in Android 16; `RangingParameters` (static/provisioned STS) | Track "security mode" in the reading struct so confidence reflects STS vs RSSI. |

### 5.3 Audio, vision, ML

| Need | Crate / finding | Verdict |
| --- | --- | --- |
| Audio I/O | `cpal` 0.18.2 (Aug 2026) ([crates.io](https://crates.io/crates/cpal)) | Cross-platform incl. mobile; pair with `rustfft` 6.4.1 ([crates.io](https://crates.io/crates/rustfft)) for the ultrasonic OOK demodulator. |
| Data-over-sound modem | `ggwave` 0.1.0 (Nov 2026) — safe Rust port of ggwave, wire-compatible with C, FSK ([crates.io](https://crates.io/crates/ggwave)) | Could replace/augment our custom OOK; check its frequency profile still fits the 18–22 kHz contract before adopting — don't silently change the band. |
| Face/liveness/ML | `tract` (Sonos, ONNX/NNEF, embedded→mobile, active 2026), `ort` 2.0.0-rc.x (ONNX Runtime bindings), `candle`, `burn`; `face_verification_core` 0.3.0 (on-device face detection/landmarks/embeddings + challenge liveness, 2026) ([tract](https://github.com/sonos/tract), [crates](https://crates.io/crates/face_verification_core)) | Feasible to run small PAD/embedding models on-device; **do not confuse open-source liveness demos with certified PAD**. Platform biometrics (Face ID, BiometricPrompt) remain the only hardware-assured "who". |
| QR decoding | Native camera / `zxing`-family crates (`rxing`, etc.) or platform Vision/ML Kit | Not a security boundary; QR payload validation is ours. |

### 5.4 GNSS & geospatial

| Crate | Latest | Use |
| --- | --- | --- |
| `nmea` | 0.7.0 | NMEA 0183 parsing |
| `gnss-rs` | 2.3.5 | Constellations / space-vehicle support |
| `rtcm-rs` | 0.11.x | RTCM v3 encode/decode (RTK corrections; HAS-style streams) |
| `ublox` | active | u-blox UBX protocol (embedded receiver integrations) |
| `geo`, `robust` | active | Geometry, point-in-polygon, robust predicates |
| `earcutr` | 0.5.0 | Polygon triangulation |
| `h3o` | 0.11.x | H3 indexing (ZK cell membership; spatial bucketing) |

### 5.5 Crypto, attestation verification, FFI

| Need | Crate / status |
| --- | --- |
| Ed25519 | `ed25519-dalek` 2.x (already used) — fine; not the issue, key custody is. |
| Hardware-bound keys / attestation verification | No mature first-party Rust verifier for **Apple App Attest** or **Google Play Integrity**. Expect to build `kairotopos-verifier` modules with `x509-parser` (cert chains), `ciborium`/`coset` (CBOR/COSE), `p256` (ECDSA), `sha2`, HTTP client to Apple's attestation endpoints / Google's `decodeIntegrityToken`. Budget real engineering time and test vectors. |
| NTAG 424 DNA SDM | No turnkey crate; implement AES-128 CMAC (`aes` + `cmac`) per NXP AN12196 and validate against AN12196 vectors. |
| COSE / CBOR | `coset` (Rust COSE types; Google-authored, not an officially supported product and "under construction", [crates.io](https://crates.io/crates/coset)), `ciborium` (CBOR). Interop-oriented alternative to custom JSON; budget time to pin/test. |
| FFI | `uniffi` 0.32.2 (Sep 2026) ([crates.io](https://crates.io/crates/uniffi)) vs workspace pin **0.28**. Upgrade path exists; check breaking changes. Only the GNSS bridge exists today. |
| Server-side policy + challenge store | No crate for this — it is our `kairotopos-verifier` work. Consider `redis`/`sqlx` examples (not core deps). |

**So what for Kairotopos:** the ZK and parsing stack is in good shape; the
platform radio stack must be native; the biggest *unestimated* Rust work is
**server-side attestation verification** and the **attestation-bound key /
challenge store**. Add those to the roadmap explicitly.

---

## 6. Gaps, contradictions and attack coverage

### 6.1 Client-computed verdict; attestation not bound to payload (P0)

- **Observed:** `PresencePayloadVerifier::verify` (lines 61–128) validates
  signature, schema, challenge structure, expiry and `decision == Accepted`.
  The decision (`EvaluationResult`) is computed on the device by
  `PolicyEngine` and signed by the device's Ed25519 key. The server has no way
  to distinguish an honest `Accepted` from a modified app that emitted one.
- **Evidence this is the wrong model:** Apple's own guidance ("you can't rely
  on your app's logic to perform security checks on itself…"); the xPoint
  DENIED-verdict incident (client signed a denial; server accepted anyway);
  Octet's hardware-key + attestation-chain design; GeoComply's reliance on
  device integrity/intel.
- **Also unbound:** `provider-tee-attest` stores `assertion` in
  `raw` (`crates/provider-tee-attest/src/lib.rs:553-572`), but nothing ties
  the assertion's `clientDataHash`/`requestHash` to the *challenge* or the
  *payload bytes*, and the signing key is not the attested key.
- **What to do:**
  1. Server owns the policy (rules + thresholds + fallbacks + `min_contributors`)
     and evaluates it from evidence; client `result.decision` is advisory only.
  2. Attest the signing key: Android Key Attestation (StrongBox where
     available) or App Attest-certified key; include the attestation chain and
     bind to `(challenge.id, nonce, payload hash)`.
  3. For App Attest: verify the attestation object/receipt server-side with
     Apple's root CA, then verify each assertion over `SHA256(payload ‖ challenge)`;
     use the DeviceCheck risk metric as a signal.
  4. For Play Integrity: use a standard request with `requestHash =
     SHA256(challenge ‖ evidence hash)`; check `requestPackageName`,
     `requestHash`, `timestampMillis`, `appIntegrity`, `deviceIntegrity`;
     decide a minimum verdict per policy (e.g., `MEETS_DEVICE_INTEGRITY` for
     sensitive actions; treat `MEETS_BASIC_INTEGRITY` as low assurance).
  5. Keep `provider-tee-attest` as an *integrity factor* but make its result a
     server-verified claim, not a confidence number.

### 6.2 Stateless verifier, missing challenge lifecycle & audience binding (P0)

- `PresenceChallenge` has `audience: Option<String>` and `PresencePayload` has
  `key_id`, but `PresencePayloadVerifier` never checks either.
- `validate_challenge` only checks shape/freshness; there is no link to a
  server-issued record. An attacker who holds a valid device key can sign a
  self-chosen challenge; more realistically, any captured payload is valid
  until both TTLs (`DEFAULT_CHALLENGE_TTL_MS = 60_000`,
  `DEFAULT_ATTESTATION_TTL_MS = 30_000`) expire, and can be replayed to any RP
  that accepts the same key.
- `fallbacks` + `degraded` can be induced by the attacker (turn off GNSS /
  deny permissions to force a weaker fallback) and the server currently has no
  way to reject degraded results.
- **What to do:** introduce `ChallengeStore` (issue → consume atomically;
  bind `challenge_id`, `nonce`, `audience`, `subject`, `action`, `policy_id`
  hash, `expires_at`); reject re-use; reject wrong audience; reject degraded
  unless the policy permits it; make policy ID/version server-owned; include
  `jti` and `iat`; reject stale clock skew. Add negative tests for each.

### 6.3 Wire format / canonicalization (P0)

- `canonicalize_payload = serde_json::to_string(&PresencePayload)` relies on
  Rust/serde field order, `BTreeMap` ordering and float formatting. That is
  deterministic *within this Rust version*, not a standard. It cannot be
  re-implemented reliably in Swift/Kotlin/Python/Go server verifiers.
- **What to do:** use RFC 8785 JCS (`serde_jcs`) over a versioned payload, or
  better `COSE_Sign1`/CWT (CBOR) for compactness + registered claims; define
  `typ`/`alg`/`kid`/`aud`/`iat`/`exp`/`jti`; domain-separate (e.g.
  `kairotopos.presence.v2`); publish cross-language test vectors. Also sign the
  policy hash and schema/version, not just the result.

### 6.4 TEE attestation is structurally detached (P0)

Covered in §6.1. Additional gaps: no attestation-key rotation/revocation;
`key_id` is optional and unverified; no App Attest key-per-user enforcement;
no Play Integrity app-access-risk handling; no fallback for HMS/AOSP devices.
`provider-tee-attest` default confidence 0.0 is *correct* and should stay.

### 6.5 UWB "secure session" is not secure ranging (P0)

- `UwbRange::has_secure_session()` is a non-empty check
  (`crates/provider-uwb/src/lib.rs:67-76`); `start_secure_session(peer, nonce)`
  is an app-level call to the native source. The provider then awards 0.95
  (`:143`) if the token is non-empty and fresh.
- Real STS security lives at PHY with provisioned keys (FiRa 4.1; AndroidX
  UWB `CONFIG_PROVISIONED_*`; Aliro/CCC; Android's own UWB guide marks static
  STS as replay/relay-vulnerable and provisioned STS — Android 14+ — as the
  mitigation). Apple's NI hides STS.
- **What to do:**
  - Add `security_mode` to `UwbRange`: `None | StaticSts | ProvisionedSts |
    ProvisionedIndividualSts | Unknown`, and only award the high confidence for
    provisioned STS mode (and never for an app token).
  - Require the STS keys to be provisioned over an authenticated OOB channel
    (BLE) bound to the challenge.
  - Add a distance-bound check at the verifier: the server knows the expected
    distance/region; reject ranges that are impossible given timing or that
    contradict another distance-bounded source.
  - Document that iPhone-to-iPhone NI provides Apple's secure ranging, while
    arbitrary peers are not supported.

### 6.6 NFC: "SUN" is not NTAG 424 DNA, and SDM is not challenge-response (P0)

- Current `with_sun_key` computes `HMAC-SHA256(key, domain‖uid‖challenge)`
  (`crates/provider-nfc/src/lib.rs:520-542`) and the code explicitly says it
  is **not** NTAG 424 DNA's AES-CMAC (same file, lines 529–530).
  It is a shared-key MAC that only the app can check — not the tag's
  hardware MAC.
- Real SDM (AN12196): the tag emits `PICCData` (UID, read counter) and
  `SDMMAC = AES-CMAC(key, SDMMACInputData)`; the *server* knows the key and
  validates the tap. The read counter gives tap freshness; it is **not** bound
  to a challenge nonce. A relay can still forward a valid SDM URL
  (2025 NFC relay malware; 2026 ePrint on 223/224 DNA).
- **What to do:** implement real SDM verification in the verifier (server-side
  key custody), validate `UID` enrollment + counter monotonicity, add
  `PICCData` parsing and `TagTamper` if used, and label NFC as "authenticated
  tag identity + tap freshness", not "proximity proof". Challenge bind via
  an app-level signed exchange over the NFC link if the tag supports
  `AuthenticateEV2First`/`ChangeKey`/secure messaging (more work), or simply
  accept the relay caveat and fuse with UWB/BLE CS.

### 6.7 Wi-Fi RTT/FTM confidence is too high (P1)

- Provider awards `base_confidence = 0.85` with RTT (`crates/provider-wifi/src/lib.rs:367`),
  and its anti-spoof checks are client-computed RSSI/RTT disagreement and an
  "amplifier" heuristic. Wi-Fi FTM can be manipulated to arbitrary distances
  (Schepers et al.), and 802.11az secure FTM is easily misconfigured
  (arXiv 2603.18687). Also Android-only.
- **What to do:** distinguish `FTM (unauthenticated)` from `802.11az secure`
  / `Wi-Fi PD`; lower the former; don't advertise iOS support; add server-side
  signal (AP reputation, expected AP set). Consider dropping RTT from
  "strong" factors until secure FTM deployment is realistic.

### 6.8 GNSS confidence and checks (P0)

- `base_confidence = 0.9` (`crates/provider-gnss/src/lib.rs:96`);
  `max_velocity_mps = 250.0` (`:91`) only catches teleportation; `is_mocked`
  is trivially defeated (root tools; iOS flag reported unreliable).
- **What to do:** cap GNSS much lower for self-asserted fixes (or gate a high
  confidence on OSNMA + raw-measurement consistency + attestation); add
  raw-measurement signals (pseudorange residuals vs broadcast ephemeris, Doppler
  vs speed, clock drift, C/N0/AGC, multi-constellation); fuse IMU (motion vs
  static) and baro (floor) as consistency checks, not just separate providers;
  replace "velocity anomaly" with trajectory plausibility (acceleration/speed
  vs transport mode, server-side continuity). Keep `isMock` as one signal.

### 6.9 BLE, beacons and "passive confidence" (P1)

- Passive BLE is capped at 0.45 (`docs/PROVIDERS.md:34`), GATT at 0.9. RSSI is
  spoofable (beacon simulators, amplifiers) and relayable; GATT challenge-response
  over a long latency budget (`gatt_latency_ms = 1000`, `PROVIDERS.md:99`) is not
  a distance bound. Eddystone is discontinued; iBeacon has no auth.
- **What to do:** treat passive BLE as presence *hint*; require LE Secure
  Connections + bonded identity for GATT; add BLE Channel Sounding
  (`RangingManager` `BLE_CS`) as the real path; measure round-trip timing at a
  granularity that can bound distance, or stop using latency as an anti-relay
  signal. Remove Eddystone from roadmap docs as a forward-looking format.

### 6.10 Ultrasonic and VLC are relayable "knowledge" channels (P2)

- Both are challenge-response over an audio/video channel the attacker can
  bridge: ultrasonic via a phone at the venue streaming mic audio, VLC via a
  video call or a virtual camera. `timestamp_delta_ms` is client-measured.
  There is no ToF/distance bound and no hardware attestation of the
  speaker/light source.
- **What to do:** document as "channel knowledge / proof someone exposed a
  device to the code", cap them low (currently 0.45 — reasonable), and consider
  moving ultrasonic to a true acoustic time-of-flight if distance matters,
  though speaker/mic latency makes this hard. Do not let them satisfy a
  high-assurance policy alone.

### 6.11 CV / liveness (P1)

- `min_liveness_score`/`min_cosine_similarity` are client-computed; liveness is
  a score, not a certified PAD verdict; injection attacks are not modelled.
- **What to do:** require ISO/IEC 30107-3 testing for any PAD claim; add
  injection-attack detection (capture-pipeline integrity, secure camera, SDK
  attestation); prefer platform biometrics for identity/ownership; publish
  clearly that CV is a local-match factor. Add `liveness` / `injection`
  structured signals when the server is expected to act on them.

### 6.12 p2p-witness collusion/Sybil (P1)

Covered in §3.6. Require attested witness keys, independence heuristics,
pairwise distance-bounded co-presence, and cap the quorum's role. Add
`trusted_witnesses` provisioning via server (not app config).

### 6.13 `AntiSpoofSignals` is too narrow and client-set (P1)

`crates/core/src/types.rs:98-104` has only `mock_location_detected`,
`velocity_anomaly`, `replay_detected`, `timestamp_delta_ms`. Missing:
`relay_detected`, `distance_bounded` / `ranging_security`, `liveness_passed`,
`injection_detected`, `attestation_verified`, `key_bound`, `emulator_detected`,
`root_or_jailbreak`, `spoof_suspected`, `freshness_source`. Also *all* current
flags are computed by the untrusted client. Make the server's own flags a
separate, signed-by-server appraisal result (EAR-style) or at least clearly
marked as untrusted hints.

### 6.14 Platform coverage and permissions (P1)

- Play Integrity/GMS unavailable on HMS/AOSP → need Huawei Safety Detect or a
  "no attestation" low-assurance mode.
- iOS has no Wi-Fi RTT and restricts UWB to NI sessions / accessories.
- Android Wi-Fi scan/RTT permissions and throttling; Android 13
  `NEARBY_WIFI_DEVICES`; background restrictions.
- `uniffi` 0.28 vs current 0.32.2; only GNSS has an FFI bridge — every other
  source still has no bridge.
- **What to do:** capability matrix per platform; graceful degradation with
  explicit assurance-level drop (not silent fallback); upgrade uniffi; ship
  at least BLE/UWB/NFC/attestation bridges.

### 6.15 Privacy: raw coordinates leak from the payload (P1)

- `PresenceEvidence.raw` is a free-form map; GNSS/zk evidence may contain
  coordinates, UWB distances, Wi-Fi BSSIDs, witness IDs. Everything is signed
  and sent to the server (fine) but is also available to any party that
  receives the payload (e.g., third-party verifiers in an offline model).
- The ZK-location pitch says "without revealing coordinates", but other
  providers still reveal them; the overall payload does not give a privacy
  guarantee. Also the verifier has no retention/minimisation guidance.
- **What to do:** keep precise coordinates out of signed payloads where
  possible (e.g., `zk-location` only includes proof + hashes; GNSS sends
  derived region/commitment, or evidence to the server over an authenticated
  channel only); document data flows; add a "privacy profile" to policies;
  consider per-field disclosure.

### 6.16 ZK-location: docs drift + un-wired verifier (P0 doc, P1 architecture)

- `docs/ZK-LOCATION.md` still recommends PLONK via `ark-plonk`, universal SRS
  and `base_confidence 0.9`; the in-progress crate uses Groth16 over
  BLS12-381, a fixed 64-slot circuit (~660 constraints), 32-bit grid
  and `MAX_BASE_CONFIDENCE = 0.45`
  (`crates/provider-zk-location/src/provider.rs:39-45`, `lib.rs`).
- `ZkLocationVerifier` exists, but `kairotopos-verifier` has **no dependency**
  on `provider-zk-location` and no evidence re-verification. `ZkProof` in
  `raw` is therefore not checked by the server that accepts the payload.
- `docs/PROVIDERS.md:6` and `README.md` still say only `zk-location` is
  planned; that is stale.
- Design points to revisit: polygon point-in-triangle vs H3 cell/ring
  membership (ZKLP / Google patent); trusted setup ceremony and key custody;
  whether the server-supplied polygon is the same object the prover used
  (binding hash); whether `polygon_hash` binds raw IEEE-754 vertices; witness
  mocking; quantization boundary; circuit version/vk_id pinning.

### 6.17 Attack classes not yet in the (public) threat model

| Attack | Affects | Mitigation direction |
| --- | --- | --- |
| GNSS spoofing / meaconing / replay via SDR | gnss, zk-location witness | raw measurement checks, OSNMA, cross-sensor, trajectory coherence, attestation |
| Root / jailbreak / LSPosed / Frida / emulator | every client-side check | platform attestation, Play Integrity `MEETS_DEVICE_INTEGRITY` / App Attest; server-side checks; do not trust flags |
| App repackaging / tampered binary | `tee-attest`, signatures | App Attest / Play Integrity app integrity; pin signing cert digest |
| Challenge replay / self-minted challenge | verifier | `ChallengeStore`, one-time nonce, audience, server policy |
| Cross-RP / cross-audience replay | verifier | enforce `audience`; domain separation; per-RP keys |
| Relay (BLE GATT / NFC / ultrasonic / VLC / QR / Wi-Fi FTM) | most providers | distance bounding (UWB STS, BLE CS RTT, secure FTM), local channel binding |
| Distance reduction (overshadow / early path) | UWB/FTM | STS; receiver design; cross-check with independent modalities |
| Terrorist fraud / mafia fraud | UWB/NFC | distance bounding + attested prover; collusion limits |
| Collusion / Sybil witnesses | p2p-witness | attested keys, independence, pairwise ranging, limits |
| Presentation attack (print/replay/mask) | cv | ISO 30107-3 PAD |
| Digital injection (virtual camera / deepfake) | cv | injection detection; secure capture; vendor certification |
| Sensor injection (fake sensor streams) | imu, baro, ambient | attestation, cross-sensor consistency, platform sensor APIs (no root) |
| NFC tag cloning / key recovery / relay | nfc | SDM AES-CMAC; counter; tag originality; treat as identity not proximity |
| Time manipulation / clock skew | all | elapsedRealtime / server time; bounded skew; monotonic counters |
| VPN / proxy / IP spoof | ip-net | server-observed IP + IP intelligence; never trust client probe |
| Network location spoofing (IMSI catcher / fake cell) | cellular | operator/MNO verification (CAMARA DLV), not cell IDs from the device alone |
| Attestation key sharing across users / farms | tee-attest, signatures | App Attest risk metric, device recall, per-user key policy, rate limits |
| SRS / verifying-key compromise | zk-location | ceremony, key custody, rotation, vk_id pinning |
| Witness/key extraction, backup restore | all | hardware keys, Secure Enclave/StrongBox, key rotation/revocation |

### 6.18 What the current design gets right (keep it)

- **Provider split with pure logic + injectable `*Source`** is the right shape
  for native radios and deterministic tests.
- **Fail-closed convention** (rejections → confidence 0.0; operational errors →
  `Err`) is clean and testable.
- **Confidence ceilings for self-asserted sensors** (0.2–0.45) are a sound
  instinct; the exceptions (GNSS 0.9, UWB 0.95 with token, WI-FI 0.85 with RTT)
  are the problem.
- **Refusal to let tee-attest pass the 0.5 threshold alone** and the explicit
  "verdict verified server-side" note are excellent.
- **ZK honesty caveat** is stated repeatedly and correctly.
- **Anti-spoof ordering** (structural → OS flags → spatial → quality → anomaly)
  gives observable failure reasons.

---

## 7. Prioritised action list

> Effort is relative (S ≈ days, M ≈ 1–2 weeks, L ≈ multi-week). P0 = required
> for the security claim to be true; P1 = needed for credible coverage / market
> fit; P2 = research / later.

### P0 — must fix before calling the payload a "proof"

| ID | Action | Why (evidence) | Effort |
| --- | --- | --- | --- |
| **P0-1** | **Server-authoritative verification.** Add `ChallengeStore` (issue/consume; bind id, nonce, audience, subject, action, policy hash; single-use; TTL) and a server-side policy evaluator. Do not trust client `result.decision`/confidence; reject degraded unless allowed; enforce `audience`; require server-chosen policy. | `verifier/src/lib.rs:61-128`; xPoint incident; NIST fraud-indicator framing; §6.2 | M |
| **P0-2** | **Hardware-bound key + attestation binding.** Sign with a hardware-backed key (Android Key Attestation/StrongBox, Secure Enclave-backed App Attest key) and bind attestation to `(challenge, evidence hash)` — App Attest `clientDataHash`, Play Integrity `requestHash`. Implement `kairotopos-verifier` modules to verify App Attest objects/receipts and Play Integrity tokens; pin `key_id`; use DeviceCheck risk metric. | Apple App Attest docs; Play Integrity docs; §6.1, §6.4 | L |
| **P0-3** | **Standards-based envelope/canonicalization.** Move to RFC 8785 JCS (or COSE_Sign1/CWT), with `alg/kid/aud/iss/iat/exp/jti`, domain separation, schema version, policy hash, cross-language test vectors. | RFC 8785/9052/8392; §6.3 | S–M |
| **P0-4** | **Recalibrate confidence + spoof signals.** Lower GNSS cap; treat `isMock` as a signal only; add raw-measurement consistency (pseudorange/Doppler/clock/C/N0) and optional OSNMA; replace 250 m/s "velocity anomaly" with trajectory plausibility; add structured `relay_detected`, `distance_bounded`, `attestation_verified`, `liveness`, `injection` fields; make server-evaluated flags distinct from client hints. | §3.1, §6.8, §6.13; GeoComply/LSPosed evidence | M |
| **P0-5** | **Make UWB honest or make it secure.** Rename app-level "secure session" → `ApplicationToken`; add `security_mode` (Static/Provisioned/P-STS); only high confidence for provisioned STS; use AndroidX UWB P-STS / FiRa 4.1; document Apple NI limits. Add a `DistanceBounded` evidence type / confidence rule. | `provider-uwb/src/lib.rs:67-76,143`; FiRa 4.1; 802.15.4z; §6.5 | M–L |
| **P0-6** | **NFC: implement real NTAG 424 DNA SDM (AES-CMAC) server-side**, verify UID/read counter/key number/PICCData; do not call HMAC-SHA256 "SUN"; document that SDM is tag authentication + tap freshness, not reader proximity. | `provider-nfc/src/lib.rs:520-542`; AN12196; §6.6 | M |
| **P0-7** | **Sync ZK design docs with code; wire the ZK verifier.** Update `docs/ZK-LOCATION.md` + `PROVIDERS.md`/`README.md` (Groth16, fixed-shape circuit, 0.45 cap, trusted-setup ceremony); make `PresencePayloadVerifier` depend on / call `ZkLocationVerifier` (proof over the challenge + polygon); add tests that forged/replayed proofs are rejected server-side. | `docs/ZK-LOCATION.md:76-81,269,293-296` vs `provider.rs:39-45`; §6.16 | S–M |
| **P0-8** | **Write the threat model down** — what Kairotopos can/cannot prove: untampered app+OS assumption, self-asserted vs hardware-rooted evidence, relay caveat, collusion caveat, "presence is a risk signal not an AAL factor". Add a `SECURITY-MODEL.md` and link it from README. | §1, §6.17; V-PEA §6.2; NIST 800-63B-4 | S |

### P1 — credible coverage and differentiation

| ID | Action | Why | Effort |
| --- | --- | --- | --- |
| **P1-1** | **Secure-ranging provider strategy.** Target Android 16 `RangingManager` (UWB, BLE CS, Wi-Fi NAN RTT), AndroidX UWB P-STS, legacy `WifiRttManager` only as fallback; Apple NearbyInteraction (UWB; BLE CS accessories iOS 27+); expose `security_mode` + distance bound. | §2.2, §2.4, §3.2 | L |
| **P1-2** | **BLE rework.** Add BLE 6.x Channel Sounding (PBR+RTT) when available; demote passive RSSI; bonded LE Secure Connections for GATT; remove Eddystone as a forward format; keep iBeacon parsing for compatibility. | Bluetooth SIG; Nordic; §6.9 | M |
| **P1-3** | **GNSS hardening provider.** OSNMA status flag pass-through; raw measurement consistency (Android `GnssMeasurement`/`GnssAntennaInfo`); multi-constellation; optional server trajectory model. Scope explicitly as Android-first. | §3.1, §6.8 | M–L |
| **P1-4** | **Network-based verification adapter (CAMARA DLV / GSMA Open Gateway).** Server-side `POST /verify` (yes/no/partial/unknown) as an independent corroborating factor; also integrate MNO location + IP intelligence server-side. | GSMA; Telefónica; §4 | M |
| **P1-5** | **Attestation breadth.** Play Integrity standard requests with requestHash; App Attest + risk metric; Huawei Safety Detect fallback; OEM-specific attestation where relevant; attestation revocation/rotation; EAT/EAR mapping. | §2.3, §6.14 | M–L |
| **P1-6** | **CV/PAD policy.** Adopt ISO/IEC 30107-3 testing vocabulary; require injection-attack detection; prefer platform biometrics; mark CV as local-match only; add `liveness`/`injection` signals. | §3.4, §6.11 | M |
| **P1-7** | **FFI completeness + uniffi upgrade.** Upgrade 0.28 → 0.32.x; add Swift/Kotlin `*Source` bridges for BLE, UWB, NFC, attestation, Wi-Fi, ultrasonic, biometric; publish the native capability matrix. | §5.5, §6.14 | L |
| **P1-8** | **Privacy pass.** Remove raw coordinates from signed payloads by default; make ZK-location proof-only; add privacy profile per policy; retention guidance; document what each provider reveals. | §6.15 | M |
| **P1-9** | **Evaluate H3-based ZK membership (ZKLP-style).** Prototype "private H3 cell + Merkle path to committed venue set" alongside point-in-polygon; benchmark prove time on a mid-range phone; compare constraints (ZKLP reports 0.26 s; our Groth16 circuit ~660 constraints). | ZKLP S&P 2025; Google patent; §3.5 | M |
| **P1-10** | **Test & assurance suite.** Property/fuzz: canonicalization cross-language vectors, nonce/replay, challenge consumption race, attestation binding tamper, NFC/QR replay, ZK forged/replayed proof, negative spoof cases; device-matrix for rooted/emulator; add test vectors for NTAG SDM. | §6.2, §6.17 | M |

### P2 — later / research

| ID | Action | Why |
| --- | --- | --- |
| **P2-1** | p2p-witness hardening: attested witness keys, independence checks, pairwise distance-bounded co-presence, collusion economics. | §3.6 |
| **P2-2** | Interop: COSE/CWT/EAT/EAR/V-PEA mapping; SD-JWT VC / OpenID4VP / W3C VC for portable presence credentials; publish a test-vector suite. | §2.1 |
| **P2-3** | UWB advances: 802.15.4ab NB-MMS, DL-TDoA, Wi-Fi PD, Aliro/CCC wallet interoperability. | §2.2 |
| **P2-4** | Position "presence" as a fraud/step-up signal in NIST 800-63B-4 / eIDAS terms; write the compliance mapping. | §1, §2.1 |
| **P2-5** | Explore novel physical anchors (lunar parallax, OSNMA-grade signal auth, TEE-bound location per V-PEA) — research only; not production. | §3.2, §3.5 |
| **P2-6** | Telemetry / threat-intel loop: server-side spoof/anomaly signals, rate limits, device recall, shared denylists; learn from GeoComply's "new variant every 18 h". | §4 |

---

## 8. Open questions for the team (need a decision)

1. **Threat model:** opportunistic spoofing only, or a determined attacker with
   root/relay/emulator? The answer decides whether P0-2/P0-5 are required or
   "nice to have".
2. **Who is the verifier?** Self-hosted backend only, or third-party/offline
   verifiers (Octet-style)? Offline pushes us to hardware attestation + COSE/
   CWT; self-hosted still needs stateful challenges.
3. **Platform priority:** Android-first (Play Integrity, raw GNSS, RangingManager)
   vs iOS parity (no Wi-Fi RTT, limited UWB)? The provider matrix cannot be
   symmetric.
4. **Privacy posture:** is "coordinates never leave the device" a product
   promise? If yes, ZK-location + hardware attestation must be P0; if no,
   treat privacy as policy configuration.
5. **Chain-of-custody for keys:** who runs the Groth16 ceremony, who stores
   NTAG 424 DNA keys, who rotates attestation keys? This is operational
   security, not code.
6. **Do we claim relay resistance?** If yes, no provider may claim proximity
   without a distance bound. If no, say so explicitly in `SECURITY.md`.

---

## 9. Primary source index (quick links)

**Standards & official docs**
- [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html) ·
  [W3C WebAuthn L3](https://www.w3.org/TR/webauthn-3/) ·
  [FIDO on WebAuthn L3 Rec](https://fidoalliance.org/webauthn-level-3-is-now-a-w3c-recommendation/) ·
  [DBSC (W3C TR)](https://www.w3.org/TR/dbsc/) ·
  [ISO/IEC 29115](https://www.iso.org/standard/89526.html) ·
  [ISO/IEC 30181:2024](https://webstore.iec.ch/en/publication/73207) ·
  [ISO/IEC 18013-5 (2nd ed. DIS)](https://www.iso.org/cms/live/live/fr/sites/isoorg/contents/data/standard/09/10/91081.html) ·
  [ISO/IEC 30107-3](https://webstore.ansi.org/standards/csa/csaisoiec301072024) ·
  [RFC 9334 RATS](https://www.rfc-editor.org/rfc/rfc9334) ·
  [RFC 9711 EAT](https://www.rfc-editor.org/info/rfc9711/) ·
  [EAR draft](https://datatracker.ietf.org/doc/html/draft-ietf-rats-ear-02) ·
  [V-PEA draft](https://datatracker.ietf.org/doc/draft-ietf-rats-verifiable-proof-of-environment/) ·
  [RFC 8785 JCS](https://www.rfc-editor.org/rfc/rfc8785) ·
  [RFC 9052 COSE](https://www.rfc-editor.org/rfc/rfc9052) ·
  [RFC 8392 CWT](https://www.rfc-editor.org/rfc/rfc8392)
- [Apple App Attest — establishing integrity](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity) ·
  [App Attest — fraud risk](https://developer.apple.com/documentation/devicecheck/assessing-fraud-risk) ·
  [isSupported](https://developer.apple.com/documentation/devicecheck/dcappattestservice/issupported) ·
  [CLLocationSourceInformation](https://developer.apple.com/documentation/corelocation/cllocationsourceinformation) ·
  [Apple forum: simulated flag vs third-party spoofer](https://developer.apple.com/forums/thread/803179) ·
  [NearbyInteraction](https://developer.apple.com/documentation/nearbyinteraction) ·
  [NINearbyAccessoryConfiguration](https://developer.apple.com/documentation/nearbyinteraction/ninearbyaccessoryconfiguration) ·
  [ARGeoTrackingConfiguration](https://developer.apple.com/documentation/ARKit/ARGeoTrackingConfiguration)
- [Play Integrity overview](https://developer.android.com/google/play/integrity/overview) ·
  [verdicts](https://developer.android.com/google/play/integrity/verdicts) ·
  [May 2025 changes](https://developer.android.com/google/play/integrity/improvements) ·
  [Android Location.isMock](https://developer.android.com/reference/android/location/Location#isMock()) ·
  [GnssMeasurement](https://developer.android.com/reference/android/location/GnssMeasurement) ·
  [GnssAntennaInfo](https://developer.android.com/reference/android/location/GnssAntennaInfo) ·
  [RangingManager](https://developer.android.com/reference/android/ranging/RangingManager) ·
  [Ranging guide](https://developer.android.com/develop/connectivity/ranging) ·
  [Wi-Fi RTT](https://developer.android.com/develop/connectivity/wifi/wifi-rtt) ·
  [Wi-Fi permissions](https://developer.android.com/develop/connectivity/wifi/wifi-permissions) ·
  [UWB guide](https://developer.android.com/develop/connectivity/uwb) ·
  [AndroidX UWB RangingParameters](https://developer.android.com/reference/kotlin/androidx/core/uwb/RangingParameters)
- [Huawei Safety Detect](https://developer.huawei.com/consumer/en/hms/huawei-safetydetectkit/)

**Ranging, radio & GNSS**
- [IEEE 802.15.4z secure ranging](https://ieeexplore.ieee.org/document/10646848) ·
  [802.15.4ab D04](https://ieeexplore.ieee.org/document/11387001) ·
  [FiRa Core 4.1](https://www.firaconsortium.org/news/press-releases/2026/10/fira-consortium-launches-core-4-1-specifications-and-enhanced) ·
  [CCC Digital Key whitepaper](https://carconnectivity.org/wp-content/uploads/2022/11/CCC_Digital_Key_Whitepaper_Approved.pdf) ·
  [Aliro 1.0](https://csa-iot.org/newsroom/introducing-aliro-1-0-a-unified-standard-to-transform-the-access-control-ecosystem/) ·
  [Bluetooth Channel Sounding](https://www.bluetooth.com/learn-about-bluetooth/feature-enhancements/channel-sounding/) ·
  [Bluetooth 6.x overview (Ezurio)](https://www.ezurio.com/resources/blog/bluetooth-core-6-0-and-onward-what-changes-in-the-bluetooth-specification-really-mean-for-developers) ·
  [Wi-Fi Alliance Proximity Detection (2025)](https://www.wi-fi.org/system/files/Proximity_Detection_Highlights_202502.pdf) ·
  [NXP AN12196 (NTAG 424 DNA SDM)](https://www.nxp.com.cn/docs/en/application-note/AN12196.pdf) ·
  [Eddystone discontinued (Nordic)](https://devzone.nordicsemi.com/f/nordic-q-a/121680/eddystone-unlock-lock-characteristics-testing/536638) ·
  [Galileo OSNMA (Navipedia)](https://gssc.esa.int/navipedia/index.php?title=Galileo_Open_Service_Navigation_Message_Authentication) ·
  [OSNMA Q4 2025 report](https://www.gsc-europa.eu/sites/default/files/sites/all/files/Galileo-OSNMA-Quarterly-Performance_Report-Q4-2025.pdf) ·
  [GPS Chimera (DTIC)](https://apps.dtic.mil/sti/pdfs/AD1169384.pdf) ·
  [GPS-SDR-SIM](https://github.com/osqzss/gps-sdr-sim)

**Papers**
- [Psiaki & Humphreys, civilian GNSS spoofing](https://onlinelibrary.wiley.com/doi/abs/10.1002/9781119458449.ch25) ·
  [Crowd-GPS-Sec](https://ieeexplore.ieee.org/document/8418651) ·
  [PADS (IEEE IoT J 2025)](https://ieeexplore.ieee.org/abstract/document/11045003) ·
  [Brands & Chaum 1993](https://link.springer.com/chapter/10.1007/3-540-48285-7_30) ·
  [Hancke & Kuhn 2005](https://ieeexplore.ieee.org/document/1607560) ·
  [Sastry et al. 2003](https://dl.acm.org/doi/10.1145/941311.941313) ·
  [Capkun & Hubaux 2006](https://ieeexplore.ieee.org/document/1589104) ·
  [Francillon et al. 2011](https://www.research-collection.ethz.ch/bitstream/handle/20.500.11850/42365/eth-4572-01.pdf) ·
  [Schepers et al., Wi-Fi FTM, WiSec 2021](https://dl.acm.org/doi/10.1145/3448300.3467828) ·
  [Secure Wi-Fi Ranging Today (2026)](https://arxiv.org/abs/2603.18687) ·
  [Secure indoor ranging survey (2026)](https://ieeexplore.ieee.org/document/11488266) ·
  [Bluetooth CS performance & security (2026)](https://ieeexplore.ieee.org/document/11599570) ·
  [NFC/3DES/AES attack ePrint 2026/100](https://eprint.iacr.org/2026/100) ·
  [ZKLP, IEEE S&P 2025](https://discovery.ucl.ac.uk/id/eprint/10211442/) ·
  [ZKLP summary (TUM)](https://www.eurekalert.org/news-releases/1084016) ·
  [Google patent US20260005865A1](https://patents.google.com/patent/US20260005865A1) ·
  [Lunar-parallax proof of location (IACR, Nov 2026)](https://iacr.org/news/item/30677) ·
  [Zafari et al. 2019](https://doi.org/10.1109/COMST.2019.2911558) ·
  [Face anti-spoofing survey 2026](https://www.sciencedirect.com/science/article/abs/pii/S1047320326002476) ·
  [NIST IFPC injection-attack talk](https://pages.nist.gov/ifpc/2025/presentations/09.pdf)

**Competitors & market**
- [GeoComply spoofing blog](https://www.geocomply.com/blog/compliance-readiness-playbook-why-your-geolocation-signal-is-the-foundation-under-every-compliance-control/) ·
  [Octet vendor comparison](https://octetproof.com/location-verification-vendors/) ·
  [Octet](https://octetproof.com/) ·
  [Securities memo on Octet (Apr 2026)](https://www.sec.gov/file/ctf-memo-octet-variant-fund-arktouros-pllc-042126) ·
  [Shinobi: xPoint verdict not enforced](https://shinobi.security/resources/blogs/betting-on-compliance-controls) ·
  [Radar SDK docs](https://docs.radar.com/sdk/android.md) ·
  [Locance](https://www.locance.com/) ·
  [Incognia](https://www.incognia.com/) ·
  [GSMA Open Gateway — Device Location Verification](https://open-gateway.gsma.com/docs/device-location-verification) ·
  [Telefónica Device Location](https://developers.opengateway.telefonica.com/v0/docs/devicelocation) ·
  [setsig SDK](https://pypi.org/project/setsig-sdk/1.0.0/) ·
  [IndoorAtlas](https://support.indooratlas.com/support/solutions/folders/36000171611) ·
  [POAP](https://help.poap.xyz/hc/en-us/articles/9494654007437-What-is-POAP) ·
  [FOAM whitepaper](https://foam.space/publicAssets/FOAM_Whitepaper_May2018.pdf) ·
  [XYO](https://xyo.network/fr/blog/proof-of-location-fr)

**Rust crates**
- [halo2_proofs](https://crates.io/crates/halo2_proofs) ·
  [ark-groth16](https://crates.io/crates/ark-groth16) ·
  [ark-plonk (not found)](https://crates.io/crates/ark-plonk) ·
  [heliaxdev/ark-plonk](https://github.com/heliaxdev/ark-plonk) ·
  [sp1-sdk](https://crates.io/crates/sp1-sdk) ·
  [risc0-zkvm](https://crates.io/crates/risc0-zkvm) ·
  [Plonky3](https://github.com/Plonky3/Plonky3) ·
  [serde_jcs](https://crates.io/crates/serde_jcs) ·
  [coset](https://crates.io/crates/coset) ·
  [earcutr](https://crates.io/crates/earcutr) ·
  [h3o](https://docs.rs/h3o) ·
  [btleplug](https://crates.io/crates/btleplug) ·
  [dw3000-ng](https://github.com/ProfFan/dw3000-ng) ·
  [pica](https://crates.io/crates/pica) ·
  [cpal](https://crates.io/crates/cpal) ·
  [rustfft](https://crates.io/crates/rustfft) ·
  [ggwave](https://crates.io/crates/ggwave) ·
  [tract](https://github.com/sonos/tract) ·
  [ort](https://crates.io/crates/ort) ·
  [face_verification_core](https://crates.io/crates/face_verification_core) ·
  [nmea](https://crates.io/crates/nmea) ·
  [gnss-rs](https://crates.io/crates/gnss-rs) ·
  [rtcm-rs](https://crates.io/crates/rtcm-rs) ·
  [uniffi](https://crates.io/crates/uniffi)

**Kairotopos internal references**
- [`crates/verifier/src/lib.rs`](../crates/verifier/src/lib.rs) ·
  [`crates/core/src/types.rs`](../crates/core/src/types.rs) ·
  [`crates/provider-gnss/src/lib.rs`](../crates/provider-gnss/src/lib.rs) ·
  [`crates/provider-uwb/src/lib.rs`](../crates/provider-uwb/src/lib.rs) ·
  [`crates/provider-nfc/src/lib.rs`](../crates/provider-nfc/src/lib.rs) ·
  [`crates/provider-wifi/src/lib.rs`](../crates/provider-wifi/src/lib.rs) ·
  [`crates/provider-tee-attest/src/lib.rs`](../crates/provider-tee-attest/src/lib.rs) ·
  [`crates/provider-zk-location/src/provider.rs`](../crates/provider-zk-location/src/provider.rs) ·
  [`docs/ZK-LOCATION.md`](./ZK-LOCATION.md) ·
  [`docs/PROVIDERS.md`](./PROVIDERS.md)
