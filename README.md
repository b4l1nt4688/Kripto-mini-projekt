# 🔐 PassKey Auth – Jelszó nélküli, adathalászat-ellenálló hitelesítési rendszer

**Kurzus:** Haladó kriptográfia és számítógépbiztonság (2026)  
**Szabványok:** W3C WebAuthn Level 3, FIDO2, NIST SP 800-63B-4  
**Technológiák:** Python 3, Flask, `webauthn` könyvtár, Vanilla JavaScript (Web Authentication API)

---

## 1. A projekt célja

A hagyományos jelszóalapú hitelesítési rendszerek számos kritikus biztonsági kockázatot hordoznak: a felhasználók gyenge, alacsony entrópiájú jelszavakat választanak, ugyanazt a jelszót több szolgáltatásnál is újrahasználják, a szerver oldalon tárolt jelszó-hash-ek adatbázis-szivárgás esetén offline brute-force támadásokkal feltörhetők, valamint a jelszavak könnyen megszerezhetők adathalász (*phishing*) támadásokkal.

A projekt célja egy olyan **modern, jelszó nélküli hitelesítési prototípus** fejlesztése, amely nyilvános kulcsú kriptográfiára, digitális aláírásokra és egyszer használatos kihívás–válasz (*challenge-response*) mechanizmusra épül. A rendszer lehetővé teszi, hogy a felhasználók jelszó megadása nélkül – az eszközük beépített biometrikus azonosítójával (ujjlenyomat, arcfelismerés) vagy eszköz-PIN-nel – biztonságosan jelentkezzenek be.

---

## 2. Kriptográfiai alapok és biztonsági tulajdonságok

A rendszer működése a következő kriptográfiai primitívekre és biztonsági garanciákra épül:

* **Aszimmetrikus kulcspár-generálás (ECDSA P-256 / ES256):** Regisztrációkor a felhasználó hitelesítő eszköze (*Authenticator*) létrehoz egy egyedi nyilvános–titkos kulcspárt. A titkos kulcs sosem hagyja el az eszköz biztonsági modulját, míg a szerver kizárólag a COSE formátumú nyilvános kulcsot tárolja.
* **Kriptográfiailag biztonságos véletlenszám-generátor (CSPRNG):** Minden regisztrációs és belépési folyamat elején a szerver a `secrets.token_bytes(32)` segítségével egy $256\text{ bit}$ hosszúságú, magas entrópiájú egyszer használatos kihívást (*challenge*) állít elő.
* **Kriptográfiai hash függvények (`SHA-256`):** A WebAuthn protokoll `SHA-256` hash értéket képez a Relying Party azonosítóból (`rpId`) és a kliens adataiból (`clientDataJSON`), biztosítva az üzenetek sértetlenségét.
* **Eredethez kötött hitelesítés (*Origin-binding*):** A böngésző a digitális aláírásba kriptográfiailag beleégeti a pontos webcímet (`ORIGIN`). Ennek köszönhetően egy adathalász weboldalon elfogott vagy kezdeményezett hitelesítési kérés a valódi szerveren érvénytelen lesz.
* **Visszajátszásos támadások (*Replay Attacks*) elleni védelem:** Mivel a kihívás egyszer használatos és a szerver a hitelesítés után azonnal érvényteleníti (valamint ellenőrzi az aláírás-számláló – `sign_count` – növekedését), egy lehallgatott hálózati csomag újraküldése sikertelen marad.
* **Adatlopás elleni védelem:** A szerver adatbázisa nem tartalmaz sem jelszavakat, sem jelszó-hash-eket. Adatbázis-szivárgás esetén a támadó kizárólag nyilvános kulcsokhoz fér hozzá, amelyekkel nem tud hitelesítési aláírást előállítani.

---

## 3. Rendszerarchitektúra és moduláris felépítés

Az alkalmazás tiszta felelősségi körökre bontott (*separation of concerns*) architektúrát követ:

```text
passkey_app/
├── app.py                      # Alkalmazás belépési pont (App Factory + Flask Blueprintek)
├── config.py                   # Központi konfiguráció (RP_ID, ORIGIN, challenge méret)
├── requirements.txt            # Python függőségek (Flask, webauthn)
├── storage/
│   ├── __init__.py
│   └── user_store.py           # Szerver oldali adattárolás (User Handle, nyilvános kulcsok, sign_count)
├── crypto_engine/
│   ├── __init__.py
│   ├── challenge_generator.py  # 256-bit CSPRNG kihívás generálás (secrets) és Shannon-entrópia mérés
│   └── webauthn_service.py     # WebAuthn Level 3 regisztráció, aláírás-ellenőrzés és validáció
├── routes/
│   ├── __init__.py
│   ├── views.py                # Webes felület kiszolgálása
│   ├── auth_routes.py          # Regisztrációs és belépési REST API végpontok
│   └── attack_routes.py        # Phishing, Replay és adatbázis-szivárgás szimulációs végpontok
├── static/
│   ├── css/
│   │   └── crypto_theme.css    # Sötét, kiberbiztonsági témájú felhasználói felület stíluslapja
│   └── js/
│       ├── navigation.js       # Oldalsávos menürendszer és élő kriptográfiai naplózás
│       ├── webauthn_client.js  # Böngésző WebAuthn API hívások (ArrayBuffer <-> Base64URL)
│       └── security_tests.js   # Támadásszimulációk és nyilvános kulcstár lekérdezés
└── templates/
    └── index.html              # 4 menüpontos vezérlőpult élő telemetria terminállal
```

---

## 4. A hitelesítési folyamat működése

### 4.1. Regisztráció (`/api/auth/register/*`)
1. A kliens elküldi a választott felhasználónevet a szervernek.
2. A szerver generál egy egyedi felhasználói azonosítót (`user_handle`) és egy $256\text{ bites}$ véletlen kihívást (`challenge`), valamint kiszámítja annak Shannon-entrópiáját:
   $$H(X) = -\sum_{i} P(x_i) \log_2 P(x_i)$$
3. A böngésző meghívja a `navigator.credentials.create()` függvényt. Az eszköz helyben létrehozza a kulcspárt, majd visszaküldi a nyilvános kulcsot és az *Attestation* objektumot.
4. A szerver ellenőrzi a kihívást, az eredetet (`ORIGIN`), a domain `SHA-256` hash értékét (`RP_ID`), majd eltárolja a nyilvános kulcsot és a **WebAuthn Level 3** metaadatokat (`device_type`, `backed_up` flagek, `AAGUID`).

### 4.2. Jelszó nélküli bejelentkezés (`/api/auth/login/*`)
1. A szerver új, egyszer használatos $256\text{ bites}$ kihívást küld a kliensnek.
2. A böngésző a `navigator.credentials.get()` híváson keresztül felkéri az eszközt a kihívás és a hitelesítési adatok (`authenticatorData` + `SHA-256(clientDataJSON)`) digitális aláírására a titkos kulccsal.
3. A szerver a tárolt nyilvános kulccsal ellenőrzi az aláírást, validálja az aláírás-számláló (`sign_count`) növekedését, majd hitelesíti a felhasználót.

---

## 5. Telepítés és futtatás Visual Studio Code-ban

### Előfeltételek
* Python 3.10 vagy újabb verzió
* Modern webböngésző (Google Chrome, Microsoft Edge, Firefox vagy Safari)

### Lépések
1. Nyisd meg a projekt mappáját **Visual Studio Code**-ban.
2. Nyiss egy új terminált (`Ctrl + ö` vagy `Terminal -> New Terminal`), és hozz létre egy virtuális környezetet:
   ```bash
   python -m venv venv
   ```
3. Aktiváld a virtuális környezetet:
   * **Windows:** `venv\Scripts\activate`
   * **Linux / macOS:** `source venv/bin/activate`
4. Telepítsd a szükséges csomagokat:
   ```bash
   pip install -r requirements.txt
   ```
5. Indítsd el a szervert:
   ```bash
   python app.py
   ```
6. Nyisd meg a böngészőben a **`http://localhost:5000`** címet. *(Fontos: a WebAuthn szabvány biztonsági okokból megköveteli a `localhost` domain használatát a `127.0.0.1` IP-cím helyett.)*

---

## 6. Tesztelési forgatókönyvek (Laboratóriumi bemutatóhoz)

> **Tipp hardveres biometria nélküli gépekhez:** Ha a tesztgépen nincs ujjlenyomat-olvasó vagy Windows Hello PIN, nyisd meg a Chrome/Edge fejlesztői eszköztárat (**F12**), válaszd a **`⋮` (More tools) → `WebAuthn`** menüpontot, pipáld be az *Enable virtual authenticator environment* opciót, és adj hozzá egy `ctap2` / `internal` virtuális hitelesítőt.

1. **PassKey Regisztráció (1. menüpont):** Adj meg egy felhasználónevet, és hozd létre a kulcspárt. Figyeld meg az alsó terminálban a kihívás entrópiáját, a nyilvános kulcs hexadecimális előnézetét és a WebAuthn Level 3 flageket.
2. **Jelszó nélküli belépés (2. menüpont):** Jelentkezz be a regisztrált felhasználóval (vagy hagyd üresen a mezőt *Discoverable Credential* módhoz). Ellenőrizd az aláírás-számláló (`sign_count`) növekedését.
3. **Támadások szimulációja (3. menüpont):**
   * **Adathalász (Phishing) támadás:** Szimulálja, mi történik, ha egy támadó a `https://hamis-bejelentkezes.com` domainről próbálja felhasználni a hitelesítési választ. A rendszer blokkolja a kérést az `Origin` eltérése miatt.
   * **Visszajátszásos (Replay) támadás:** Újra elküldi az előző sikeres belépés hálózati csomagját egy új szerver-kihívással szemben. A rendszer elutasítja a már felhasznált kihívás miatt.
4. **Szerver Nyilvános Kulcstár (4. menüpont):** Megjeleníti a szerver memóriájában tárolt összes adatot, igazolva, hogy egyetlen jelszó vagy érzékeny titok sem található a szerveren.

---

## 7. Felhasznált szakirodalom és szabványok

1. **W3C (2026):** *Web Authentication: An API for accessing Public Key Credentials – Level 3.* W3C Recommendation, 2026. augusztus 25. ([https://www.w3.org/TR/2026/REC-webauthn-3-20260825/](https://www.w3.org/TR/2026/REC-webauthn-3-20260825/))
2. **Temoshok, D. et al. (2025):** *Digital Identity Guidelines: Authentication and Authenticator Management (NIST SP 800-63B-4).* National Institute of Standards and Technology. ([https://doi.org/10.6028/NIST.SP.800-63B-4](https://doi.org/10.6028/NIST.SP.800-63B-4))
3. **FIDO Alliance (2026):** *WebAuthn Level 3 Is Now a W3C Recommendation.* ([https://fidoalliance.org/webauthn-level-3-is-now-a-w3c-recommendation/](https://fidoalliance.org/webauthn-level-3-is-now-a-w3c-recommendation/))