# Webserver-seitige Validierung von YubiKeys

ECC-basierte Authentifizierung mit WebAuthn/FIDO2.

Ein Webserver prüft Registrierung und Anmeldung mit einem YubiKey **vollständig selbst**, ohne FIDO-Bibliothek:
Challenge, Origin, RP-ID, Flags, Signatur, Signaturzähler und bei der Registrierung die Attestation-Zertifikatskette
bis zu den Root-Zertifikaten von Yubico. Ausschließlich mit elliptischen Kurven (ECDSA P-256 und Ed25519).

```
src/WebAuthn                WebAuthn-/FIDO2-Prüfung als Bibliothek (nur .NET-BCL + System.Formats.Cbor)
src/YubiKeyServer           Webserver: Schlüssel registrieren, anmelden, echte YubiKey-Antworten aufnehmen
attestation/                Yubico FIDO-Root- und Zwischenzertifikate (Vertrauensanker)
tests/WebAuthn.Tests        Tests der Bibliothek, Software-Authenticator, aufgezeichnete YubiKey-Antworten
tests/YubiKeyServer.Tests   Tests des Webservers
```

## Starten

```powershell
dotnet dev-certs https --trust            # einmalig
dotnet run --project src/YubiKeyServer    # https://localhost:5001
dotnet test
```

Auf https://localhost:5001 einen Benutzernamen eingeben, **Schlüssel registrieren** und danach **Anmelden**.
Fragt der Browser, ob die Seite Hersteller und Modell des Sicherheitsschlüssels sehen darf, muss das erlaubt werden,
sonst fehlt die Attestation und der Server lehnt den Schlüssel ab. Benutzer und Schlüssel liegen nur im Speicher.

## Grundlagen

- **FIDO2**: offener Standard der FIDO Alliance für Anmeldung ohne Passwort. Besteht aus WebAuthn und CTAP,
  dem Protokoll zwischen Browser und Sicherheitsschlüssel (USB, NFC).
- **WebAuthn**: Browser-Schnittstelle des W3C, über die eine Webseite einen Schlüssel registriert oder eine
  Challenge signieren lässt. Der Browser fügt die Origin hinzu, deshalb gilt eine Signatur nur für die echte Seite.
- **ECC**: Kryptografie auf elliptischen Kurven. Ein 256-Bit-Schlüssel ist etwa so sicher wie 3072-Bit-RSA,
  bei kürzeren Signaturen. Verwendet werden ECDSA mit P-256 (`ES256`) und Ed25519 (`EdDSA`).

## Was der Server prüft (`src/WebAuthn`)

- Registrierung und Anmeldung nach WebAuthn Level 3 §7.1 / §7.2: Challenge (einmalig, mit Ablaufzeit), Origin,
  RP-ID-Hash, User Presence / User Verification, Backup-Flags, Signaturzähler (Klon-Erkennung)
- COSE-Schlüssel ES256/384/512, EdDSA (Ed25519), RS256/384/512, PS256. Welche erlaubt sind, legt die Richtlinie fest
- **Ed25519** ist selbst implementiert (`Ed25519.cs`, RFC 8032 §5.1.7), weil .NET keine Ed25519-API hat:
  cofaktorisierte Prüfung, kanonisches S (keine Signatur-Verformbarkeit), Ablehnung nicht-kanonischer und
  schwacher Schlüssel (kleine Ordnung)
- **Algorithmus-Richtlinie**: nur die erlaubten Algorithmen werden angeboten und akzeptiert, auch bei der Anmeldung
- **Attestation** in den Formaten `none`, `packed` (full und self) und `fido-u2f`: Zertifikatsanforderungen,
  AAGUID-Erweiterung, Kettenaufbau zu den konfigurierten Roots, optional nur bestimmte Modelle (AAGUID-Allowlist)

Die Bibliothek hängt nicht von ASP.NET Core ab und speichert nichts selbst; der Webserver ist nur ein Beispiel
für ihre Verwendung.

## Konfiguration (`src/YubiKeyServer/appsettings.json`)

```json
"WebAuthn": {
  "RpId": "",
  "Origins": [],
  "Algorithms": [],
  "UserVerification": "preferred",
  "RequireTrustedAttestation": true,
  "TrustAnchorFiles": [ "Attestation/yubico-fido-roots.pem" ],
  "IntermediateFiles": [ "Attestation/yubico-fido-intermediates.pem" ],
  "AllowedAaguids": []
}
```

- `Algorithms` leer bedeutet `ES256, EdDSA`. Immer `ES256` mit anbieten: Nicht jeder Browser reicht Ed25519 an den
  Schlüssel weiter (unter Windows 11 wurde eine reine EdDSA-Anfrage in einem Browser mit „no supported algorithms“
  abgebrochen, in einem anderen funktionierte sie).
- `RpId` und `Origins` leer bedeutet: Host und Origin der Anfrage. Das ist nur für `localhost` gedacht;
  im Betrieb müssen beide fest eingetragen werden.
- `AllowedAaguids`: nur diese YubiKey-Modelle zulassen (AAGUIDs stehen in der Yubico-Dokumentation und im FIDO
  Metadata Service).

Die Zertifikate in `attestation/` stammen von <https://developers.yubico.com/PKI/>. Die Datei dort ist
OpenPGP-signiert; vor dem produktiven Einsatz die Signatur prüfen.

## Tests mit einem echten YubiKey

Im Development-Modus nimmt https://localhost:5001/capture.html eine echte Registrierung und Anmeldung auf und
speichert sie in `tests/WebAuthn.Tests/Fixtures/YubiKey/`. `YubiKeyFixtureTests` spielt jede Aufnahme gegen die
echten Yubico-Roots ab, auch mit Angriffen (andere Origin, wiederverwendete Challenge, verändertes Signaturbit,
fremde Root, anderes Modell). Enthalten sind Aufnahmen eines YubiKey 5C NFC (Firmware 5.4.3) für ES256 und EdDSA.
Beide zeigen: Auch für Ed25519-Schlüssel signiert der YubiKey die Attestation mit seinem ECDSA-Schlüssel, und die
Kette führt zur Yubico U2F Root CA.

## Offene Punkte

- FIDO Metadata Service (MDS3) statt fest eingetragener Roots, inklusive Sperrstatus von Modellen
- Bewertung von EUCLEAK (Seitenkanal in YubiKey-5-Firmware unter 5.7)
- Gemeinsamer Speicher für Ceremony-Zustände und Benutzer, wenn mehrere Serverinstanzen laufen

## Quellen

- W3C: Web Authentication Level 3
- IETF RFC 8032: Edwards-Curve Digital Signature Algorithm (EdDSA)
- FIDO Alliance: Client to Authenticator Protocol (CTAP) 2.1
- Yubico: <https://developers.yubico.com/PKI/>
- NinjaLab (2024): EUCLEAK
