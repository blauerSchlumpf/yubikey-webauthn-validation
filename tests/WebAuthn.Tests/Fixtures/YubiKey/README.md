# Real YubiKey fixtures

Every `*.json` file here holds one registration and one sign-in of a real hardware key, recorded with the
capture page of `src/YubiKeyServer` (Development only). `YubiKeyFixtureTests` replays each file against the real
Yubico FIDO roots in `attestation/`.

Record one:

1. `dotnet run --project src/YubiKeyServer`
2. Open https://localhost:5001/capture.html, pick an algorithm, click "Start capture", and touch the key twice.
   When the browser asks whether the site may see your security key's make and model, allow it.
3. The file is saved here. Run `dotnet test`.

A fixture contains the credential's public key and ID (random and bound to the RP ID `localhost`), the
attestation certificate, and a random user handle. YubiKey attestation certificates are batch certificates,
not per-device certificates.
