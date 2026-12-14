// Gemeinsame Hilfsfunktionen: JSON-POST und lesbare WebAuthn-Fehler.
export async function post(url, body) {
    const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'same-origin',
        body: JSON.stringify(body),
    });
    const json = await res.json().catch(() => ({ error: 'HTTP ' + res.status }));
    if (!res.ok) throw new Error(json.error || ('HTTP ' + res.status));
    return json;
}

export function requireWebAuthnJson() {
    if (!window.PublicKeyCredential || !PublicKeyCredential.parseCreationOptionsFromJSON)
        throw new Error('Dieser Browser unterstützt die WebAuthn-JSON-API nicht. Bitte einen aktuellen Chrome, Edge, Firefox oder Safari verwenden.');
}

export async function create(options) {
    const credential = await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options) });
    return credential.toJSON();
}

export async function get(options) {
    const credential = await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options) });
    return credential.toJSON();
}

export function describeError(err) {
    return (err.name && err.name !== 'Error' ? err.name + ': ' : '') + err.message;
}
