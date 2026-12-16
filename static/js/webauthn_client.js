function bufferDecode(value) {
    const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
    const pad = base64.length % 4;
    const padded = pad ? base64 + "=".repeat(4 - pad) : base64;
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes.buffer;
}

function bufferEncode(value) {
    const bytes = new Uint8Array(value);
    let binary = "";
    for (let i = 0; i < bytes.byteLength; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

async function handleRegister() {
    const username = document.getElementById("reg-username").value;

    try {
        const res = await fetch("/api/auth/register/begin", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ username })
        });
        const options = await res.json();
        if (options.error) return writeTerminal("Regisztrációs hiba", options.error, true);

        writeTerminal("1. lépés: 256-bit CSPRNG Challenge fogadva", {
            rp: options.rp,
            challenge: options.challenge
        });

        options.challenge = bufferDecode(options.challenge);
        options.user.id = bufferDecode(options.user.id);
        if (options.excludeCredentials) {
            options.excludeCredentials = options.excludeCredentials.map(c => ({ ...c, id: bufferDecode(c.id) }));
        }

        const credential = await navigator.credentials.create({ publicKey: options });

        const payload = {
            id: credential.id,
            rawId: bufferEncode(credential.rawId),
            type: credential.type,
            response: {
                attestationObject: bufferEncode(credential.response.attestationObject),
                clientDataJSON: bufferEncode(credential.response.clientDataJSON)
            }
        };

        const verifyRes = await fetch("/api/auth/register/complete", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload)
        });
        const result = await verifyRes.json();
        writeTerminal("2. lépés: Nyilvános kulcs mentve (Titkos kulcs az eszközön maradt)", result, !!result.error);
    } catch (err) {
        writeTerminal("WebAuthn Kliens Hiba", err.message, true);
    }
}

async function handleLogin() {
    const username = document.getElementById("login-username").value;

    try {
        const res = await fetch("/api/auth/login/begin", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ username })
        });
        const options = await res.json();
        if (options.error) return writeTerminal("Belépési hiba", options.error, true);

        writeTerminal("1. lépés: Egyszer használatos Challenge fogadva", { challenge: options.challenge });

        options.challenge = bufferDecode(options.challenge);
        if (options.allowCredentials) {
            options.allowCredentials = options.allowCredentials.map(c => ({ ...c, id: bufferDecode(c.id) }));
        }

        const assertion = await navigator.credentials.get({ publicKey: options });

        const payload = {
            id: assertion.id,
            rawId: bufferEncode(assertion.rawId),
            type: assertion.type,
            response: {
                authenticatorData: bufferEncode(assertion.response.authenticatorData),
                clientDataJSON: bufferEncode(assertion.response.clientDataJSON),
                signature: bufferEncode(assertion.response.signature),
                userHandle: assertion.response.userHandle ? bufferEncode(assertion.response.userHandle) : null
            }
        };

        const verifyRes = await fetch("/api/auth/login/complete", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload)
        });
        const result = await verifyRes.json();
        writeTerminal("2. lépés: Digitális aláírás hitelesítve", result, !!result.error);
    } catch (err) {
        writeTerminal("WebAuthn Hitelesítési Hiba", err.message, true);
    }
}