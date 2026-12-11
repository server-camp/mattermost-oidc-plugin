const VERIFIER_KEY = 'mattermost_oidc_desktop_verifier';
const PENDING_LOGIN_TTL_MS = 15 * 60 * 1000; // OAuth state lives 10 min, the desktop handoff code 120 s only

const readVerifier = (env = window) => {
    const raw = env.localStorage.getItem(VERIFIER_KEY);
    if (!raw) return null;

    let pending;
    try {
        pending = JSON.parse(raw);
    } catch {
        pending = null;
    }

    if (!pending || typeof pending.verifier !== 'string' || !Number.isFinite(pending.expiresAt) || pending.expiresAt <= Date.now()) {
        env.localStorage.removeItem(VERIFIER_KEY);
        return null;
    }
    return pending.verifier;
};

const saveVerifier = (verifier, env = window) => {
    // localStorage is shared by all tabs of this server in the Desktop app (same Electron session), so a deep link opened in a new tab still finds it
    // (see https://github.com/server-camp/mattermost-oidc-plugin/issues/57).
    // The verifier only helps together with the single-use, 120 s desktop code.
    env.localStorage.setItem(VERIFIER_KEY, JSON.stringify({
        verifier,
        expiresAt: Date.now() + PENDING_LOGIN_TTL_MS,
    }));
};

const clearVerifier = (verifier, env = window) => {
    if (readVerifier(env) === verifier) {  // only clear our own record, never a newer login's one.
        env.localStorage.removeItem(VERIFIER_KEY);
    }
};

export const isDesktopApp = (userAgent) => userAgent.includes('Mattermost') && userAgent.includes('Electron');

// URL parsers strip tab/CR/LF, so "/<TAB>/evil.example" would resolve as the protocol-relative "//evil.example".
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;

export const safeReturnTo = (path) => (path.startsWith('/') && !path.startsWith('//') && !path.includes('\\') && !CONTROL_CHARS.test(path) ? path : '/');

const base64url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

export const challengeOf = async (verifier, env = window) => base64url(await env.crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)));

// Opens the IdP in the system browser. The connect request carries only the challenge hash, never the verifier.
export async function startDesktopLogin({base, returnTo, env = window}) {
    const verifier = base64url(env.crypto.getRandomValues(new Uint8Array(32)));
    saveVerifier(verifier, env);

    try {
        const query = `desktop_challenge=${await challengeOf(verifier, env)}&return_to=${encodeURIComponent(returnTo)}`;
        const res = await env.fetch(`${base}/connect?${query}`);
        if (!res.ok) {
            throw new Error(`HTTP ${res.status}`);
        }
        const {authorize_url: authorizeUrl, authorize_url_external: external} = await res.json();
        if (typeof authorizeUrl !== 'string' || authorizeUrl === '') {
            throw new Error('Missing authorize_url');
        }

        // The app would load a same-origin URL as the server itself, unless the bridge vouches for it as a system-browser hop (same-origin IdP workaround, see issue #52).
        // Everything else that we didn't intentionally mark as "please open this externally" keeps being reject like before.
        const target = new URL(authorizeUrl, env.location.origin);
        if (target.protocol !== 'http:' && target.protocol !== 'https:') {
            throw new Error('Identity provider URL must use http(s)');
        }
        if (target.origin === env.location.origin && external !== true) {
            throw new Error('Identity provider must not share the server origin');
        }
        if (readVerifier(env) !== verifier) {
            return; // a newer login replaced this one
        }

        // Electron returns null even when the system browser opened.
        env.open(authorizeUrl);
    } catch (err) {
        // No browser login is pending, so the verifier is of no use. A newer login keeps its own.
        clearVerifier(verifier, env);
        throw err;
    }
}

// Redeems a desktop_code from the current URL. Resolves to 'done', 'missing', 'error', or null if there is none.
export async function checkDesktopLogin({base, env = window}) {
    const params = new URLSearchParams(env.location.search);
    const code = params.get('desktop_code');
    if (!code) {
        return null;
    }
    params.delete('desktop_code');
    const rest = params.toString();
    env.history.replaceState(null, '', env.location.pathname + (rest ? `?${rest}` : '') + env.location.hash);

    const verifier = readVerifier(env);
    if (!verifier) {
        return 'missing';
    }
    const res = await env.fetch(`${base}/callback`, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({code, verifier}),
    });
    if (!res.ok) {
        return 'error';
    }
    clearVerifier(verifier, env);
    env.location.assign(safeReturnTo((await res.json()).return_to));
    return 'done';
}

export const hasPendingDesktopLogin = (env = window) => readVerifier(env) !== null;
