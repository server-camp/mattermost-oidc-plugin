import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash, webcrypto} from 'node:crypto';

import {challengeOf, checkDesktopLogin, hasPendingDesktopLogin, isDesktopApp, safeReturnTo, startDesktopLogin} from '../src/desktop_login.js';

const BASE = '/plugins/mattermost-oidc/oauth2';
const IDP_URL = 'https://idp.example/authorize?state=s';

function makeStorage() {
    const store = new Map();
    return {
        getItem: (k) => (store.has(k) ? store.get(k) : null),
        setItem: (k, v) => store.set(k, v),
        removeItem: (k) => store.delete(k),
    };
}

function makeEnv({search = '', fetchResult = {ok: true, body: {authorize_url: IDP_URL}}, storage = makeStorage()} = {}) {
    const env = {
        calls: {fetch: [], open: [], assign: [], replaced: []},
        crypto: webcrypto,
        localStorage: storage,
        location: {origin: 'https://mm.example', pathname: '/login', hash: '', search, assign: (u) => env.calls.assign.push(u)},
        history: {replaceState: (...args) => env.calls.replaced.push(args[2])},
        open: (url) => env.calls.open.push(url),
        fetch: async (url, init) => {
            env.calls.fetch.push({url, init});
            return {ok: fetchResult.ok, status: fetchResult.ok ? 200 : 401, json: async () => fetchResult.body};
        },
    };
    return env;
}

const setVerifier = (env, verifier, expiresAt = Date.now() + 60_000) => {
    env.localStorage.setItem('mattermost_oidc_desktop_verifier', JSON.stringify({verifier, expiresAt}));
};

const verifierOf = (env) => {
    const raw = env.localStorage.getItem('mattermost_oidc_desktop_verifier');
    return raw ? JSON.parse(raw).verifier : null;
};

test('challenge is base64url(SHA256(verifier))', async () => {
    const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    const expected = createHash('sha256').update(verifier).digest('base64url');
    assert.equal(await challengeOf(verifier, makeEnv()), expected);
});

test('start sends only the challenge and opens the authorize URL', async () => {
    const env = makeEnv();
    await startDesktopLogin({base: BASE, returnTo: '/a b', env});

    const verifier = verifierOf(env);
    assert.match(verifier, /^[A-Za-z0-9_-]{43}$/);
    assert.equal(env.calls.fetch.length, 1);
    const url = new URL(env.calls.fetch[0].url, env.location.origin);
    assert.equal(url.pathname, `${BASE}/connect`);
    assert.equal(url.searchParams.get('desktop_challenge'), await challengeOf(verifier, env));
    assert.equal(url.searchParams.get('return_to'), '/a b');
    assert.ok(!env.calls.fetch[0].url.includes(verifier));
    assert.deepEqual(env.calls.open, [IDP_URL]);
});

test('start refuses an identity provider on the server origin', async () => {
    const env = makeEnv({fetchResult: {ok: true, body: {authorize_url: 'https://mm.example/auth'}}});
    await assert.rejects(startDesktopLogin({base: BASE, returnTo: '/', env}));
    assert.equal(env.calls.open.length, 0);
});

test('start clears the verifier when the server rejects the request', async () => {
    const env = makeEnv({fetchResult: {ok: false}});
    await assert.rejects(startDesktopLogin({base: BASE, returnTo: '/', env}));
    assert.equal(hasPendingDesktopLogin(env), false);
    assert.equal(env.calls.open.length, 0);
});

test('start clears the verifier when the identity provider shares the server origin', async () => {
    const env = makeEnv({fetchResult: {ok: true, body: {authorize_url: 'https://mm.example/auth'}}});
    await assert.rejects(startDesktopLogin({base: BASE, returnTo: '/', env}));
    assert.equal(hasPendingDesktopLogin(env), false);
});

test('start opens a same-origin URL the bridge vouches for as external', async () => {
    const url = 'https://mm.example/oauth/start?token=x';
    const env = makeEnv({fetchResult: {ok: true, body: {authorize_url: url, authorize_url_external: true}}});
    await startDesktopLogin({base: BASE, returnTo: '/', env});
    assert.deepEqual(env.calls.open, [url]);
    assert.equal(hasPendingDesktopLogin(env), true);
});

test('start opens a relative bridge shunt URL resolved against the server origin', async () => {
    const env = makeEnv({fetchResult: {ok: true, body: {authorize_url: '/oauth/start?token=x', authorize_url_external: true}}});
    await startDesktopLogin({base: BASE, returnTo: '/', env});
    assert.deepEqual(env.calls.open, ['/oauth/start?token=x']);
    assert.equal(new URL(env.calls.open[0], env.location.origin).origin, env.location.origin);
});

test('start refuses a non-http(s) authorize_url even when marked external', async () => {
    const env = makeEnv({fetchResult: {ok: true, body: {authorize_url: 'javascript:alert(1)', authorize_url_external: true}}});
    await assert.rejects(startDesktopLogin({base: BASE, returnTo: '/', env}), /http\(s\)/);
    assert.equal(env.calls.open.length, 0);
    assert.equal(hasPendingDesktopLogin(env), false);
});

test('start does not treat a truthy string as the external marker', async () => {
    const env = makeEnv({fetchResult: {ok: true, body: {authorize_url: 'https://mm.example/oauth/start?token=x', authorize_url_external: 'true'}}});
    await assert.rejects(startDesktopLogin({base: BASE, returnTo: '/', env}), /server origin/);
    assert.equal(env.calls.open.length, 0);
    assert.equal(hasPendingDesktopLogin(env), false);
});

test('start refuses a missing authorize_url', async () => {
    const env = makeEnv({fetchResult: {ok: true, body: {}}});
    await assert.rejects(startDesktopLogin({base: BASE, returnTo: '/', env}), /authorize_url/);
    assert.equal(env.calls.open.length, 0);
});

test('start clears the verifier when the request fails', async () => {
    const env = makeEnv();
    env.fetch = async () => {
        throw new TypeError('network down');
    };
    await assert.rejects(startDesktopLogin({base: BASE, returnTo: '/', env}), /network down/);
    assert.equal(hasPendingDesktopLogin(env), false);
});

test('a failed start does not clear the verifier of a newer login', async () => {
    const env = makeEnv({fetchResult: {ok: false}});
    const baseFetch = env.fetch;
    env.fetch = async (...args) => {
        setVerifier(env, 'n'.repeat(43)); // newer login started meanwhile
        return baseFetch(...args);
    };
    await assert.rejects(startDesktopLogin({base: BASE, returnTo: '/', env}));
    assert.equal(verifierOf(env), 'n'.repeat(43));
});

test('check navigates to a subpath return_to unchanged', async () => {
    const env = makeEnv({search: '?desktop_code=abc', fetchResult: {ok: true, body: {return_to: '/mattermost/team/town-square'}}});
    setVerifier(env, 'v'.repeat(43));
    assert.equal(await checkDesktopLogin({base: BASE, env}), 'done');
    assert.deepEqual(env.calls.assign, ['/mattermost/team/town-square']);
});

test('check without a code does nothing', async () => {
    const env = makeEnv({search: '?redirect_to=%2Fx'});
    assert.equal(await checkDesktopLogin({base: BASE, env}), null);
    assert.equal(env.calls.fetch.length, 0);
});

test('check strips the code, redeems it in the body and navigates', async () => {
    const env = makeEnv({search: '?desktop_code=abc&redirect_to=%2Fx', fetchResult: {ok: true, body: {return_to: '/team'}}});
    setVerifier(env, 'v'.repeat(43));

    assert.equal(await checkDesktopLogin({base: BASE, env}), 'done');
    assert.deepEqual(env.calls.replaced, ['/login?redirect_to=%2Fx']);
    const [{url, init}] = env.calls.fetch;
    assert.equal(url, `${BASE}/callback`);
    assert.equal(init.method, 'POST');
    assert.deepEqual(JSON.parse(init.body), {code: 'abc', verifier: 'v'.repeat(43)});
    assert.deepEqual(env.calls.assign, ['/team']);
    assert.equal(hasPendingDesktopLogin(env), false);
});

// see https://github.com/server-camp/mattermost-oidc-plugin/issues/57
test('a login started in one tab is redeemable from another tab', async () => {
    const storage = makeStorage();

    const started = makeEnv({storage});
    await startDesktopLogin({base: BASE, returnTo: '/', env: started});
    const verifier = verifierOf(started);

    // Desktop opens the deep link in a new tab, so the redeeming env has no session state of its own.
    const redeeming = makeEnv({storage, search: '?desktop_code=abc', fetchResult: {ok: true, body: {return_to: '/team'}}});
    assert.equal(await checkDesktopLogin({base: BASE, env: redeeming}), 'done');

    const [{url, init}] = redeeming.calls.fetch;
    assert.equal(url, `${BASE}/callback`);
    assert.deepEqual(JSON.parse(init.body), {code: 'abc', verifier});
    assert.deepEqual(redeeming.calls.assign, ['/team']);
    assert.equal(hasPendingDesktopLogin(redeeming), false);
});

test('an expired pending login is rejected without a request', async () => {
    const env = makeEnv({search: '?desktop_code=abc'});
    setVerifier(env, 'v'.repeat(43), Date.now() - 1);

    assert.equal(await checkDesktopLogin({base: BASE, env}), 'missing');
    assert.equal(env.calls.fetch.length, 0);
    assert.equal(hasPendingDesktopLogin(env), false);
});

test('check without a verifier reports a missing login and sends nothing', async () => {
    const env = makeEnv({search: '?desktop_code=abc'});
    assert.equal(await checkDesktopLogin({base: BASE, env}), 'missing');
    assert.equal(env.calls.fetch.length, 0);
});

test('a rejected code keeps the verifier for a retry', async () => {
    const env = makeEnv({search: '?desktop_code=abc', fetchResult: {ok: false}});
    setVerifier(env, 'v'.repeat(43));
    assert.equal(await checkDesktopLogin({base: BASE, env}), 'error');
    assert.equal(hasPendingDesktopLogin(env), true);
    assert.equal(env.calls.assign.length, 0);
});

test('safeReturnTo only allows same-origin paths', () => {
    for (const bad of ['', 'https://evil.example', '//evil.example', '/\\evil', 'javascript:alert(1)']) {
        assert.equal(safeReturnTo(bad), '/');
    }
    assert.equal(safeReturnTo('/team/town-square?x=1'), '/team/town-square?x=1');
});

test('safeReturnTo rejects control characters a URL parser would strip', () => {
    for (const bad of ['/\t/evil.example', '/\n/evil.example', '/\r/evil.example', '/team\t', '/team\u0000', '/team\u007f']) {
        assert.equal(safeReturnTo(bad), '/', JSON.stringify(bad));
    }
});

test('isDesktopApp matches the Electron app only', () => {
    assert.equal(isDesktopApp('Mozilla/5.0 Mattermost/5.9.0 Chrome/120 Electron/28 Safari/537.36'), true);
    assert.equal(isDesktopApp('Mozilla/5.0 Chrome/120 Safari/537.36'), false);
});
