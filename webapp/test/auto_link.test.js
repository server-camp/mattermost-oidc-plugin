import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

import {AUTO_LINK_SOURCES, parseSources, savedAutoLinkMode, toggleSource} from '../src/auto_link.js';

test('sources match the server list in value and order', () => {
    const goSource = readFileSync(new URL('../../server/configuration.go', import.meta.url), 'utf8');
    const block = goSource.slice(goSource.indexOf('var autoLinkSources'), goSource.indexOf('}', goSource.indexOf('var autoLinkSources')));
    const constants = {
        'model.UserAuthServiceGitlab': 'gitlab',
        'model.ServiceOpenid': 'openid',
        'model.ServiceGoogle': 'google',
        'model.ServiceOffice365': 'office365',
        'model.UserAuthServiceSaml': 'saml',
        'model.UserAuthServiceLdap': 'ldap',
        'model.UserAuthServiceMagicLink': 'magic_link',
        AuthService: 'oidc',
    };
    const serverValues = [...block.matchAll(/^\s*([\w.]+),(?:\s*\/\/.*)?$/gm)].map((m) => constants[m[1]]);
    assert.deepEqual(AUTO_LINK_SOURCES.map((s) => s.value), serverValues);
});

test('parse keeps known values in display order', () => {
    assert.deepEqual(parseSources(''), []);
    assert.deepEqual(parseSources(undefined), []);
    assert.deepEqual(parseSources(' SAML , gitlab,,gitlab,bogus '), ['gitlab', 'saml']);
});

test('toggle adds and removes in canonical order', () => {
    assert.equal(toggleSource('', 'saml', true), 'saml');
    assert.equal(toggleSource('saml', 'gitlab', true), 'gitlab,saml');
    assert.equal(toggleSource('gitlab,saml', 'gitlab', false), 'saml');
    assert.equal(toggleSource('saml', 'saml', false), '');
    assert.equal(toggleSource('bogus,ldap', 'oidc', true), 'ldap,oidc');
});

test('saved mode is read case-insensitively from the plugin config', () => {
    const config = (settings) => ({PluginSettings: {Plugins: {'mattermost-oidc': settings}}});
    assert.equal(savedAutoLinkMode(config({autolinkmode: 'migrate'}), 'mattermost-oidc'), 'migrate');
    assert.equal(savedAutoLinkMode(config({AutoLinkMode: ' Local '}), 'mattermost-oidc'), 'local');
    assert.equal(savedAutoLinkMode(config({}), 'mattermost-oidc'), '');
    assert.equal(savedAutoLinkMode(undefined, 'mattermost-oidc'), '');
});
