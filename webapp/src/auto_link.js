// Login methods an account can be migrated from by auto-linking, mirroring autoLinkSources in server/configuration.go (same values, same order).
// The setting stores the selected values as a comma-separated string.
export const AUTO_LINK_SOURCES = [
    {value: 'gitlab', label: 'GitLab', hint: 'Mattermost\'s built-in GitLab single sign-on.'},
    {value: 'openid', label: 'OpenID Connect (built-in)', hint: 'Mattermost\'s own OpenID Connect login.'},
    {value: 'google', label: 'Google', hint: 'Mattermost\'s built-in Google login.'},
    {value: 'office365', label: 'Entra ID / Office 365', hint: 'Mattermost\'s built-in Microsoft login.'},
    {value: 'saml', label: 'SAML', hint: 'Accounts no longer sync attributes from SAML once moved.'},
    {value: 'ldap', label: 'AD/LDAP', hint: 'Accounts no longer sync from the directory once moved.'},
    {value: 'magic_link', label: 'Magic link (guests)', hint: 'Guest accounts that sign in with an emailed link.'},
    {
        value: 'oidc',
        label: 'OIDC (this plugin)',
        hint: 'Only after switching the identity provider: re-links accounts that are linked to a different subject. Leave unchecked otherwise.',
        warning: true,
    },
];
const KNOWN = new Set(AUTO_LINK_SOURCES.map((s) => s.value));

// parseSources returns the known values of a stored setting, deduplicated and in display order.
export function parseSources(value) {
    const selected = new Set(String(value || '').split(',').map((s) => s.trim().toLowerCase()).filter((s) => KNOWN.has(s)));
    return AUTO_LINK_SOURCES.map((s) => s.value).filter((v) => selected.has(v));
}

// toggleSource returns the stored setting with source switched on or off.
export function toggleSource(value, source, checked) {
    const selected = new Set(parseSources(value));
    if (checked) {
        selected.add(source);
    } else {
        selected.delete(source);
    }
    return AUTO_LINK_SOURCES.map((s) => s.value).filter((v) => selected.has(v)).join(',');
}

// savedAutoLinkMode reads the saved AutoLinkMode of the plugin from the server config the System Console passes to custom settings.
// Returns '' when it can't be determined (e.g. not saved yet).
export function savedAutoLinkMode(config, pluginId) {
    const settings = (((config || {}).PluginSettings || {}).Plugins || {})[pluginId] || {};
    const key = Object.keys(settings).find((k) => k.toLowerCase() === 'autolinkmode');
    return key ? String(settings[key] || '').trim().toLowerCase() : '';
}
