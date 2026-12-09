import React from 'react';

import {AUTO_LINK_SOURCES, parseSources, savedAutoLinkMode, toggleSource} from './auto_link_sources';

const styles = {
    list: {display: 'grid', gap: '8px', marginTop: '4px'},
    row: {display: 'flex', alignItems: 'flex-start', gap: '8px', margin: 0, fontWeight: 'normal', cursor: 'pointer'},
    checkbox: {marginTop: '3px', flex: 'none'},
    label: {fontWeight: 600},
    hint: {display: 'block', opacity: 0.72, fontSize: '12px', lineHeight: '16px'},
    warning: {display: 'block', color: 'var(--error-text, #d24b4e)', fontSize: '12px', lineHeight: '16px'},
    notice: {marginTop: '12px', marginBottom: 0},
};

// AutoLinkMigrateFromSetting is the System Console component of the AutoLinkMigrateFrom setting: one checkbox per login method.
export const createAutoLinkMigrateFromSetting = (pluginId) => {
    const AutoLinkMigrateFromSetting = ({id, value, disabled, config, onChange}) => {
        const selected = parseSources(value);
        const mode = savedAutoLinkMode(config, pluginId);

        let notice = null;
        if (mode !== 'migrate') {
            notice = 'Takes effect only when auto-linking is set to Migration (and saved).';
        } else if (selected.length === 0) {
            notice = 'No login method selected: only local accounts are linked.';
        }

        return (
            <div>
                <div
                    id={id}
                    role='group'
                    aria-label='Migrate accounts from'
                    style={styles.list}
                >
                    {AUTO_LINK_SOURCES.map((source) => {
                        const inputId = `${id}_${source.value}`;
                        return (
                            <label
                                key={source.value}
                                htmlFor={inputId}
                                style={styles.row}
                            >
                                <input
                                    id={inputId}
                                    type='checkbox'
                                    style={styles.checkbox}
                                    checked={selected.includes(source.value)}
                                    disabled={disabled}
                                    onChange={(e) => onChange(id, toggleSource(value, source.value, e.target.checked))}
                                />
                                <span>
                                    <span style={styles.label}>{source.label}</span>
                                    <span style={source.warning ? styles.warning : styles.hint}>{source.hint}</span>
                                </span>
                            </label>
                        );
                    })}
                </div>
                {notice && <p className='help-text' style={styles.notice}>{notice}</p>}
            </div>
        );
    };
    return AutoLinkMigrateFromSetting;
};
