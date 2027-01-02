import React from 'react';
import ReactDOM from 'react-dom';
import AuthentikLoginButton from './components/AuthentikLoginButton';
import LDAPAccountManager from './components/LDAPAccountManager';
import ConnectionDiagnostic from './components/ConnectionDiagnostic';
import ScopeSelector from './components/ScopeSelector';
import RedirectURIHelper from './components/RedirectURIHelper';
import { getSafeRedirectPath } from './utils/redirect';

const PLUGIN_ID = 'io.christopherturner.mattermost-authentik';
const CONFIG_RETRY_COOLDOWN_MS = 30000;

class PluginClass {
    constructor() {
        this.observer = null;
        this.rafId = null;
        this.reactRoot = null;
        this.store = null;
        this.lastConfigFetchFailure = 0;
        this.wrappedFetch = null;
    }

    initialize(registry, store) {
        this.store = store;
        this.initialized = true;

        // Fetch plugin config eagerly so brand colors and settings are readily available
        this.fetchPluginConfig();

        // Register custom login button component using official webapp registry hook
        if (registry && registry.registerCustomLoginButtonComponent) {
            registry.registerCustomLoginButtonComponent(AuthentikLoginButton);
        }

        // Register Admin Console custom settings
        if (registry && registry.registerAdminConsoleCustomSetting) {
            registry.registerAdminConsoleCustomSetting('LDAPAccountManager', LDAPAccountManager);
            registry.registerAdminConsoleCustomSetting('ConnectionDiagnostic', ConnectionDiagnostic);
            registry.registerAdminConsoleCustomSetting('Scope', ScopeSelector);
            registry.registerAdminConsoleCustomSetting('RedirectURIInfo', RedirectURIHelper);
        }

        this.setupLogoutInterceptor();

        // Start DOM observer for:
        // 1. Fallback login button injection (if not mounted by registry)
        // 2. Profile and Account Settings email display
        this.setupDOMObserver();
    }

    setupDOMObserver() {
        if (typeof window === 'undefined' || typeof document === 'undefined') {
            return;
        }

        let scheduled = false;
        const throttledHandleDOMChanges = () => {
            if (scheduled) {
                return;
            }
            scheduled = true;
            this.rafId = window.requestAnimationFrame(() => {
                this.rafId = null;
                scheduled = false;
                this.injectLoginButtonFallback();
                this.enhanceProfileAndSecurityEmail();
            });
        };

        throttledHandleDOMChanges();

        this.observer = new MutationObserver(() => {
            throttledHandleDOMChanges();
        });

        this.observer.observe(document.body, { childList: true, subtree: true });
    }

    shouldRetryConfigFetch() {
        return !this.lastConfigFetchFailure || (Date.now() - this.lastConfigFetchFailure) >= CONFIG_RETRY_COOLDOWN_MS;
    }

    async fetchPluginConfig() {
        if (this.pluginConfig) {
            return this.pluginConfig;
        }
        if (!this.shouldRetryConfigFetch()) {
            return {};
        }
        try {
            const res = await fetch(`/plugins/${PLUGIN_ID}/config`);
            if (res.ok) {
                this.pluginConfig = await res.json();
                this.lastConfigFetchFailure = 0;
            } else {
                this.lastConfigFetchFailure = Date.now();
            }
        } catch (e) {
            this.lastConfigFetchFailure = Date.now();
        }
        return this.pluginConfig || {};
    }

    isLoginRoute() {
        if (typeof window === 'undefined') {
            return false;
        }
        const pathname = window.location.pathname;
        if (pathname.includes('/channels/')) {
            return false;
        }
        return pathname === '/login' || pathname.endsWith('/login');
    }

    injectLoginButtonFallback() {
        if (!this.isLoginRoute()) {
            return;
        }

        this.maybeAutoRedirectSSO();

        // 1. Check if Mattermost rendered the "No sign-in methods enabled" empty state screen
        const bodyText = (document.body && document.body.textContent) || '';
        const isNoMethodsScreen = bodyText.includes('sign-in methods enabled');

        if (isNoMethodsScreen) {
            if (document.getElementById('mattermost-authentik-empty-state-card')) {
                return;
            }

            const candidateContainers = [
                document.querySelector('.signup-body-content'),
                document.querySelector('.signup-body'),
                document.querySelector('.login-body-card'),
                document.querySelector('.login-body'),
                document.querySelector('.card'),
                document.querySelector('#root > div'),
                document.body,
            ];

            let targetCard = null;
            for (const c of candidateContainers) {
                if (c && c.textContent && c.textContent.includes('sign-in methods enabled')) {
                    targetCard = c;
                    break;
                }
            }

            if (!targetCard) {
                targetCard = document.querySelector('.signup-body-content') || document.body;
            }

            if (targetCard) {
                // Hide the empty state illustration and message
                Array.from(targetCard.children).forEach((child) => {
                    if (child.id !== 'mattermost-authentik-empty-state-card') {
                        child.style.display = 'none';
                    }
                });

                const card = document.createElement('div');
                card.id = 'mattermost-authentik-empty-state-card';
                card.style.cssText = 'max-width: 420px; width: 100%; margin: 60px auto; padding: 36px 28px; background: var(--center-channel-bg, #fff); border: 1px solid var(--center-channel-color-16, #e5e5e5); border-radius: 8px; text-align: center; box-shadow: 0 4px 16px rgba(0,0,0,0.06);';

                card.innerHTML = `
                    <div style="margin-bottom: 24px;">
                        <h2 style="font-size: 22px; font-weight: 600; margin-bottom: 8px; color: var(--center-channel-color, #333);">Log In to Mattermost</h2>
                        <p style="color: var(--center-channel-color-64, #666); font-size: 14px; margin: 0;">Sign in with your organization's Authentik account.</p>
                    </div>
                    <div id="mattermost-authentik-empty-btn-mount" style="width: 100%;"></div>
                `;

                targetCard.appendChild(card);

                const mountPoint = document.getElementById('mattermost-authentik-empty-btn-mount');
                const ReactLib = window.React || React;
                const ReactDOMLib = window.ReactDOM || ReactDOM;

                if (ReactDOMLib && ReactDOMLib.createRoot) {
                    this.reactRoot = ReactDOMLib.createRoot(mountPoint);
                    this.reactRoot.render(ReactLib.createElement(AuthentikLoginButton));
                } else if (ReactDOMLib && ReactDOMLib.render) {
                    ReactDOMLib.render(ReactLib.createElement(AuthentikLoginButton), mountPoint);
                }
                return;
            }
        }

        // 2. Normal login screen with form
        if (document.getElementById('mattermost-authentik-btn-container')) {
            return;
        }

        const selectors = [
            '.signup-team__container',
            '.login-body-card-content',
            '.login-body-card',
            '.login__body',
            '.signup-body-content',
            '#login_section',
            'form.login-form',
            '.signup__content',
        ];

        let targetContainer = null;
        for (const selector of selectors) {
            targetContainer = document.querySelector(selector);
            if (targetContainer) {
                break;
            }
        }

        if (!targetContainer) {
            return;
        }

        const container = document.createElement('div');
        container.id = 'mattermost-authentik-btn-container';
        container.style.width = '100%';
        container.style.marginBottom = '12px';

        const form = targetContainer.querySelector('form');
        if (form) {
            form.parentNode.insertBefore(container, form);
        } else {
            targetContainer.prepend(container);
        }

        const ReactLib = window.React || React;
        const ReactDOMLib = window.ReactDOM || ReactDOM;

        if (ReactDOMLib && ReactDOMLib.createRoot) {
            this.reactRoot = ReactDOMLib.createRoot(container);
            this.reactRoot.render(ReactLib.createElement(AuthentikLoginButton));
        } else if (ReactDOMLib && ReactDOMLib.render) {
            ReactDOMLib.render(ReactLib.createElement(AuthentikLoginButton), container);
        }

        // If EnforceSSO is active, hide the username/password form for seamless SSO UX.
        // Server-side enforcement is handled by the plugin's UserWillLogIn hook.
        this.fetchPluginConfig().then((cfg) => {
            if (cfg && cfg.enable && cfg.enforce_sso) {
                const formsToHide = document.querySelectorAll('form.login-form, .signup-body-card-form, #login_section, .login-body-card-form-divider, .signup-body-card-form-divider');
                formsToHide.forEach((f) => {
                    f.style.display = 'none';
                });
            }
        });
    }

    getBadgeColor() {
        if (this.pluginConfig && this.pluginConfig.button_color) {
            return this.pluginConfig.button_color;
        }
        return '#FD4B2D';
    }

    enhanceProfileAndSecurityEmail() {
        if (!this.store) {
            return;
        }

        const state = this.store.getState();
        if (!state || !state.entities || !state.entities.users) {
            return;
        }

        const currentUserId = state.entities.users.currentUserId;
        const currentUser = state.entities.users.profiles && state.entities.users.profiles[currentUserId];
        if (!currentUser) {
            return;
        }

        if (!this.pluginConfig && !this.fetchingConfig && this.shouldRetryConfigFetch()) {
            this.fetchingConfig = true;
            this.fetchPluginConfig().then(() => {
                this.fetchingConfig = false;
                if (this.pluginConfig) {
                    this.enhanceProfileAndSecurityEmail();
                }
            });
        }

        const badgeColor = this.getBadgeColor();

        // Clean up legacy custom rows if present
        const legacyProfileRow = document.getElementById('authentik-profile-email-row');
        if (legacyProfileRow) {
            legacyProfileRow.remove();
        }

        // Ensure styles for non-clickable security row
        if (!document.getElementById('authentik-custom-styles')) {
            const style = document.createElement('style');
            style.id = 'authentik-custom-styles';
            style.textContent = `
                #authentik-security-sso-row {
                    cursor: default !important;
                }
                #authentik-security-sso-row:hover {
                    background: transparent !important;
                    background-color: transparent !important;
                    cursor: default !important;
                }
            `;
            document.head.appendChild(style);
        }

        // Account Settings modal: Security tab (#securitySettings) Authentik OIDC info banner
        // Positioned below the "Security Settings" header right before the password row
        const securitySettings = document.getElementById('securitySettings');
        if (securitySettings && currentUser.auth_service === 'authentik') {
            const passwordTitle = document.getElementById('passwordTitle');
            const passwordDesc = document.getElementById('passwordDesc');
            const passwordEdit = document.getElementById('passwordEdit');
            const passwordSectionMin = (passwordTitle || passwordDesc || passwordEdit)?.closest('.section-min');

            let row = document.getElementById('authentik-security-sso-row');
            if (!row) {
                row = document.createElement('div');
                row.id = 'authentik-security-sso-row';
                row.className = 'section-min isDisabled';
                row.style.borderBottom = '1px solid var(--center-channel-color-16, #e5e5e5)';
                row.style.padding = '12px 15px';
                row.style.cursor = 'default';
                row.style.background = 'transparent';

                const wrapper = document.createElement('div');
                wrapper.className = 'user-settings__row';
                wrapper.style.display = 'flex';
                wrapper.style.justifyContent = 'space-between';
                wrapper.style.alignItems = 'center';

                const inner = document.createElement('div');

                const titleEl = document.createElement('div');
                titleEl.className = 'user-settings__title';
                titleEl.style.fontWeight = '600';
                titleEl.style.fontSize = '14px';
                titleEl.style.marginBottom = '4px';
                titleEl.textContent = 'Sign-in Method';

                const descEl = document.createElement('div');
                descEl.className = 'user-settings__desc';
                descEl.style.color = 'var(--center-channel-color-72, #555)';
                descEl.style.fontSize = '13px';

                const ssoLabel = document.createElement('span');
                ssoLabel.textContent = 'Authentik Single Sign-On (OIDC)';

                const activeBadge = document.createElement('span');
                activeBadge.id = 'authentik-active-badge';
                activeBadge.style.marginLeft = '8px';
                activeBadge.style.background = badgeColor;
                activeBadge.style.color = 'white';
                activeBadge.style.padding = '2px 7px';
                activeBadge.style.borderRadius = '4px';
                activeBadge.style.fontSize = '11px';
                activeBadge.style.fontWeight = '600';
                activeBadge.textContent = 'Active';

                const metaEl = document.createElement('div');
                metaEl.style.marginTop = '4px';
                metaEl.style.fontSize = '12px';
                metaEl.style.color = 'var(--center-channel-color-56, #888)';
                metaEl.style.lineHeight = '1.5';

                const usernameLine = document.createElement('div');
                const usernameStrong = document.createElement('strong');
                usernameStrong.textContent = currentUser.username || '';
                usernameLine.append(document.createTextNode('Authentik Username: '), usernameStrong);

                const emailLine = document.createElement('div');
                const emailStrong = document.createElement('strong');
                emailStrong.textContent = currentUser.email || '';
                emailLine.append(document.createTextNode('Authentik Email: '), emailStrong);

                metaEl.append(usernameLine, emailLine);
                descEl.append(ssoLabel, document.createTextNode(' '), activeBadge, metaEl);
                inner.append(titleEl, descEl);
                wrapper.appendChild(inner);
                row.replaceChildren(wrapper);

                if (passwordSectionMin && passwordSectionMin.parentNode) {
                    passwordSectionMin.parentNode.insertBefore(row, passwordSectionMin);
                } else {
                    const userSettingsContainer = securitySettings.querySelector('.user-settings') || securitySettings;
                    userSettingsContainer.prepend(row);
                }
            } else {
                // Ensure row is placed right before password row if passwordSectionMin is available
                if (passwordSectionMin && passwordSectionMin.parentNode && row.nextSibling !== passwordSectionMin) {
                    passwordSectionMin.parentNode.insertBefore(row, passwordSectionMin);
                }
                const activeBadge = row.querySelector('#authentik-active-badge');
                if (activeBadge) {
                    activeBadge.style.backgroundColor = badgeColor;
                }
            }
        }

        // Lock and enhance Full Name, Username, Email, Password, and Sign-in Method if user is authenticated via Authentik
        this.lockProfileFieldsForAuthentik(currentUser, badgeColor);
    }

    createManagedBadge(id, color) {
        const badge = document.createElement('span');
        badge.id = id;
        badge.style.marginLeft = '8px';
        badge.style.background = color;
        badge.style.color = 'white';
        badge.style.padding = '2px 7px';
        badge.style.borderRadius = '4px';
        badge.style.fontSize = '11px';
        badge.style.fontWeight = '600';
        badge.style.verticalAlign = 'middle';
        badge.textContent = 'Managed by Authentik';
        return badge;
    }

    lockCollapsedRow(prefix, badgeId, color) {
        const title = document.getElementById(`${prefix}Title`);
        const desc = document.getElementById(`${prefix}Desc`);
        const edit = document.getElementById(`${prefix}Edit`);
        const sectionMin = (title || desc || edit)?.closest('.section-min');
        if (!sectionMin) {
            return { desc: null, sectionMin: null };
        }
        sectionMin.style.pointerEvents = 'none';
        sectionMin.style.cursor = 'default';
        sectionMin.setAttribute('tabindex', '-1');
        if (edit) {
            edit.style.display = 'none';
        }
        if (badgeId && desc) {
            const existingBadge = document.getElementById(badgeId);
            if (!existingBadge) {
                desc.appendChild(this.createManagedBadge(badgeId, color));
            } else {
                existingBadge.style.backgroundColor = color;
            }
        }
        return { desc, sectionMin };
    }

    lockExpandedInputs(inputs, noticeId, noticeText) {
        const activeInputs = inputs.filter(Boolean);
        if (activeInputs.length === 0) {
            return;
        }
        activeInputs.forEach((input) => {
            input.disabled = true;
            input.readOnly = true;
            input.style.backgroundColor = 'var(--center-channel-color-08, #f5f5f5)';
            input.style.cursor = 'not-allowed';
        });
        const sectionMax = activeInputs[0].closest('.section-max');
        if (!sectionMax) {
            return;
        }
        const saveBtn = sectionMax.querySelector('#saveSetting') || sectionMax.querySelector('button[type="submit"]');
        if (saveBtn) {
            saveBtn.style.display = 'none';
        }
        if (!document.getElementById(noticeId)) {
            const notice = document.createElement('div');
            notice.id = noticeId;
            notice.style.cssText = 'margin-top: 12px; padding: 8px 12px; background: rgba(253, 75, 45, 0.1); border-left: 3px solid #FD4B2D; border-radius: 3px; font-size: 13px; color: var(--center-channel-color, #333);';
            notice.textContent = noticeText;
            sectionMax.appendChild(notice);
        }
    }

    lockProfileFieldsForAuthentik(currentUser, badgeColor) {
        if (!currentUser || currentUser.auth_service !== 'authentik') {
            return;
        }

        const color = badgeColor || this.getBadgeColor();

        // 1. Lock Full Name
        this.lockCollapsedRow('name', 'authentik-name-badge', color);
        this.lockExpandedInputs(
            [document.getElementById('firstName'), document.getElementById('lastName')],
            'authentik-name-locked-notice',
            'First and last names are synchronized with your Authentik account and cannot be modified here.',
        );

        // 2. Lock Username
        this.lockCollapsedRow('username', 'authentik-username-badge', color);
        const usernameInput = document.getElementById('username');
        if (usernameInput && usernameInput.closest('#generalSettings, .user-settings')) {
            this.lockExpandedInputs(
                [usernameInput],
                'authentik-username-locked-notice',
                'Username is synchronized with your Authentik account and cannot be modified here.',
            );
        }

        // 3. Lock native Email row if present and inject email value + badge
        const { desc: emailDesc } = this.lockCollapsedRow('email', null, color);
        if (emailDesc) {
            const badgeId = 'authentik-email-badge';
            const existingBadge = document.getElementById(badgeId);
            if (!existingBadge || !emailDesc.textContent.trim()) {
                const emailSpan = document.createElement('span');
                emailSpan.textContent = currentUser.email || 'No email configured';
                emailDesc.replaceChildren(emailSpan, document.createTextNode(' '), this.createManagedBadge(badgeId, color));
            } else {
                existingBadge.style.backgroundColor = color;
            }
        }
        this.lockExpandedInputs(
            [document.getElementById('primaryEmail'), document.getElementById('confirmEmail')],
            'authentik-email-locked-notice',
            'Email is synchronized with your Authentik account and cannot be modified here.',
        );

        // 4. Lock native Password row in Security settings (no badge to prevent text box overflow)
        const { desc: passwordDesc } = this.lockCollapsedRow('password', null, color);
        if (passwordDesc) {
            passwordDesc.textContent = 'Login occurs through Authentik. Password cannot be updated.';
        }

        // 5. Hide native Sign-in Method row if present (replaced by Authentik SSO banner)
        const signinTitle = document.getElementById('signinTitle');
        const signinDesc = document.getElementById('signinDesc');
        const signinEdit = document.getElementById('signinEdit');
        const signinSectionMin = (signinTitle || signinDesc || signinEdit)?.closest('.section-min');
        if (signinSectionMin) {
            signinSectionMin.style.display = 'none';
        }
    }

    isAutoRedirectEligible() {
        if (!this.initialized || !this.isLoginRoute()) {
            return false;
        }
        if (this.store) {
            const state = this.store.getState();
            if (state && state.entities && state.entities.users && state.entities.users.currentUserId) {
                return false;
            }
        }
        const params = new URLSearchParams(window.location.search);
        if (params.has('no_sso') || params.has('error')) {
            return false;
        }
        const ua = (window.navigator && window.navigator.userAgent) || '';
        if (ua.indexOf('Mattermost') !== -1 && ua.indexOf('Electron') !== -1) {
            return false;
        }
        return true;
    }

    maybeAutoRedirectSSO() {
        if (this.autoRedirectAttempted || !this.isAutoRedirectEligible()) {
            return;
        }

        this.autoRedirectAttempted = true;
        this.fetchPluginConfig().then((cfg) => {
            if (cfg && cfg.enable && cfg.auto_redirect_sso && this.isAutoRedirectEligible()) {
                const safePath = getSafeRedirectPath();
                window.location.replace(`/plugins/${PLUGIN_ID}/oauth2/connect?return_to=${encodeURIComponent(safePath)}`);
            }
        });
    }

    redirectTo(url) {
        window.location.assign(url);
    }

    setupLogoutInterceptor() {
        if (typeof window === 'undefined' || typeof window.fetch !== 'function' || this.originalFetch) {
            return;
        }

        const originalFetch = window.fetch.bind(window);
        this.originalFetch = originalFetch;

        const wrappedFetch = async (input, init) => {
            if (!this.initialized) {
                return originalFetch(input, init);
            }

            const urlStr = typeof input === 'string' ? input : (input && input.url) || '';
            let isLogoutCall = false;
            if (urlStr) {
                try {
                    const parsed = new URL(urlStr, window.location.origin);
                    isLogoutCall = parsed.pathname === '/api/v4/users/logout' || parsed.pathname.endsWith('/api/v4/users/logout');
                } catch {
                    isLogoutCall = false;
                }
            }

            let isAuthentikUser = false;
            if (isLogoutCall && this.store) {
                const state = this.store.getState();
                const uid = state?.entities?.users?.currentUserId;
                const user = uid && state?.entities?.users?.profiles?.[uid];
                isAuthentikUser = Boolean(user && user.auth_service === 'authentik');
            }

            if (isLogoutCall && isAuthentikUser) {
                const cfg = await this.fetchPluginConfig();
                if (cfg && cfg.enable && cfg.enable_slo) {
                    // Redirect while the session is still valid so Mattermost passes
                    // Mattermost-User-Id to /oauth2/logout and all tracked devices are revoked.
                    // Delay resolving so Mattermost's logout handler does not immediately
                    // navigate to '/' and cancel the cross-origin SLO redirect.
                    this.redirectTo(`/plugins/${PLUGIN_ID}/oauth2/logout`);
                    return new Promise((resolve) => {
                        setTimeout(() => resolve(new Response(null, { status: 204 })), 5000);
                    });
                }
            }

            return originalFetch(input, init);
        };

        this.wrappedFetch = wrappedFetch;
        window.fetch = wrappedFetch;
    }

    uninitialize() {
        this.initialized = false;
        if (this.originalFetch && typeof window !== 'undefined') {
            if (window.fetch === this.wrappedFetch) {
                window.fetch = this.originalFetch;
            }
            this.originalFetch = null;
            this.wrappedFetch = null;
        }

        if (this.rafId !== null && typeof window !== 'undefined' && typeof window.cancelAnimationFrame === 'function') {
            window.cancelAnimationFrame(this.rafId);
            this.rafId = null;
        }

        if (this.observer) {
            this.observer.disconnect();
            this.observer = null;
        }

        if (this.reactRoot) {
            try { this.reactRoot.unmount(); } catch (e) {}
            this.reactRoot = null;
        }

        const btnContainer = document.getElementById('mattermost-authentik-btn-container');
        if (btnContainer) {
            btnContainer.remove();
        }

        const emptyCard = document.getElementById('mattermost-authentik-empty-state-card');
        if (emptyCard) {
            emptyCard.remove();
        }

        const customStyles = document.getElementById('authentik-custom-styles');
        if (customStyles) {
            customStyles.remove();
        }

        const profileRow = document.getElementById('authentik-profile-email-row');
        if (profileRow) {
            profileRow.remove();
        }

        const secRow = document.getElementById('authentik-security-sso-row');
        if (secRow) {
            secRow.remove();
        }
    }
}

if (typeof window !== 'undefined' && typeof window.registerPlugin === 'function') {
    window.registerPlugin(PLUGIN_ID, new PluginClass());
}

export default PluginClass;
