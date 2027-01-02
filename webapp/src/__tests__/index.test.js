import PluginClass from '../index';

describe('PluginClass routing and SLO hooks', () => {
    afterEach(() => {
        window.history.pushState({}, '', '/');
        jest.restoreAllMocks();
    });

    test('isLoginRoute matches /login and subpath /login, excludes /channels/', () => {
        const plugin = new PluginClass();

        window.history.pushState({}, '', '/login');
        expect(plugin.isLoginRoute()).toBe(true);

        window.history.pushState({}, '', '/mattermost/login');
        expect(plugin.isLoginRoute()).toBe(true);

        window.history.pushState({}, '', '/engineering/channels/login-support');
        expect(plugin.isLoginRoute()).toBe(false);
    });

    test('isAutoRedirectEligible blocks authenticated users and ?no_sso=1', () => {
        const plugin = new PluginClass();
        plugin.initialized = true;

        window.history.pushState({}, '', '/login');
        expect(plugin.isAutoRedirectEligible()).toBe(true);

        window.history.pushState({}, '', '/login?no_sso=1');
        expect(plugin.isAutoRedirectEligible()).toBe(false);

        window.history.pushState({}, '', '/login');
        plugin.store = {
            getState: () => ({
                entities: { users: { currentUserId: 'u1' } },
            }),
        };
        expect(plugin.isAutoRedirectEligible()).toBe(false);
    });

    test('uninitialize restores original window.fetch', async () => {
        const originalFetch = jest.fn().mockResolvedValue({ ok: true });
        window.fetch = originalFetch;

        const plugin = new PluginClass();
        plugin.setupLogoutInterceptor();
        const wrappedFetch = window.fetch;
        expect(wrappedFetch).not.toBe(originalFetch);

        plugin.uninitialize();
        expect(window.fetch).not.toBe(wrappedFetch);
        await window.fetch('/test');
        expect(originalFetch).toHaveBeenCalledWith('/test');
    });

    test('uninitialize removes injected empty-state card and custom styles', () => {
        document.body.innerHTML = '<div id="mattermost-authentik-empty-state-card"></div>';
        const style = document.createElement('style');
        style.id = 'authentik-custom-styles';
        document.head.appendChild(style);

        const plugin = new PluginClass();
        plugin.uninitialize();

        expect(document.getElementById('mattermost-authentik-empty-state-card')).toBeNull();
        expect(document.getElementById('authentik-custom-styles')).toBeNull();
    });

    test('lockProfileFieldsForAuthentik renders safe email badge DOM with custom button color', () => {
        document.body.innerHTML = `
            <div class="section-min">
                <span id="emailTitle">Email</span>
                <span id="emailDesc"></span>
                <button id="emailEdit">Edit</button>
            </div>
        `;
        const plugin = new PluginClass();
        const customColor = '#123456';
        plugin.lockProfileFieldsForAuthentik(
            { auth_service: 'authentik', email: '<img src=x onerror=alert(1)>@example.com' },
            customColor,
        );

        const emailDesc = document.getElementById('emailDesc');
        expect(emailDesc.querySelector('img')).toBeNull();
        expect(emailDesc.textContent).toContain('<img src=x onerror=alert(1)>@example.com');
        const badge = document.getElementById('authentik-email-badge');
        expect(badge).not.toBeNull();
        expect(badge.textContent).toBe('Managed by Authentik');
        expect(badge.style.background).toBe('rgb(18, 52, 86)');
        expect(document.getElementById('emailEdit').style.display).toBe('none');
        document.body.innerHTML = '';
    });

    test('enhanceProfileAndSecurityEmail injects Security SSO banner for Authentik users', () => {
        document.body.innerHTML = `
            <div id="securitySettings">
                <div class="user-settings">
                    <div class="section-min">
                        <span id="passwordTitle">Password</span>
                        <span id="passwordDesc"></span>
                        <button id="passwordEdit">Edit</button>
                    </div>
                </div>
            </div>
        `;
        const plugin = new PluginClass();
        plugin.pluginConfig = { button_color: '#FD4B2D' };
        plugin.store = {
            getState: () => ({
                entities: {
                    users: {
                        currentUserId: 'u1',
                        profiles: {
                            u1: { id: 'u1', auth_service: 'authentik', username: 'alice', email: 'alice@example.com' },
                        },
                    },
                },
            }),
        };

        plugin.enhanceProfileAndSecurityEmail();

        const row = document.getElementById('authentik-security-sso-row');
        expect(row).not.toBeNull();
        expect(row.textContent).toContain('Authentik Single Sign-On (OIDC)');
        expect(row.textContent).toContain('alice');
        expect(row.textContent).toContain('alice@example.com');
        expect(document.getElementById('passwordEdit').style.display).toBe('none');
        document.body.innerHTML = '';
    });

    test('setupLogoutInterceptor only triggers SLO redirect for authentik users with enable_slo', async () => {
        const origFetch = jest.fn().mockResolvedValue({ ok: true });
        window.fetch = origFetch;

        // Non-Authentik user should not redirect
        const pluginNonAuth = new PluginClass();
        pluginNonAuth.initialized = true;
        pluginNonAuth.pluginConfig = { enable_slo: true };
        pluginNonAuth.redirectTo = jest.fn();
        pluginNonAuth.store = {
            getState: () => ({
                entities: {
                    users: { currentUserId: 'u1', profiles: { u1: { id: 'u1', auth_service: '' } } },
                },
            }),
        };
        pluginNonAuth.setupLogoutInterceptor();
        await window.fetch('/api/v4/users/logout', { method: 'POST' });
        expect(pluginNonAuth.redirectTo).not.toHaveBeenCalled();
        pluginNonAuth.uninitialize();

        // Authentik user with enable_slo: false should not redirect
        const pluginNoSLO = new PluginClass();
        pluginNoSLO.initialized = true;
        pluginNoSLO.pluginConfig = { enable_slo: false };
        pluginNoSLO.redirectTo = jest.fn();
        pluginNoSLO.store = {
            getState: () => ({
                entities: {
                    users: { currentUserId: 'u1', profiles: { u1: { id: 'u1', auth_service: 'authentik' } } },
                },
            }),
        };
        pluginNoSLO.setupLogoutInterceptor();
        await window.fetch('/api/v4/users/logout', { method: 'POST' });
        expect(pluginNoSLO.redirectTo).not.toHaveBeenCalled();
        pluginNoSLO.uninitialize();

        // Authentik user with enable: false and enable_slo: true should not redirect
        const pluginDisabledSLO = new PluginClass();
        pluginDisabledSLO.initialized = true;
        pluginDisabledSLO.pluginConfig = { enable: false, enable_slo: true };
        pluginDisabledSLO.redirectTo = jest.fn();
        pluginDisabledSLO.store = {
            getState: () => ({
                entities: {
                    users: { currentUserId: 'u1', profiles: { u1: { id: 'u1', auth_service: 'authentik' } } },
                },
            }),
        };
        pluginDisabledSLO.setupLogoutInterceptor();
        await window.fetch('/api/v4/users/logout', { method: 'POST' });
        expect(pluginDisabledSLO.redirectTo).not.toHaveBeenCalled();
        pluginDisabledSLO.uninitialize();

        // Authentik user with enable: true and enable_slo: true redirects to /oauth2/logout BEFORE calling native logout
        const origResponse = global.Response;
        global.Response = function ResponseStub(body, init) {
            this.body = body;
            this.status = init?.status || 200;
            this.ok = this.status >= 200 && this.status < 300;
        };
        jest.useFakeTimers();
        try {
            const origFetchSLO = jest.fn().mockResolvedValue({ ok: true });
            window.fetch = origFetchSLO;
            const pluginSLO = new PluginClass();
            pluginSLO.initialized = true;
            pluginSLO.pluginConfig = { enable: true, enable_slo: true };
            pluginSLO.redirectTo = jest.fn();
            pluginSLO.store = {
                getState: () => ({
                    entities: {
                        users: { currentUserId: 'u1', profiles: { u1: { id: 'u1', auth_service: 'authentik' } } },
                    },
                }),
            };
            pluginSLO.setupLogoutInterceptor();
            // Unrelated URL carrying /api/v4/users/logout in query string must not trigger SLO redirect
            await window.fetch('/api/v4/posts?next=/api/v4/users/logout', { method: 'GET' });
            expect(pluginSLO.redirectTo).not.toHaveBeenCalled();
            expect(origFetchSLO).toHaveBeenCalledTimes(1);

            const logoutPromise = window.fetch('/api/v4/users/logout', { method: 'POST' });
            await Promise.resolve();
            expect(pluginSLO.redirectTo).toHaveBeenCalledWith('/plugins/io.christopherturner.mattermost-authentik/oauth2/logout');
            expect(origFetchSLO).toHaveBeenCalledTimes(1);

            let resolved = false;
            logoutPromise.then(() => {
                resolved = true;
            });
            await Promise.resolve();
            expect(resolved).toBe(false);

            jest.advanceTimersByTime(5000);
            const logoutResp = await logoutPromise;
            expect(logoutResp.status).toBe(204);
            pluginSLO.uninitialize();
        } finally {
            jest.useRealTimers();
            global.Response = origResponse;
        }
    });

    test('enhanceProfileAndSecurityEmail does not retry /config tightly after failure', async () => {
        const fetchMock = jest.fn().mockResolvedValue({ ok: false, status: 500 });
        window.fetch = fetchMock;

        const plugin = new PluginClass();
        plugin.store = {
            getState: () => ({
                entities: {
                    users: {
                        currentUserId: 'u1',
                        profiles: { u1: { id: 'u1', auth_service: 'authentik', email: 'alice@example.com' } },
                    },
                },
            }),
        };

        plugin.enhanceProfileAndSecurityEmail();
        await Promise.resolve();
        await Promise.resolve();
        expect(fetchMock).toHaveBeenCalledTimes(1);

        // Calling again within cooldown does not trigger another fetch
        plugin.enhanceProfileAndSecurityEmail();
        await Promise.resolve();
        expect(fetchMock).toHaveBeenCalledTimes(1);
    });

    test('uninitialize unmounts reactRoot even when empty-state card is active', () => {
        document.body.innerHTML = '<div id="mattermost-authentik-empty-state-card"></div>';
        const plugin = new PluginClass();
        const unmount = jest.fn();
        plugin.reactRoot = { unmount };

        plugin.uninitialize();

        expect(unmount).toHaveBeenCalledTimes(1);
        expect(plugin.reactRoot).toBeNull();
        expect(document.getElementById('mattermost-authentik-empty-state-card')).toBeNull();
    });

    test('uninitialize cancels pending requestAnimationFrame', () => {
        const origRAF = window.requestAnimationFrame;
        const origCAF = window.cancelAnimationFrame;
        window.requestAnimationFrame = jest.fn().mockReturnValue(42);
        window.cancelAnimationFrame = jest.fn();
        const origMO = window.MutationObserver;
        window.MutationObserver = class {
            observe() {}
            disconnect() {}
        };

        try {
            const plugin = new PluginClass();
            plugin.setupDOMObserver();
            expect(plugin.rafId).toBe(42);

            plugin.uninitialize();
            expect(window.cancelAnimationFrame).toHaveBeenCalledWith(42);
            expect(plugin.rafId).toBeNull();
        } finally {
            window.requestAnimationFrame = origRAF;
            window.cancelAnimationFrame = origCAF;
            window.MutationObserver = origMO;
        }
    });

    test('uninitialize does not clobber fetch wrapper installed by another plugin and passes through when inactive', async () => {
        const origFetch = jest.fn().mockResolvedValue({ ok: true });
        window.fetch = origFetch;

        const plugin = new PluginClass();
        plugin.initialized = true;
        plugin.pluginConfig = { enable_slo: true };
        plugin.redirectTo = jest.fn();
        plugin.store = {
            getState: () => ({
                entities: {
                    users: { currentUserId: 'u1', profiles: { u1: { id: 'u1', auth_service: 'authentik' } } },
                },
            }),
        };
        plugin.setupLogoutInterceptor();
        const ourWrapper = window.fetch;

        const otherPluginWrapper = jest.fn((input, init) => ourWrapper(input, init));
        window.fetch = otherPluginWrapper;

        plugin.uninitialize();

        expect(window.fetch).toBe(otherPluginWrapper);
        await window.fetch('/api/v4/users/logout', { method: 'POST' });
        expect(plugin.redirectTo).not.toHaveBeenCalled();
        expect(origFetch).toHaveBeenCalledWith('/api/v4/users/logout', { method: 'POST' });
    });
});
