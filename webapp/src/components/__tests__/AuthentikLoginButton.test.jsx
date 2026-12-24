import React from 'react';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import AuthentikLoginButton from '../AuthentikLoginButton';

describe('AuthentikLoginButton', () => {
    const origUserAgent = window.navigator.userAgent;

    beforeEach(() => {
        global.fetch = jest.fn();
    });

    afterEach(() => {
        jest.resetAllMocks();
        window.history.pushState({}, '', '/');
        Object.defineProperty(window.navigator, 'userAgent', {
            value: origUserAgent,
            configurable: true,
        });
    });

    test('renders configured login button when plugin is enabled', async () => {
        global.fetch.mockResolvedValueOnce({
            ok: true,
            json: async () => ({
                enable: true,
                button_text: 'Sign in with Authentik SSO',
                button_color: '#123456',
            }),
        });

        render(<AuthentikLoginButton />);

        const button = await screen.findByRole('button', { name: /Sign in with Authentik SSO/i });
        expect(button).toBeTruthy();
        expect(button.style.backgroundColor).toBe('rgb(18, 52, 86)');
    });

    test('renders nothing when plugin is disabled', async () => {
        global.fetch.mockResolvedValueOnce({
            ok: true,
            json: async () => ({
                enable: false,
            }),
        });

        const { container } = render(<AuthentikLoginButton />);

        await waitFor(() => {
            expect(global.fetch).toHaveBeenCalledTimes(1);
        });
        expect(container.firstChild).toBeNull();
    });

    test('opens popup with popup=1 when clicked inside Electron Desktop App', async () => {
        Object.defineProperty(window.navigator, 'userAgent', {
            value: 'Mozilla/5.0 Mattermost/5.10.0 Electron/31.0.0',
            configurable: true,
        });
        const openSpy = jest.spyOn(window, 'open').mockReturnValue({ closed: false });

        global.fetch.mockResolvedValueOnce({
            ok: true,
            json: async () => ({
                enable: true,
                button_text: 'Log in with Authentik',
            }),
        });

        window.history.pushState({}, '', '/login?redirect_to=%2Fchannels%2Ftown-square');
        render(<AuthentikLoginButton />);

        const button = await screen.findByRole('button', { name: /Log in with Authentik/i });
        fireEvent.click(button);

        expect(openSpy).toHaveBeenCalledWith(
            '/plugins/io.christopherturner.mattermost-authentik/oauth2/connect?return_to=%2Fchannels%2Ftown-square&popup=1',
            'authentik_login',
            'width=520,height=680',
        );
        openSpy.mockRestore();
    });

    test('redirects on mattermost_authentik_login storage event', async () => {
        global.fetch.mockResolvedValueOnce({
            ok: true,
            json: async () => ({ enable: true }),
        });

        window.history.pushState({}, '', '/login?redirect_to=%2Fchannels%2Fgeneral');
        const implSym = Object.getOwnPropertySymbols(window.location).find((s) => s.description === 'impl');
        const locationImpl = window.location[implSym];
        const assignSpy = jest.spyOn(locationImpl, 'assign').mockImplementation(() => {});

        try {
            render(<AuthentikLoginButton />);
            await waitFor(() => {
                expect(global.fetch).toHaveBeenCalledTimes(1);
            });

            // Ignore unrelated storage keys
            window.dispatchEvent(new StorageEvent('storage', { key: 'other_key', newValue: '123' }));
            expect(assignSpy).not.toHaveBeenCalled();

            window.dispatchEvent(new StorageEvent('storage', { key: 'mattermost_authentik_login', newValue: '123456' }));
            expect(assignSpy).toHaveBeenCalledWith('/channels/general');
        } finally {
            assignSpy.mockRestore();
        }
    });

    test('renders nothing when config fetch fails', async () => {
        const debugSpy = jest.spyOn(console, 'debug').mockImplementation(() => {});
        global.fetch.mockRejectedValueOnce(new Error('network error'));

        const { container } = render(<AuthentikLoginButton />);

        await waitFor(() => {
            expect(global.fetch).toHaveBeenCalledTimes(1);
            expect(debugSpy).toHaveBeenCalled();
        });
        expect(container.firstChild).toBeNull();
        debugSpy.mockRestore();
    });
});
