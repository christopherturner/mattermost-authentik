import React from 'react';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import LDAPAccountManager from '../LDAPAccountManager';

describe('LDAPAccountManager', () => {
    beforeEach(() => {
        global.fetch = jest.fn();
        document.cookie = 'MMCSRF=test-csrf-token';
    });

    afterEach(() => {
        jest.resetAllMocks();
    });

    test('loads LDAP users and unlocks a single user', async () => {
        global.fetch
            .mockResolvedValueOnce({
                ok: true,
                json: async () => ({
                    count: 1,
                    users: [{ id: 'u1', username: 'ldap.user', email: 'ldap@example.com', first_name: 'LDAP', last_name: 'User' }],
                }),
            })
            .mockResolvedValueOnce({
                ok: true,
                json: async () => ({ success: true, unlocked: 1, failed: [] }),
            })
            .mockResolvedValueOnce({
                ok: true,
                json: async () => ({ count: 0, users: [] }),
            });

        render(<LDAPAccountManager />);

        expect(await screen.findByText('ldap.user')).toBeTruthy();

        fireEvent.click(screen.getByRole('button', { name: 'Unlock' }));

        await waitFor(() => {
            expect(global.fetch).toHaveBeenCalledWith(
                '/plugins/io.christopherturner.mattermost-authentik/api/v1/admin/unlock-ldap',
                expect.objectContaining({
                    method: 'POST',
                    body: JSON.stringify({ user_ids: ['u1'] }),
                })
            );
        });

        expect(await screen.findByText(/No LDAP-locked accounts detected/i)).toBeTruthy();
    });

    test('reports failure when unlock returns 0 unlocked and non-empty failed list', async () => {
        global.fetch
            .mockResolvedValueOnce({
                ok: true,
                json: async () => ({
                    count: 1,
                    users: [{ id: 'u1', username: 'ldap.user', email: 'ldap@example.com' }],
                }),
            })
            .mockResolvedValueOnce({
                ok: true,
                json: async () => ({ success: true, unlocked: 0, failed: ['u1'] }),
            })
            .mockResolvedValueOnce({
                ok: true,
                json: async () => ({
                    count: 1,
                    users: [{ id: 'u1', username: 'ldap.user', email: 'ldap@example.com' }],
                }),
            });

        render(<LDAPAccountManager />);
        expect(await screen.findByText('ldap.user')).toBeTruthy();
        fireEvent.click(screen.getByRole('button', { name: 'Unlock' }));

        expect(await screen.findByText(/Failed to unlock 1 account\(s\)/i)).toBeTruthy();
        expect(screen.queryByText(/Successfully unlocked/i)).toBeNull();
    });

    test('deactivates a single user', async () => {
        global.fetch
            .mockResolvedValueOnce({
                ok: true,
                json: async () => ({
                    count: 1,
                    users: [{ id: 'u1', username: 'ldap.user', email: 'ldap@example.com' }],
                }),
            })
            .mockResolvedValueOnce({
                ok: true,
                json: async () => ({ success: true, deactivated: 1, failed: [] }),
            })
            .mockResolvedValueOnce({
                ok: true,
                json: async () => ({ count: 0, users: [] }),
            });

        render(<LDAPAccountManager />);
        expect(await screen.findByText('ldap.user')).toBeTruthy();
        fireEvent.click(screen.getByRole('button', { name: 'Deactivate' }));

        await waitFor(() => {
            expect(global.fetch).toHaveBeenCalledWith(
                '/plugins/io.christopherturner.mattermost-authentik/api/v1/admin/deactivate-ldap',
                expect.objectContaining({
                    method: 'POST',
                    body: JSON.stringify({ user_ids: ['u1'] }),
                })
            );
        });
        expect(await screen.findByText(/Successfully deactivated 1 account\(s\)/i)).toBeTruthy();
    });

    test('handles bulk unlock and deactivate with window.confirm', async () => {
        const confirmSpy = jest.spyOn(window, 'confirm');
        try {
            // Bulk unlock cancelled
            global.fetch.mockResolvedValueOnce({
                ok: true,
                json: async () => ({
                    count: 2,
                    users: [
                        { id: 'u1', username: 'ldap.one', email: 'one@example.com' },
                        { id: 'u2', username: 'ldap.two', email: 'two@example.com' },
                    ],
                }),
            });

            render(<LDAPAccountManager />);
            expect(await screen.findByText('ldap.one')).toBeTruthy();

            confirmSpy.mockReturnValueOnce(false);
            fireEvent.click(screen.getByRole('button', { name: 'Unlock All (2)' }));
            expect(confirmSpy).toHaveBeenCalledTimes(1);
            expect(global.fetch).toHaveBeenCalledTimes(1);

            // Bulk unlock confirmed
            global.fetch
                .mockResolvedValueOnce({
                    ok: true,
                    json: async () => ({ success: true, unlocked: 2, failed: [] }),
                })
                .mockResolvedValueOnce({
                    ok: true,
                    json: async () => ({
                        count: 2,
                        users: [
                            { id: 'u1', username: 'ldap.one', email: 'one@example.com' },
                            { id: 'u2', username: 'ldap.two', email: 'two@example.com' },
                        ],
                    }),
                });
            confirmSpy.mockReturnValueOnce(true);
            fireEvent.click(screen.getByRole('button', { name: 'Unlock All (2)' }));

            await waitFor(() => {
                expect(global.fetch).toHaveBeenCalledWith(
                    '/plugins/io.christopherturner.mattermost-authentik/api/v1/admin/unlock-ldap',
                    expect.objectContaining({
                        method: 'POST',
                        body: JSON.stringify({ user_ids: [] }),
                    })
                );
            });
            expect(await screen.findByText(/Successfully unlocked 2 account\(s\)/i)).toBeTruthy();

            // Bulk deactivate confirmed
            global.fetch
                .mockResolvedValueOnce({
                    ok: true,
                    json: async () => ({ success: true, deactivated: 1, failed: ['u2'] }),
                })
                .mockResolvedValueOnce({
                    ok: true,
                    json: async () => ({
                        count: 1,
                        users: [{ id: 'u2', username: 'ldap.two', email: 'two@example.com' }],
                    }),
                });
            confirmSpy.mockReturnValueOnce(true);
            fireEvent.click(screen.getByRole('button', { name: 'Deactivate All (2)' }));

            await waitFor(() => {
                expect(global.fetch).toHaveBeenCalledWith(
                    '/plugins/io.christopherturner.mattermost-authentik/api/v1/admin/deactivate-ldap',
                    expect.objectContaining({
                        method: 'POST',
                        body: JSON.stringify({ user_ids: [] }),
                    })
                );
            });
            expect(await screen.findByText(/Deactivated 1 account\(s\), but 1 failed/i)).toBeTruthy();
        } finally {
            confirmSpy.mockRestore();
        }
    });

    test('shows error message when loading LDAP users fails with HTTP error', async () => {
        global.fetch.mockResolvedValueOnce({
            ok: false,
            status: 500,
        });

        render(<LDAPAccountManager />);
        expect(await screen.findByText(/Failed to load LDAP accounts: Server returned HTTP 500/i)).toBeTruthy();
    });

    test('shows error message when deactivate fails with HTTP error', async () => {
        global.fetch
            .mockResolvedValueOnce({
                ok: true,
                json: async () => ({
                    count: 1,
                    users: [{ id: 'u1', username: 'ldap.user', email: 'ldap@example.com' }],
                }),
            })
            .mockResolvedValueOnce({
                ok: false,
                status: 403,
            });

        render(<LDAPAccountManager />);
        expect(await screen.findByText('ldap.user')).toBeTruthy();
        fireEvent.click(screen.getByRole('button', { name: 'Deactivate' }));

        expect(await screen.findByText(/Failed to deactivate: HTTP 403/i)).toBeTruthy();
    });
});
