import React from 'react';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import RedirectURIHelper from '../RedirectURIHelper';

describe('RedirectURIHelper', () => {
    beforeEach(() => {
        Object.assign(navigator, {
            clipboard: {
                writeText: jest.fn().mockResolvedValue(undefined),
            },
        });
    });

    test('renders callback and back-channel logout URLs and copies on click', async () => {
        render(<RedirectURIHelper />);

        const callbackInput = screen.getByLabelText('Redirect URI (OAuth2 Callback)');
        const backchannelInput = screen.getByLabelText('Back-Channel Logout URI (Optional, for OIDC SLO)');

        expect(callbackInput.value).toMatch(/\/plugins\/io\.christopherturner\.mattermost-authentik\/oauth2\/callback$/);
        expect(backchannelInput.value).toMatch(/\/plugins\/io\.christopherturner\.mattermost-authentik\/oauth2\/backchannel-logout$/);

        const copyButtons = screen.getAllByRole('button', { name: 'Copy' });
        expect(copyButtons).toHaveLength(2);

        fireEvent.click(copyButtons[0]);

        await waitFor(() => {
            expect(navigator.clipboard.writeText).toHaveBeenCalledWith(callbackInput.value);
            expect(screen.getByRole('button', { name: 'Copied!' })).toBeTruthy();
        });
    });

    test('clears pending copy timeout on unmount', async () => {
        const clearTimeoutSpy = jest.spyOn(global, 'clearTimeout');
        const { unmount } = render(<RedirectURIHelper />);

        const copyButtons = screen.getAllByRole('button', { name: 'Copy' });
        fireEvent.click(copyButtons[0]);

        await waitFor(() => {
            expect(screen.getByRole('button', { name: 'Copied!' })).toBeTruthy();
        });

        unmount();
        expect(clearTimeoutSpy).toHaveBeenCalled();
        clearTimeoutSpy.mockRestore();
    });
});
