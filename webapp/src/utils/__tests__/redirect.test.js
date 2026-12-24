import { getSafeRedirectPath } from '../redirect';

describe('getSafeRedirectPath', () => {
    afterEach(() => {
        window.history.pushState({}, '', '/');
    });

    test('returns / when redirect_to is missing or empty', () => {
        window.history.pushState({}, '', '/login');
        expect(getSafeRedirectPath()).toBe('/');

        window.history.pushState({}, '', '/login?redirect_to=');
        expect(getSafeRedirectPath()).toBe('/');
    });

    test('returns safe relative path with query and hash', () => {
        window.history.pushState({}, '', '/login?redirect_to=%2Fteam%2Fchannels%2Ftown-square%3Ffoo%3Dbar%23msg');
        expect(getSafeRedirectPath()).toBe('/team/channels/town-square?foo=bar#msg');
    });

    test('returns safe same-origin absolute URL as path', () => {
        const sameOrigin = `${window.location.origin}/channels/general?tab=info#top`;
        window.history.pushState({}, '', `/login?redirect_to=${encodeURIComponent(sameOrigin)}`);
        expect(getSafeRedirectPath()).toBe('/channels/general?tab=info#top');
    });

    test('rejects cross-origin URLs', () => {
        window.history.pushState({}, '', `/login?redirect_to=${encodeURIComponent('https://evil.example.com/phish')}`);
        expect(getSafeRedirectPath()).toBe('/');
    });

    test('rejects protocol-relative URLs', () => {
        window.history.pushState({}, '', `/login?redirect_to=${encodeURIComponent('//evil.example.com/path')}`);
        expect(getSafeRedirectPath()).toBe('/');
    });

    test('rejects non-http(s) protocols', () => {
        window.history.pushState({}, '', `/login?redirect_to=${encodeURIComponent('javascript:alert(1)')}`);
        expect(getSafeRedirectPath()).toBe('/');

        window.history.pushState({}, '', `/login?redirect_to=${encodeURIComponent('data:text/html,<script>alert(1)</script>')}`);
        expect(getSafeRedirectPath()).toBe('/');
    });

    test('rejects paths containing backslashes', () => {
        window.history.pushState({}, '', `/login?redirect_to=${encodeURIComponent('/\\evil.example.com')}`);
        expect(getSafeRedirectPath()).toBe('/');
    });

    test('returns / when URL parsing throws', () => {
        const origURL = global.URL;
        global.URL = function ThrowingURL() {
            throw new Error('bad url');
        };
        try {
            window.history.pushState({}, '', '/login?redirect_to=%2Fchannels%2Fgeneral');
            expect(getSafeRedirectPath()).toBe('/');
        } finally {
            global.URL = origURL;
        }
    });
});
