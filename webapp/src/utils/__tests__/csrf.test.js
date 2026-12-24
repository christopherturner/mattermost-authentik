/**
 * @jest-environment node
 */
import { getCsrfToken } from '../csrf';

describe('getCsrfToken', () => {
    afterEach(() => {
        delete global.document;
    });

    test('returns empty string when document is undefined', () => {
        delete global.document;
        expect(getCsrfToken()).toBe('');
    });

    test('returns empty string when MMCSRF cookie is absent', () => {
        global.document = { cookie: 'OTHER=value; SESSION=xyz' };
        expect(getCsrfToken()).toBe('');
    });

    test('extracts MMCSRF token when present with other cookies and whitespace', () => {
        global.document = { cookie: 'OTHER=value;  MMCSRF=abc123def456; FOO=bar' };
        expect(getCsrfToken()).toBe('abc123def456');
    });

    test('preserves = characters inside token value', () => {
        global.document = { cookie: 'MMCSRF=tok==with==eq; OTHER=1' };
        expect(getCsrfToken()).toBe('tok==with==eq');
    });
});
