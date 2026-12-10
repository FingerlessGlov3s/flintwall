// The core counts a text's length in bytes of UTF-8 (schema.String's "must be at most N bytes"), so the page counts
// the same way wherever it checks a length the core will check (A-4378): a name of 33 two-byte letters is 66 bytes,
// over a 64-byte limit, though it is 33 characters.
const enc = new TextEncoder();
export const utf8Len = (s: string): number => enc.encode(s).length;
