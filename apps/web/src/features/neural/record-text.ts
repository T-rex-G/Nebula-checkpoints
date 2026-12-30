/*
 * A name or a sentence that somebody else wrote -- a file, a package, a repository, a finding -- as Neural shows it. No
 * DOM here.
 *
 * Unicode has characters that are not seen and that change what is: some turn the direction of what follows, so that
 * "gnp.js" reads as "sj.png", others take no room, so that two names look like one. Each is shown as its number, in its
 * place. What a reader copies, and what the page asks the service for, is the record's own text and not this one.
 */

/* Direction marks and isolates, characters of no width, and control characters but the tab and the line break: "a\u202Eb" has one, "a b" and "مشروع" have none.
   https://regex101.com/?flavor=javascript&flags=gu&regex=%5B%5Cu061C%5Cu200B-%5Cu200F%5Cu202A-%5Cu202E%5Cu2060-%5Cu2069%5CuFEFF%5Cu0000-%5Cu0008%5Cu000B-%5Cu001F%5Cu007F-%5Cu009F%5D&testString=a%20b */
const UNSEEN = /[\u061C\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF\u0000-\u0008\u000B-\u001F\u007F-\u009F]/gu;
const HEX = 16;
const DIGITS = 4;
export const readable = (text: string): string =>
  text.replace(UNSEEN, one => `\u2039U+${(one.codePointAt(0) ?? 0).toString(HEX).toUpperCase().padStart(DIGITS, '0')}\u203A`);

/* What stands where a record has no name: a card with nothing on it would look like a fault of the page. */
export const NAMELESS = 'No name recorded';
export const nameFor = (label: string): string => readable(label).trim() || NAMELESS;
