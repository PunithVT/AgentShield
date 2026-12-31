// Letters from other alphabets that can pass for Latin ones, plus the
// mathematical and full-width copies of the Latin alphabet.
const LOOK_ALIKE =
  /[\p{Script=Armenian}\p{Script=Cherokee}\p{Script=Coptic}\p{Script=Cyrillic}\p{Script=Deseret}\p{Script=Gothic}\p{Script=Greek}\p{Script=Lisu}\p{Script=Old_Italic}\u{1D400}-\u{1D7FF}\uFF21-\uFF3A\uFF41-\uFF5A]/u;
const LATIN = /\p{Script=Latin}/u;
// JSON escapes come first, so that the "n" of "\n" does not join the next word.
const ESCAPE_OR_WORD = /\\(?:u[0-9a-fA-F]{4}|["\\/bfnrt])|[\p{L}\p{M}\p{N}]+/gu;
// Cyrillic and Greek letters drawn like a Latin one in most fonts.
const TWIN = /[АВЕЅІЈКМНОРСТУХаеорсухіјѕһԁԛԝΑΒΕΖΗΙΚΜΝΟΡΤΥΧοѵ]/u;
const CODE = /[\p{L}\p{M}\p{N}]+(?:[-_][\p{L}\p{M}\p{N}]+)*/gu;
const NON_ASCII_LETTER = /[^\P{L}\p{ASCII}]/u;

export interface TextPart {
  text: string;
  /** The look-alike letters of a suspicious word, otherwise empty. */
  lookAlikes: string[];
}

/**
 * Finds codes such as "C-1002" whose letters all look Latin although some are not.
 * They may hold no real Latin letter, so looking for mixed words would miss them.
 */
function disguisedCodes(text: string): [number, number][] {
  return [...text.matchAll(CODE)]
    .filter(({ 0: code }) => {
      const letters = code.match(/\p{L}/gu) ?? [];
      return (
        /[0-9]/.test(code) &&
        letters.some((letter) => TWIN.test(letter)) &&
        letters.every((letter) => TWIN.test(letter) || LATIN.test(letter))
      );
    })
    .map(({ 0: code, index }) => [index, index + code.length]);
}

/** Separates words that mix Latin letters with look-alikes, and disguised codes. */
export function splitLookAlikes(text: string): TextPart[] {
  const codes = disguisedCodes(text);
  const parts: TextPart[] = [];
  let end = 0;
  for (const { 0: word, index } of text.matchAll(ESCAPE_OR_WORD)) {
    if (word.startsWith("\\") || !LOOK_ALIKE.test(word)) continue;
    const letters = [...new Set(word)];
    const lookAlikes = letters.filter((letter) => LOOK_ALIKE.test(letter));
    const mixed = letters.some((letter) => LATIN.test(letter) && !LOOK_ALIKE.test(letter));
    if (!mixed && !codes.some(([from, to]) => index >= from && index < to)) continue;
    if (index > end) parts.push({ text: text.slice(end, index), lookAlikes: [] });
    parts.push({ text: word, lookAlikes });
    end = index + word.length;
  }
  if (end < text.length) parts.push({ text: text.slice(end), lookAlikes: [] });
  return parts;
}

/**
 * Whether an email address or URL has letters outside ASCII.
 *
 * A name written wholly in look-alike letters mixes nothing, so it can only be
 * pointed out like this.
 */
export function hasForeignAddress(text: string): boolean {
  return text.split(/[\s"<>\\,;]+/).some((token) => {
    if (!NON_ASCII_LETTER.test(token)) return false;
    const scheme = token.indexOf("://");
    if (scheme >= 0) return NON_ASCII_LETTER.test(token.slice(scheme));
    const at = token.indexOf("@");
    return token.startsWith("www.") || (at > 0 && token.includes(".", at));
  });
}
