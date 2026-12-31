import { Fragment } from "react";

import { splitLookAlikes } from "./lookAlikes";

// Control, formatting and other invisible characters. Line breaks, tabs and
// ordinary spaces are left alone.
const HIDDEN = /([\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Zs}\p{DI}])/u;
const ORDINARY = /[\n\t ]/;
/** Enough for real words. A made-up one could hold hundreds. */
const CODES_SHOWN = 6;

function codePoint(character: string): string {
  const code = character.codePointAt(0) ?? 0;
  return `U+${code.toString(16).toUpperCase().padStart(4, "0")}`;
}

interface Props {
  text: string;
  markLookAlikes?: boolean;
}

/**
 * Untrusted text from the server.
 *
 * Invisible characters can reorder or disguise what the operator reads, so they
 * are shown as their code points. With `markLookAlikes`, words that mix Latin
 * letters with look-alikes are marked too.
 */
export function ServerText({ text, markLookAlikes = false }: Props) {
  const parts: { text: string; hidden: boolean }[] = [];
  for (const part of text.split(HIDDEN)) {
    const hidden = HIDDEN.test(part) && !ORDINARY.test(part);
    const last = parts.at(-1);
    if (hidden) parts.push({ text: codePoint(part), hidden });
    else if (last && !last.hidden) last.text += part;
    else parts.push({ text: part, hidden });
  }
  return (
    <bdi>
      {parts.map((part, index) =>
        part.hidden ? (
          <mark key={index} className="hidden-character" title="Invisible character">
            {part.text}
          </mark>
        ) : (
          <Fragment key={index}>
            {markLookAlikes ? <MarkedText text={part.text} /> : part.text}
          </Fragment>
        ),
      )}
    </bdi>
  );
}

function MarkedText({ text }: { text: string }) {
  return splitLookAlikes(text).map(({ text: part, lookAlikes }, index) =>
    lookAlikes.length === 0 ? (
      <Fragment key={index}>{part}</Fragment>
    ) : (
      <mark key={index} className="look-alike" title="Has letters from another alphabet that look like A to Z">
        {part}
        <span className="hidden-character">
          {lookAlikes.slice(0, CODES_SHOWN).map(codePoint).join(" ")}
          {lookAlikes.length > CODES_SHOWN && ` and ${lookAlikes.length - CODES_SHOWN} more`}
        </span>
      </mark>
    ),
  );
}
