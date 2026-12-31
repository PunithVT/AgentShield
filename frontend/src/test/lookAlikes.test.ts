import { expect, test } from "vitest";

import { hasForeignAddress, splitLookAlikes } from "../lookAlikes";

const marked = (text: string): string[] =>
  splitLookAlikes(text)
    .filter((part) => part.lookAlikes.length > 0)
    .map((part) => part.text);

test.each([
  ["Cyrillic", "p\u0430ypal"],
  ["Greek", "g\u03BFogle"],
  ["Armenian", "g\u0585ogle"],
  ["Cherokee", "\u13AAlice"],
  ["mathematical", "\u{1D5BA}lice"],
  ["full-width", "\uFF41lice"],
])("marks %s letters in a Latin word", (_, word) => {
  expect(marked(`to ${word}, bob`)).toEqual([word]);
});

test.each([
  ["\u0421-1002", "\u0421"],
  ["INV-7-\u0410", "\u0410"],
  ["\u0410123\u0412\u0421", "\u0410123\u0412\u0421"],
  ["\\n\u0421-1002", "\u0421"],
])("marks a look-alike letter in the code %s", (text, word) => {
  expect(marked(text)).toEqual([word]);
});

test("leaves ordinary codes and Russian text with numbers alone", () => {
  expect(marked("C-1002 дом-5 кв12 с 5 до 10 а также 2026-12-31 नमस्ते-5")).toEqual([]);
});

test("keeps the text and leaves ordinary words alone", () => {
  const text = "{\"a\": \"नमस्ते мир γειά 日本語Tシャツ café USB-порт\\nмир\\tмир\\u200bмир\"}";
  expect(splitLookAlikes(text)).toEqual([{ text, lookAlikes: [] }]);
  expect(splitLookAlikes("x p\u0430y y").map((part) => part.text).join("")).toBe("x p\u0430y y");
});

test.each([
  ["\u0430\u0435\u0441@company.com", true],
  ["bob@\u043F\u0440\u0438\u043C\u0435\u0440.\u0440\u0444", true],
  ["see https://\u0430\u0440\u0440\u04CF\u0435.com/x", true],
  ["www.\u0430\u0440\u0440\u04CF\u0435.com", true],
  ["мир: bob@company.com https://example.com", false],
  ["привет @мир.", false],
])("notices letters outside ASCII in the address %s", (text, expected) => {
  expect(hasForeignAddress(text)).toBe(expected);
});
