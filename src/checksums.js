const digits = (s) => Array.from(s.replace(/\D/g, ''), Number);

export function luhn(text) {
  const sum = digits(text).reverse().reduce((acc, d, i) => {
    if (i % 2 === 0) return acc + d;
    return acc + (d > 4 ? d * 2 - 9 : d * 2);
  }, 0);
  return sum > 0 && sum % 10 === 0;
}

/** ISO 13616: move the first four characters to the end, A=10..Z=35, mod 97 must be 1. */
export function ibanChecksum(iban) {
  const moved = iban.slice(4) + iban.slice(0, 4);
  let rest = 0;
  for (const ch of moved) rest = Number(`${rest}${parseInt(ch, 36)}`) % 97;
  return rest === 1;
}

const innDigit = (d, weights) => (weights.reduce((sum, w, i) => sum + w * d[i], 0) % 11) % 10;

/** Russian taxpayer number: 10 digits for companies, 12 for people. */
export function inn(text) {
  const d = digits(text);
  if (d.every((x) => x === 0)) return false;
  if (d.length === 10) return innDigit(d, [2, 4, 10, 3, 5, 9, 4, 6, 8]) === d[9];
  if (d.length !== 12) return false;
  return innDigit(d, [7, 2, 4, 10, 3, 5, 9, 4, 6, 8]) === d[10]
    && innDigit(d, [3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8]) === d[11];
}

/** Russian pension insurance number, 9 digits plus a 2-digit checksum. */
export function snils(text) {
  const d = digits(text);
  if (d.length !== 11) return false;
  const sum = d.slice(0, 9).reduce((acc, x, i) => acc + x * (9 - i), 0);
  return sum > 0 && (sum % 101) % 100 === d[9] * 10 + d[10];
}
