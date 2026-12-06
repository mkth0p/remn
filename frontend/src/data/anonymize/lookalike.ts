/**
 * Whether a name imitates one of the organisation's: the same letters once look-alike characters
 * are read as the ones they imitate (rn for m, 0 for o, a Cyrillic а for a), or one typing slip
 * away. An anonymized text must not carry such a name in clear (acrne-corp.fr names the client as
 * surely as acme-corp.fr), and must still say what it imitates.
 */

const CONFUSABLE: Record<string, string> = {
  // Cyrillic
  а: 'a',
  е: 'e',
  о: 'o',
  р: 'p',
  с: 'c',
  х: 'x',
  у: 'y',
  і: 'i',
  ј: 'j',
  ѕ: 's',
  һ: 'h',
  ԁ: 'd',
  ԛ: 'q',
  ԝ: 'w',
  к: 'k',
  м: 'm',
  т: 't',
  в: 'b',
  н: 'h',
  г: 'r',
  // Greek
  α: 'a',
  ο: 'o',
  ν: 'v',
  ι: 'i',
  κ: 'k',
  ρ: 'p',
  τ: 't',
  υ: 'u',
  ε: 'e',
  η: 'n',
  ω: 'w',
  χ: 'x',
  // Latin look-alikes
  ı: 'i',
  ɩ: 'i',
  ł: 'l',
  ø: 'o',
  đ: 'd',
  ß: 'b',
  ɡ: 'g',
  ƒ: 'f',
  // digits and signs read as letters
  '0': 'o',
  '1': 'l',
  '3': 'e',
  '4': 'a',
  '5': 's',
  '7': 't',
  '8': 'b',
  $: 's',
  '|': 'l',
  '!': 'l',
}

/** The letters a reader takes a name for. */
export function skeleton(label: string): string {
  let s = ''
  for (const ch of label.normalize('NFKD').toLowerCase()) {
    if (/\p{M}/u.test(ch)) continue
    s += CONFUSABLE[ch] ?? ch
  }
  // i, l and 1 are one stroke; pairs that read as one letter
  return s.replace(/i/g, 'l').replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/cl/g, 'd')
}

/** Insertions, deletions, substitutions and swaps of neighbours between two words, or max + 1 when more. */
export function editDistance(a: string, b: string, max: number): number {
  if (Math.abs(a.length - b.length) > max) return max + 1
  const A = [...a]
  const B = [...b]
  let prev2: number[] = []
  let prev = B.map((_, j) => j + 1)
  prev.unshift(0)
  for (let i = 1; i <= A.length; i++) {
    const row = [i]
    let low = i
    for (let j = 1; j <= B.length; j++) {
      const cost = A[i - 1] === B[j - 1] ? 0 : 1
      let v = Math.min(prev[j] + 1, row[j - 1] + 1, prev[j - 1] + cost)
      if (i > 1 && j > 1 && A[i - 1] === B[j - 2] && A[i - 2] === B[j - 1]) v = Math.min(v, prev2[j - 2] + 1)
      row.push(v)
      if (v < low) low = v
    }
    if (low > max) return max + 1
    prev2 = prev
    prev = row
  }
  return prev[B.length]
}

/** xn--… read as the name a browser shows (RFC 3492); the label itself when it is not one. */
export function punycodeToUnicode(label: string): string {
  if (!/^xn--/i.test(label)) return label
  const input = label.slice(4).toLowerCase()
  const out: number[] = []
  const d = input.lastIndexOf('-')
  if (d > 0) for (const ch of input.slice(0, d)) out.push(ch.codePointAt(0)!)
  let n = 128
  let i = 0
  let bias = 72
  let at = d > 0 ? d + 1 : 0
  const adapt = (delta: number, points: number, first: boolean) => {
    delta = first ? Math.floor(delta / 700) : delta >> 1
    delta += Math.floor(delta / points)
    let k = 0
    for (; delta > 455; k += 36) delta = Math.floor(delta / 35)
    return k + Math.floor((36 * delta) / (delta + 38))
  }
  while (at < input.length) {
    const old = i
    for (let w = 1, k = 36; ; k += 36) {
      if (at >= input.length) return label
      const c = input.charCodeAt(at++)
      const digit = c >= 48 && c <= 57 ? c - 22 : c >= 97 && c <= 122 ? c - 97 : -1
      if (digit < 0) return label
      i += digit * w
      const t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias
      if (digit < t) break
      w *= 36 - t
      if (w > 0x7fffffff) return label
    }
    bias = adapt(i - old, out.length + 1, old === 0)
    n += Math.floor(i / (out.length + 1))
    i %= out.length + 1
    if (n > 0x10ffff) return label
    out.splice(i++, 0, n)
  }
  try {
    return String.fromCodePoint(...out)
  } catch {
    return label
  }
}

export interface OrgNames {
  /** skeleton -> the organisation's word */
  bySkeleton: Map<string, string>
  words: string[]
}

export function orgNames(words: Iterable<string>): OrgNames {
  const out: OrgNames = { bySkeleton: new Map(), words: [] }
  for (const w of words) {
    // a short name is one slip away from too many words to tell an imitation from a neighbour
    if ([...w].length < 4) continue
    out.words.push(w)
    if (!out.bySkeleton.has(skeleton(w))) out.bySkeleton.set(skeleton(w), w)
  }
  return out
}

/**
 * The organisation's word a name imitates, or null: read the same once look-alike characters are
 * resolved, or one slip away for a name of five letters or more (two from ten). The word itself is
 * not an imitation of itself.
 */
export function resembles(label: string, org: OrgNames): string | null {
  const name = punycodeToUnicode(label).normalize('NFC').toLowerCase()
  if ([...name].length < 4) return null
  if (org.words.includes(name)) return null
  const sk = skeleton(name)
  const same = org.bySkeleton.get(sk)
  if (same) return same
  for (const w of org.words) {
    const len = [...w].length
    const max = len >= 10 ? 2 : len >= 5 ? 1 : 0
    if (!max) continue
    if (editDistance(sk, skeleton(w), max) <= max) return w
  }
  return null
}
