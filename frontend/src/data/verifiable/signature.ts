/**
 * The signature of a report file: ECDSA on P-256 with SHA-256 (FIPS 186-5), by the browser's own
 * WebCrypto. The file keeps it in DER, as openssl and every other tool reads it; WebCrypto takes the
 * two numbers side by side.
 */
import { toHex } from './format'

const ALGORITHM = { name: 'ECDSA', namedCurve: 'P-256' } as const
const HASH = { name: 'ECDSA', hash: 'SHA-256' } as const
type Bytes = Uint8Array<ArrayBuffer>

export function rawToDer(raw: Uint8Array): Bytes {
  const int = (b: Uint8Array) => {
    let i = 0
    while (i < b.length - 1 && b[i] === 0) i++
    const v = b[i] & 0x80 ? [0, ...b.subarray(i)] : [...b.subarray(i)]
    return [2, v.length, ...v]
  }
  const body = [...int(raw.subarray(0, 32)), ...int(raw.subarray(32))]
  return new Uint8Array([0x30, body.length, ...body])
}

/** null when it is not the DER of two P-256 numbers */
export function derToRaw(der: Uint8Array): Bytes | null {
  if (der[0] !== 0x30 || der[1] !== der.length - 2 || der.length > 72) return null
  const out = new Uint8Array(64)
  let at = 2
  for (const end of [32, 64]) {
    if (der[at] !== 2) return null
    const n = der[at + 1]
    let v = der.subarray(at + 2, at + 2 + n)
    if (!n || v.length !== n || v[0] & 0x80) return null
    if (v[0] === 0) v = v.subarray(1)
    if (v.length > 32) return null
    out.set(v, end - v.length)
    at += 2 + n
  }
  return at === der.length ? out : null
}

/** SHA-256 of the public key (SubjectPublicKeyInfo): `openssl pkey -pubin -outform DER | openssl dgst -sha256` prints the same. */
export async function fingerprintOf(publicKey: Bytes): Promise<string> {
  return toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', publicKey)))
}

export async function sign(privateKey: CryptoKey, bytes: Bytes): Promise<Bytes> {
  return rawToDer(new Uint8Array(await crypto.subtle.sign(HASH, privateKey, bytes)))
}

export async function verify(publicKey: Bytes, signature: Uint8Array, bytes: Bytes): Promise<boolean> {
  const raw = derToRaw(signature)
  if (!raw) return false
  try {
    const key = await crypto.subtle.importKey('spki', publicKey, ALGORITHM, false, ['verify'])
    return await crypto.subtle.verify(HASH, key, raw, bytes)
  } catch {
    return false
  }
}

/** A fingerprint as it is read aloud or compared: groups of four. */
export const spaced = (hex: string) => hex.replace(/(.{4})(?=.)/g, '$1 ')
/** The same fingerprint however it was typed or copied: spaces, colons, capitals, a "SHA256:" in front. */
export const sameFingerprint = (a: string, b: string) => {
  const norm = (s: string) =>
    s
      .toLowerCase()
      .replace(/^\s*sha-?256\s*[:=]/, '')
      .replace(/[^0-9a-z]/g, '')
  return norm(a).length === 64 && norm(a) === norm(b)
}
