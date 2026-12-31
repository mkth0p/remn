/**
 * The key reports are signed with. It is kept in this browser as a WebCrypto key that cannot be
 * read back, by this application or by a script in its page: it signs, and it can be deleted. It
 * belongs to no case, so no case bundle carries it, and nothing prints it.
 */
import { getDb } from '../../db/schema'
import { fingerprintOf } from './signature'
import { fromBase64 } from './format'

const KEY = 'signing-key'
const ALGORITHM = { name: 'ECDSA', namedCurve: 'P-256' } as const

export interface SigningKey {
  privateKey: CryptoKey
  publicKey: Uint8Array<ArrayBuffer>
  fingerprint: string
  /** who signs, as the reader is told */
  signer: string
  createdAt: number
  origin: 'created' | 'imported'
}

/** WebCrypto is there only on HTTPS and on this machine's own address. */
export const canSign = () => typeof crypto !== 'undefined' && !!crypto.subtle

async function keep(key: Omit<SigningKey, 'fingerprint'>): Promise<SigningKey> {
  const full = { ...key, fingerprint: await fingerprintOf(key.publicKey) }
  await getDb().kv.put({ key: KEY, value: full })
  return full
}

export async function loadSigningKey(): Promise<SigningKey | null> {
  return ((await getDb().kv.get(KEY))?.value as SigningKey | undefined) ?? null
}

export async function createSigningKey(signer: string): Promise<SigningKey> {
  const pair = await crypto.subtle.generateKey(ALGORITHM, false, ['sign', 'verify'])
  const publicKey = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey))
  return keep({ privateKey: pair.privateKey, publicKey, signer, createdAt: Date.now(), origin: 'created' })
}

/** A P-256 private key in PEM (PKCS #8), as `openssl genpkey` writes it. */
export async function readPrivateKey(pem: string): Promise<Pick<SigningKey, 'privateKey' | 'publicKey'>> {
  if (/BEGIN ENCRYPTED PRIVATE KEY|Proc-Type: 4,ENCRYPTED/.test(pem))
    throw new Error('the key is protected by a passphrase: remove it first (openssl pkey -in key.pem -out plain.pem), and delete that copy afterwards')
  if (/BEGIN EC PRIVATE KEY/.test(pem)) throw new Error('the key is in the older EC form: convert it first (openssl pkcs8 -topk8 -nocrypt -in key.pem -out key8.pem)')
  const body = /-----BEGIN PRIVATE KEY-----([A-Za-z0-9+/=\s]+)-----END PRIVATE KEY-----/.exec(pem)?.[1]
  if (!body) throw new Error('no private key in this file: a PEM file with BEGIN PRIVATE KEY is expected')
  let readable: CryptoKey
  const der = fromBase64(body.replace(/\s+/g, ''))
  try {
    readable = await crypto.subtle.importKey('pkcs8', der, ALGORITHM, true, ['sign'])
  } catch (e) {
    throw new Error('this is not a P-256 key: make one with openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256', { cause: e })
  }
  const { kty, crv, x, y } = await crypto.subtle.exportKey('jwk', readable)
  const pub = await crypto.subtle.importKey('jwk', { kty, crv, x, y }, ALGORITHM, true, ['verify'])
  return {
    // imported again as a key that cannot be read back
    privateKey: await crypto.subtle.importKey('pkcs8', der, ALGORITHM, false, ['sign']),
    publicKey: new Uint8Array(await crypto.subtle.exportKey('spki', pub)),
  }
}

export async function importSigningKey(pem: string, signer: string): Promise<SigningKey> {
  return keep({ ...(await readPrivateKey(pem)), signer, createdAt: Date.now(), origin: 'imported' })
}

export async function renameSigner(signer: string): Promise<void> {
  const key = await loadSigningKey()
  if (key) await getDb().kv.put({ key: KEY, value: { ...key, signer } })
}

export async function forgetSigningKey(): Promise<void> {
  await getDb().kv.delete(KEY)
}
