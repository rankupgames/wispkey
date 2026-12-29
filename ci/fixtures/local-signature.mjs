// Exercise the packaged CLI and its real checksum file with an in-memory test key.
import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync, sign, verify } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { basename } from 'node:path'

const [, , archivePath, manifestPath] = process.argv
const archive = readFileSync(archivePath)
const manifest = readFileSync(manifestPath)
const { privateKey, publicKey } = generateKeyPairSync('ed25519')
const signature = sign(null, manifest, privateKey)

function accepts(bytes, checksums, proof, trusted) {
  if (!verify(null, checksums, trusted, proof)) return false
  const sha256 = createHash('sha256').update(bytes).digest('hex')
  return checksums.equals(Buffer.from(`${sha256}  ${basename(archivePath)}\n`))
}

assert.ok(accepts(archive, manifest, signature, publicKey))
assert.ok(!accepts(archive, manifest, signature, generateKeyPairSync('ed25519').publicKey))
assert.ok(!accepts(archive.subarray(1), manifest, signature, publicKey))
assert.ok(!accepts(archive, manifest.subarray(1), signature, publicKey))
signature[0] ^= 1
assert.ok(!accepts(archive, manifest, signature, publicKey))
