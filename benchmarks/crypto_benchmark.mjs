/**
 * Real Web Crypto API encryption & decryption benchmark across 1, 5, 10, 25, and 50 MiB payloads.
 * Measures actual AES-256-GCM + RSA-OAEP-3072 key wrapping timings and Node/V8 heap delta.
 */
import { webcrypto } from "node:crypto";
import { performance } from "node:perf_hooks";

const subtle = webcrypto.subtle;
const SIZES_MIB = [1, 5, 10, 25, 50];

function randomFilledBuffer(bytes) {
  const buf = new Uint8Array(bytes);
  // crypto.getRandomValues has a 65536-byte per-call limit
  const chunk = 65536;
  for (let offset = 0; offset < bytes; offset += chunk) {
    const len = Math.min(chunk, bytes - offset);
    webcrypto.getRandomValues(buf.subarray(offset, offset + len));
  }
  return buf;
}

async function main() {
  const keyPair = await subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: 3072,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["encrypt", "decrypt", "wrapKey", "unwrapKey"]
  );

  const results = [];

  for (const mib of SIZES_MIB) {
    const sizeBytes = mib * 1024 * 1024;
    const plaintext = randomFilledBuffer(sizeBytes);
    const nonce = webcrypto.getRandomValues(new Uint8Array(12));
    const aad = new TextEncoder().encode("zerovault:ZV1:body");

    const memBefore = process.memoryUsage().heapUsed;
    const tEncStart = performance.now();

    const aesKey = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, [
      "encrypt",
      "decrypt",
    ]);
    const ciphertext = await subtle.encrypt(
      { name: "AES-GCM", iv: nonce, additionalData: aad },
      aesKey,
      plaintext
    );
    const wrappedKey = await subtle.wrapKey("raw", aesKey, keyPair.publicKey, {
      name: "RSA-OAEP",
    });

    const tEncEnd = performance.now();
    const memAfterEnc = process.memoryUsage().heapUsed;

    const tDecStart = performance.now();
    const unwrappedKey = await subtle.unwrapKey(
      "raw",
      wrappedKey,
      keyPair.privateKey,
      { name: "RSA-OAEP" },
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );
    const decrypted = await subtle.decrypt(
      { name: "AES-GCM", iv: nonce, additionalData: aad },
      unwrappedKey,
      ciphertext
    );
    const tDecEnd = performance.now();

    results.push({
      size_mib: mib,
      size_bytes: sizeBytes,
      ciphertext_bytes: ciphertext.byteLength,
      decrypted_bytes: decrypted.byteLength,
      encrypt_and_wrap_ms: Number((tEncEnd - tEncStart).toFixed(2)),
      decrypt_and_unwrap_ms: Number((tDecEnd - tDecStart).toFixed(2)),
      encrypt_throughput_mib_s: Number((mib / ((tEncEnd - tEncStart) / 1000)).toFixed(2)),
      decrypt_throughput_mib_s: Number((mib / ((tDecEnd - tDecStart) / 1000)).toFixed(2)),
      heap_delta_mib: Number(((memAfterEnc - memBefore) / (1024 * 1024)).toFixed(2)),
    });
  }

  console.log(JSON.stringify({ runtime: `Node ${process.version}`, results }, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
