'use strict';

const cose = require('cose-js');
const cbor = require('cbor');
const { readStdin } = require('./common');

function buildVerifier(jwk) {
  if (!jwk) {
    throw new Error('missing key_jwk');
  }
  if (jwk.kty === 'EC') {
    return {
      key: {
        x: Buffer.from(jwk.x, 'base64url'),
        y: Buffer.from(jwk.y, 'base64url'),
        kid: jwk.kid,
      },
    };
  }
  // Pass OKP/other keys through so cose-js produces its genuine library error.
  return {
    key: {
      x: Buffer.from(jwk.x || '', 'base64url'),
      kid: jwk.kid,
    },
  };
}

function getHeaderParam(headerMap, key) {
  if (!headerMap) return undefined;
  if (headerMap instanceof Map) {
    return headerMap.get(key);
  }
  if (typeof headerMap === 'object' && Object.prototype.hasOwnProperty.call(headerMap, String(key))) {
    return headerMap[String(key)];
  }
  return undefined;
}

function extractHeaders(rawBuf) {
  try {
    let obj = cbor.decodeFirstSync(rawBuf);
    if (obj instanceof cbor.Tagged) {
      obj = obj.value;
    }
    if (!Array.isArray(obj) || obj.length !== 4) {
      return { parsedAlg: '', parsedKid: '' };
    }
    const [pRaw, uMap] = obj;
    const pMap = pRaw && pRaw.length ? cbor.decodeFirstSync(pRaw) : null;

    // Mirror cose-js getCommonParameter(p, u, param): protected first, fallback to unprotected.
    let alg = getHeaderParam(pMap, 1);
    if (alg === undefined) {
      alg = getHeaderParam(uMap, 1);
    }

    let kid = getHeaderParam(pMap, 4);
    if (kid === undefined) {
      kid = getHeaderParam(uMap, 4);
    }

    const parsedAlg = alg !== undefined ? String(alg) : '';
    let parsedKid = '';
    if (Buffer.isBuffer(kid) || kid instanceof Uint8Array) {
      parsedKid = Buffer.from(kid).toString('hex');
    } else if (kid !== undefined) {
      parsedKid = String(kid);
    }

    return { parsedAlg, parsedKid };
  } catch (_) {
    return { parsedAlg: '', parsedKid: '' };
  }
}

async function main() {
  const input = await readStdin();
  const reqs = JSON.parse(input);
  const results = [];

  for (const req of reqs) {
    let rawBuf;
    try {
      rawBuf = Buffer.from(req.input_hex, 'hex');
    } catch (err) {
      results.push({ id: req.id, status: 'ERROR', error: 'invalid input_hex: ' + err.message });
      continue;
    }

    if (req.key_jwk && req.key_jwk.alg === 'EdDSA') {
      results.push({
        id: req.id,
        status: 'UNSUPPORTED',
        error: 'EdDSA (-8) is not supported by cose-js',
      });
      continue;
    }

    let verifier;
    try {
      verifier = buildVerifier(req.key_jwk);
    } catch (err) {
      results.push({ id: req.id, status: 'ERROR', error: err.message });
      continue;
    }

    try {
      const plaintext = cose.sign.verifySync(rawBuf, verifier, {
        defaultType: cose.sign.Sign1Tag,
      });
      const { parsedAlg, parsedKid } = extractHeaders(rawBuf);
      results.push({
        id: req.id,
        status: 'ACCEPT',
        parsed_alg: parsedAlg,
        parsed_kid: parsedKid,
        payload_hex: Buffer.from(plaintext).toString('hex'),
      });
    } catch (err) {
      results.push({
        id: req.id,
        status: 'REJECT',
        error: err && err.message ? err.message : String(err),
      });
    }
  }

  process.stdout.write(JSON.stringify(results));
}

main().catch((err) => {
  process.stderr.write(String(err && err.stack ? err.stack : err) + '\n');
  process.exit(1);
});
