import { createRequire } from 'module';
import { decode as decodeCBOR2 } from 'cbor2';
import common from './common.js';

const require = createRequire(import.meta.url);
const { Fido2Lib } = require('fido2-lib');
const { readStdin } = common;

function b64urlToArrayBuffer(str) {
  const buf = Buffer.from(str, 'base64url');
  return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
}

function classifyError(id, err) {
  const msg = err && err.message ? err.message : String(err);
  // fido2-lib intentionally throws TypeError for some input validation errors
  // (e.g. "expected ... to be ..."), whereas OOB/null-deref crashes have
  // RangeError / "Cannot read properties" / "offset is out of bounds".
  const isRuntimeCrash =
    err instanceof ReferenceError ||
    (err instanceof RangeError && /bounds|out of range|stack|DataView|Invalid typed array/i.test(msg)) ||
    (err instanceof TypeError && /Cannot read propert|Cannot destructure|is not a function|is not iterable|undefined/i.test(msg));

  if (isRuntimeCrash) {
    return { id, status: 'ERROR', error: `CRASH (${err.name}): ${msg}` };
  }
  return { id, status: 'REJECT', error: msg };
}

function extractAlgFromAuthnrData(authnrData) {
  try {
    const rawKey = authnrData && authnrData.get ? authnrData.get('credentialPublicKeyCose') : null;
    if (!rawKey) return '';
    const decoded = decodeCBOR2(new Uint8Array(rawKey));
    if (decoded instanceof Map && decoded.has(3)) return String(decoded.get(3));
    if (decoded && typeof decoded === 'object' && Object.prototype.hasOwnProperty.call(decoded, '3')) {
      return String(decoded['3']);
    }
  } catch (_) {}
  return '';
}

async function handleAttestation(req) {
  const wa = req.webauthn_input;
  if (!wa) {
    return { id: req.id, status: 'ERROR', error: 'missing webauthn_input' };
  }

  try {
    const f2l = new Fido2Lib({
      rpId: wa.rp_id,
      rpName: 'CoseLimbo RP',
      cryptoParams: [-7, -8, -257],
    });

    const rawIdAB = b64urlToArrayBuffer(wa.credential_id);
    const clientRes = {
      id: rawIdAB,
      rawId: rawIdAB,
      response: {
        clientDataJSON: wa.client_data_json_b64,
        attestationObject: wa.attestation_object_b64,
      },
    };

    const expectations = {
      challenge: wa.challenge,
      origin: wa.origin,
      factor: 'either',
      userVerification: wa.require_uv ? 'required' : 'discouraged',
    };

    const res = await f2l.attestationResult(clientRes, expectations);
    const credIdBuf = res.authnrData && res.authnrData.get('credId');
    const credID = credIdBuf ? Buffer.from(credIdBuf).toString('base64url') : wa.credential_id;
    const parsedAlg = extractAlgFromAuthnrData(res.authnrData);

    return {
      id: req.id,
      status: 'ACCEPT',
      credential_id: credID,
      parsed_alg: parsedAlg,
    };
  } catch (err) {
    return classifyError(req.id, err);
  }
}

async function handleAssertion(req) {
  const wa = req.webauthn_assertion_input;
  if (!wa) {
    return { id: req.id, status: 'ERROR', error: 'missing webauthn_assertion_input' };
  }

  try {
    const f2l = new Fido2Lib({
      rpId: wa.rp_id,
      rpName: 'CoseLimbo RP',
      cryptoParams: [-7, -8, -257],
    });

    const rawIdAB = b64urlToArrayBuffer(wa.credential_id);
    const clientRes = {
      id: rawIdAB,
      rawId: rawIdAB,
      response: {
        clientDataJSON: wa.client_data_json_b64,
        authenticatorData: b64urlToArrayBuffer(wa.auth_data_b64),
        signature: wa.signature_b64,
        userHandle: null,
      },
    };

    const expectations = {
      challenge: wa.challenge,
      origin: wa.origin,
      factor: 'either',
      userVerification: wa.require_uv ? 'required' : 'discouraged',
      publicKey: wa.public_key_pem,
      prevCounter: wa.prev_sign_count,
      userHandle: null,
    };

    await f2l.assertionResult(clientRes, expectations);

    return {
      id: req.id,
      status: 'ACCEPT',
      credential_id: wa.credential_id,
      parsed_alg: String(wa.credential_alg),
    };
  } catch (err) {
    return classifyError(req.id, err);
  }
}

async function main() {
  const input = await readStdin();
  const reqs = JSON.parse(input);
  const results = [];

  for (const req of reqs) {
    if (req.kind === 'webauthn_assertion') {
      results.push(await handleAssertion(req));
    } else {
      results.push(await handleAttestation(req));
    }
  }

  process.stdout.write(JSON.stringify(results));
}

main().catch((err) => {
  process.stderr.write(String(err && err.stack ? err.stack : err) + '\n');
  process.exit(1);
});
