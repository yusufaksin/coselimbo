import { verifyRegistrationResponse, verifyAuthenticationResponse } from '@simplewebauthn/server';
import { decode as decodeCBOR2 } from 'cbor2';
import common from './common.js';

const { readStdin } = common;

function extractCOSEKeyAlg(pubKeyBytes) {
  if (!pubKeyBytes || pubKeyBytes.length === 0) return '';
  try {
    const decoded = decodeCBOR2(new Uint8Array(pubKeyBytes));
    if (decoded instanceof Map) {
      if (decoded.has(3)) return String(decoded.get(3));
      if (decoded.has('3')) return String(decoded.get('3'));
    } else if (decoded && typeof decoded === 'object') {
      if (Object.prototype.hasOwnProperty.call(decoded, '3')) return String(decoded['3']);
    }
  } catch (_) {
    return '';
  }
  return '';
}

function classifyError(id, err) {
  const msg = err && err.message ? err.message : String(err);
  // Treat unhandled JS runtime TypeError/RangeError/ReferenceError (e.g. DataView OOB
  // or null deref inside parser internals) as potential DoS CRASH (ERROR).
  if (err instanceof RangeError || err instanceof TypeError || err instanceof ReferenceError) {
    return { id, status: 'ERROR', error: `CRASH (${err.name}): ${msg}` };
  }
  return { id, status: 'REJECT', error: msg };
}

async function handleAttestation(req) {
  const wa = req.webauthn_input;
  if (!wa) {
    return { id: req.id, status: 'ERROR', error: 'missing webauthn_input' };
  }

  const response = {
    id: wa.credential_id,
    rawId: wa.credential_id,
    type: 'public-key',
    response: {
      clientDataJSON: wa.client_data_json_b64,
      attestationObject: wa.attestation_object_b64,
    },
    clientExtensionResults: {},
  };

  try {
    const verification = await verifyRegistrationResponse({
      response,
      expectedChallenge: wa.challenge,
      expectedOrigin: wa.origin,
      expectedRPID: wa.rp_id,
      requireUserPresence: true,
      requireUserVerification: Boolean(wa.require_uv),
    });

    if (!verification || !verification.verified || !verification.registrationInfo) {
      return { id: req.id, status: 'REJECT', error: 'verification returned verified=false' };
    }

    const cred = verification.registrationInfo.credential || {};
    const credID = typeof cred.id === 'string'
      ? cred.id
      : (cred.id ? Buffer.from(cred.id).toString('base64url') : '');
    const parsedAlg = extractCOSEKeyAlg(cred.publicKey);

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

  const response = {
    id: wa.credential_id,
    rawId: wa.credential_id,
    type: 'public-key',
    response: {
      clientDataJSON: wa.client_data_json_b64,
      authenticatorData: wa.auth_data_b64,
      signature: wa.signature_b64,
    },
    clientExtensionResults: {},
  };

  const pubKeyBuf = Buffer.from(wa.public_key_cose_b64, 'base64url');

  try {
    const verification = await verifyAuthenticationResponse({
      response,
      expectedChallenge: wa.challenge,
      expectedOrigin: wa.origin,
      expectedRPID: wa.rp_id,
      requireUserVerification: Boolean(wa.require_uv),
      credential: {
        id: wa.credential_id,
        publicKey: new Uint8Array(pubKeyBuf),
        counter: wa.prev_sign_count,
      },
    });

    if (!verification || !verification.verified) {
      return { id: req.id, status: 'REJECT', error: 'verification returned verified=false' };
    }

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
