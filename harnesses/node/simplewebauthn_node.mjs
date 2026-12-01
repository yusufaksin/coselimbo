import { verifyRegistrationResponse } from '@simplewebauthn/server';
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

async function main() {
  const input = await readStdin();
  const reqs = JSON.parse(input);
  const results = [];

  for (const req of reqs) {
    const wa = req.webauthn_input;
    if (!wa) {
      results.push({ id: req.id, status: 'ERROR', error: 'missing webauthn_input' });
      continue;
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
        results.push({
          id: req.id,
          status: 'REJECT',
          error: 'verification returned verified=false',
        });
        continue;
      }

      const cred = verification.registrationInfo.credential || {};
      const credID = typeof cred.id === 'string'
        ? cred.id
        : (cred.id ? Buffer.from(cred.id).toString('base64url') : '');
      const parsedAlg = extractCOSEKeyAlg(cred.publicKey);

      results.push({
        id: req.id,
        status: 'ACCEPT',
        credential_id: credID,
        parsed_alg: parsedAlg,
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
