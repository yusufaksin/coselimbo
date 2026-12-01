'use strict';

const cbor = require('cbor');
const { readStdin, summarizeCBORMap } = require('./common');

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

    try {
      // Standard default single-item decode API of node-cbor (alias of decodeFirstSync).
      const decoded = cbor.decode(rawBuf);
      results.push({
        id: req.id,
        status: 'ACCEPT',
        parsed_alg: summarizeCBORMap(decoded),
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
