import * as cborg from 'cborg';
import common from './common.js';

const { readStdin, summarizeCBORMap } = common;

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
      const decoded = cborg.decode(new Uint8Array(rawBuf), { useMaps: true });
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
