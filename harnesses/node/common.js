'use strict';

function readStdin() {
  return new Promise((resolve, reject) => {
    const chunks = [];
    process.stdin.on('data', (c) => chunks.push(c));
    process.stdin.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    process.stdin.on('error', reject);
  });
}

function formatVal(v) {
  if (typeof v === 'number' || typeof v === 'bigint') {
    return String(v);
  }
  if (typeof v === 'string') {
    return JSON.stringify(v);
  }
  if (Buffer.isBuffer(v) || v instanceof Uint8Array) {
    return "h'" + Buffer.from(v).toString('hex') + "'";
  }
  if (typeof v === 'boolean') {
    return v ? 'true' : 'false';
  }
  if (Array.isArray(v)) {
    return '[' + v.map(formatVal).join(',') + ']';
  }
  return String(v);
}

// Mirrors Go's summarizeCBORMap so value divergences (e.g., first-vs-last
// duplicate key or JS Object integer-to-string key coercion) are detected
// consistently across Go and Node CBOR parsers.
function summarizeCBORMap(val) {
  // Unwrap CBOR tagged objects from cbor (Tagged.value), cbor-x (Tag.value),
  // cborg (Tagged.value), or cbor2 (Tag.contents).
  let cur = val;
  for (let i = 0; i < 64 && cur && typeof cur === 'object'; i++) {
    if (typeof cur.tag === 'number' || typeof cur.tag === 'bigint') {
      if (Object.prototype.hasOwnProperty.call(cur, 'value')) {
        cur = cur.value;
        continue;
      }
      if (Object.prototype.hasOwnProperty.call(cur, 'contents')) {
        cur = cur.contents;
        continue;
      }
    }
    break;
  }

  if (!cur || typeof cur !== 'object' || Array.isArray(cur) || Buffer.isBuffer(cur) || cur instanceof Uint8Array) {
    return '';
  }

  const probes = [
    { label: 'i1', key: 1, isInt: true },
    { label: 's1', key: '1', isInt: false },
    { label: 'i3', key: 3, isInt: true },
    { label: 's3', key: '3', isInt: false },
    { label: 'i-1', key: -1, isInt: true },
    { label: 's-1', key: '-1', isInt: false },
  ];

  const parts = [];
  if (cur instanceof Map) {
    for (const p of probes) {
      if (cur.has(p.key)) {
        parts.push(`${p.label}=${formatVal(cur.get(p.key))}`);
      }
    }
  } else {
    // Plain JS Object: all object property keys are strings!
    // Integer probes cannot exist as distinct numeric keys on a plain Object.
    for (const p of probes) {
      if (!p.isInt && Object.prototype.hasOwnProperty.call(cur, p.key)) {
        parts.push(`${p.label}=${formatVal(cur[p.key])}`);
      }
    }
  }

  return parts.join(',');
}

module.exports = {
  readStdin,
  formatVal,
  summarizeCBORMap,
};
