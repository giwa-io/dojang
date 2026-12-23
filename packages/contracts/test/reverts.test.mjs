import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import test from 'node:test';
import { decodeErrorResult, encodeErrorResult } from 'viem';
import { dojangScrollAbi as esmAbi } from '../dist/index.js';

const require = createRequire(import.meta.url);
const { dojangScrollAbi: cjsAbi } = require('../dist/index.cjs');
const implementationAbi = JSON.parse(readFileSync(
  new URL('../../../out/DojangScroll.sol/DojangScroll.json', import.meta.url), 'utf8',
)).abi;
const interfaceAbi = JSON.parse(readFileSync(
  new URL('../../../out/IDojangScroll.sol/IDojangScroll.json', import.meta.url), 'utf8',
)).abi;

const uid = '0x' + '11'.repeat(32);
const otherUid = '0x' + '22'.repeat(32);
const actual = '0x0000000000000000000000000000000000000001';
const expected = '0x0000000000000000000000000000000000000002';
const cases = [
  { errorName: 'ZeroUid', args: [] },
  { errorName: 'ExpiredAttestation', args: [uid, 1700000000n] },
  { errorName: 'RevokedAttestation', args: [uid, 1700000001n] },
  { errorName: 'MisMatchRecipient', args: [actual, expected] },
  { errorName: 'MisMatchSchema', args: [uid, otherUid] },
];

for (const [format, abi] of [['ESM', esmAbi], ['CommonJS', cjsAbi]]) {
  for (const { errorName, args } of cases) {
    test(`${format} package decodes ${errorName} from the implementation ABI`, () => {
      // Encode from the compiled contract, decode through the consumer export.
      const data = encodeErrorResult({ abi: implementationAbi, errorName, args });
      const decoded = decodeErrorResult({ abi, data });
      assert.equal(decoded.errorName, errorName);
      assert.deepEqual(decoded.args ?? [], args);
    });
  }

  test(`${format} keeps the query interface without exposing admin functions`, () => {
    assert.deepEqual(
      abi.filter((item) => item.type === 'function'),
      interfaceAbi.filter((item) => item.type === 'function'),
    );
  });

  test(`${format} has no duplicate custom error definitions`, () => {
    const errors = abi.filter((item) => item.type === 'error');
    const signatures = errors.map((item) => `${item.name}(${item.inputs.map((input) => input.type).join(',')})`);
    assert.equal(new Set(signatures).size, signatures.length);
  });
}
