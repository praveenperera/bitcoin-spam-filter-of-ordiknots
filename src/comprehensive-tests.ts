import { FilterEngine } from './filter-engine.js';
import { TransactionParser } from './parser.js';
import { FilterConfig, ParsedTransaction } from './types.js';

/**
 * Comprehensive Test Suite for Bitcoin Spam Filter
 *
 * Tests both positive cases (legitimate transactions that should pass)
 * and negative cases (spam that should be rejected)
 */

// Helper function to run a test
function runTest(
  name: string,
  tx: ParsedTransaction,
  expectedAccept: boolean,
  threshold: number = 80,
  verbose: boolean = false
): boolean {
  const config: FilterConfig = {
    threshold,
    enableP2WSHDetection: true,
    enableOpReturnDetection: true
  };

  const engine = new FilterEngine(config);
  const result = engine.evaluateTransaction(tx);

  const passed = result.accept === expectedAccept;
  const icon = passed ? '✓' : '✗';
  const status = passed ? 'PASS' : 'FAIL';

  console.log(`${icon} ${name}: ${status}`);

  if (verbose || !passed) {
    console.log(`  Expected: ${expectedAccept ? 'ACCEPT' : 'REJECT'}, Got: ${result.accept ? 'ACCEPT' : 'REJECT'}`);
    console.log(`  Score: ${result.score.toFixed(2)} / ${threshold}`);
    console.log(`  Message: ${result.message}`);
    if (result.detections.length > 0) {
      console.log(`  Detections: ${result.detections.map(d => d.reason).join(', ')}`);
    }
  }

  return passed;
}

// ============================================================================
// POSITIVE TESTS - Legitimate transactions that should PASS
// ============================================================================

console.log('\n════════════════════════════════════════════════════════');
console.log('POSITIVE TESTS - Legitimate Transactions (Should ACCEPT)');
console.log('════════════════════════════════════════════════════════\n');

let passCount = 0;
let failCount = 0;

// Test 1: Normal P2WPKH payment
const normalPayment: ParsedTransaction = {
  txid: 'test-normal-payment',
  version: 2,
  locktime: 0,
  inputs: [{
    txid: 'input1',
    vout: 0,
    scriptSig: '',
    witness: [
      '304402203333333333333333333333333333333333333333333333333333333333333333022033333333333333333333333333333333333333333333333333333333333333330301',
      '02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
    ],
    sequence: 0xffffffff
  }],
  outputs: [{
    value: 50000000,
    scriptPubKey: '00140000000000000000000000000000000000000000',
    scriptPubKeyType: 'witness_v0_keyhash'
  }],
  weight: 400,
  size: 200,
  vsize: 100
};

runTest('Normal P2WPKH Payment', normalPayment, true) ? passCount++ : failCount++;

// Test 2: Legitimate 2-of-3 multisig
const twoOfThreeMultisig: ParsedTransaction = {
  txid: 'test-2of3-multisig',
  version: 2,
  locktime: 0,
  inputs: [{
    txid: 'input1',
    vout: 0,
    scriptSig: '',
    witness: [
      '00',
      '3044022011111111111111111111111111111111111111111111111111111111111111110220111111111111111111111111111111111111111111111111111111111111111101',
      '3044022022222222222222222222222222222222222222222222222222222222222222220220222222222222222222222222222222222222222222222222222222222222222201',
      // Witness script: OP_2 <pubkey1> <pubkey2> <pubkey3> OP_3 OP_CHECKMULTISIG
      '522102' + 'a'.repeat(64) + '2103' + 'b'.repeat(64) + '2102' + 'c'.repeat(64) + '53ae'
    ],
    sequence: 0xffffffff
  }],
  outputs: [{
    value: 100000,
    scriptPubKey: '0020' + 'a'.repeat(64),
    scriptPubKeyType: 'witness_v0_scripthash'
  }],
  weight: 600,
  size: 300,
  vsize: 150
};

runTest('Legitimate 2-of-3 Multisig', twoOfThreeMultisig, true) ? passCount++ : failCount++;

// Test 3: Legitimate 5-of-7 multisig (enterprise use)
const fiveOfSevenMultisig: ParsedTransaction = {
  txid: 'test-5of7-multisig',
  version: 2,
  locktime: 0,
  inputs: [{
    txid: 'input1',
    vout: 0,
    scriptSig: '',
    witness: [
      '00',
      '304402201111111111111111111111111111111111111111111111111111111111111111022011111111111111111111111111111111111111111111111111111111111111110301',
      // Witness script: OP_5 <pk1> <pk2> <pk3> <pk4> <pk5> <pk6> <pk7> OP_7 OP_CHECKMULTISIG
      '552102' + '11'.repeat(32) + '2103' + '22'.repeat(32) + '2102' + '33'.repeat(32) +
      '2103' + '44'.repeat(32) + '2102' + '55'.repeat(32) + '2103' + '66'.repeat(32) +
      '2102' + '77'.repeat(32) + '57ae'
    ],
    sequence: 0xffffffff
  }],
  outputs: [{
    value: 500000,
    scriptPubKey: '0020' + 'b'.repeat(64),
    scriptPubKeyType: 'witness_v0_scripthash'
  }],
  weight: 800,
  size: 400,
  vsize: 200
};

runTest('Legitimate 5-of-7 Multisig (Enterprise)', fiveOfSevenMultisig, true) ? passCount++ : failCount++;

// Test 4: Transaction with standard OP_RETURN (timestamp)
const timestampOpReturn: ParsedTransaction = {
  txid: 'test-timestamp-opreturn',
  version: 2,
  locktime: 0,
  inputs: [{
    txid: 'input1',
    vout: 0,
    scriptSig: '',
    sequence: 0xffffffff
  }],
  outputs: [
    {
      value: 0,
      scriptPubKey: '6a20' + '48656c6c6f20576f726c642054696d657374616d70203230323400000000',
      scriptPubKeyType: 'nulldata'
    },
    {
      value: 100000,
      scriptPubKey: '00140000000000000000000000000000000000000000',
      scriptPubKeyType: 'witness_v0_keyhash'
    }
  ],
  weight: 300,
  size: 150,
  vsize: 75
};

runTest('Standard OP_RETURN Timestamp (32 bytes)', timestampOpReturn, true) ? passCount++ : failCount++;

// Test 5: Transaction with 80-byte OP_RETURN (at limit)
const maxSizeOpReturn: ParsedTransaction = {
  txid: 'test-80byte-opreturn',
  version: 2,
  locktime: 0,
  inputs: [{
    txid: 'input1',
    vout: 0,
    scriptSig: '',
    sequence: 0xffffffff
  }],
  outputs: [
    {
      value: 0,
      scriptPubKey: '6a4c50' + 'aa'.repeat(80), // OP_RETURN OP_PUSHDATA1 80 <80 bytes>
      scriptPubKeyType: 'nulldata'
    },
    {
      value: 50000,
      scriptPubKey: '00140000000000000000000000000000000000000000',
      scriptPubKeyType: 'witness_v0_keyhash'
    }
  ],
  weight: 400,
  size: 200,
  vsize: 100
};

runTest('OP_RETURN at 80-byte Limit', maxSizeOpReturn, true) ? passCount++ : failCount++;

// Test 6: Lightning channel commitment transaction
const lightningCommitment: ParsedTransaction = {
  txid: 'test-lightning-commit',
  version: 2,
  locktime: 600000,
  inputs: [{
    txid: 'funding-tx',
    vout: 0,
    scriptSig: '',
    witness: [
      '00',
      '3044022033333333333333333333333333333333333333333333333333333333333333330220333333333333333333333333333333333333333333333333333333333333333301',
      // 2-of-2 multisig for lightning
      '522102' + 'aa'.repeat(32) + '2102' + 'bb'.repeat(32) + '52ae'
    ],
    sequence: 0xfffffffe
  }],
  outputs: [
    {
      value: 1000000,
      scriptPubKey: '00201111111111111111111111111111111111111111111111111111111111111111',
      scriptPubKeyType: 'witness_v0_scripthash'
    },
    {
      value: 500000,
      scriptPubKey: '00142222222222222222222222222222222222222222',
      scriptPubKeyType: 'witness_v0_keyhash'
    }
  ],
  weight: 500,
  size: 250,
  vsize: 125
};

runTest('Lightning Channel Commitment', lightningCommitment, true) ? passCount++ : failCount++;

// Test 7: Taproot key-spend transaction
const taprootKeySpend: ParsedTransaction = {
  txid: 'test-taproot-keyspend',
  version: 2,
  locktime: 0,
  inputs: [{
    txid: 'input1',
    vout: 0,
    scriptSig: '',
    witness: [
      '4444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444401'
    ],
    sequence: 0xffffffff
  }],
  outputs: [{
    value: 10000000,
    scriptPubKey: '5120' + 'c'.repeat(64),
    scriptPubKeyType: 'witness_v1_taproot'
  }],
  weight: 350,
  size: 175,
  vsize: 87
};

runTest('Taproot Key-Spend Transaction', taprootKeySpend, true) ? passCount++ : failCount++;

console.log(`\n✓ Positive Tests Passed: ${passCount}/${passCount + failCount}`);
console.log(`✗ Positive Tests Failed: ${failCount}/${passCount + failCount}\n`);

// ============================================================================
// NEGATIVE TESTS - Spam transactions that should be REJECTED
// ============================================================================

console.log('════════════════════════════════════════════════════════');
console.log('NEGATIVE TESTS - Spam Transactions (Should REJECT)');
console.log('════════════════════════════════════════════════════════\n');

let spamPassCount = 0;
let spamFailCount = 0;

// Test 8: P2WSH with 12 fake pubkeys (obvious spam)
const fakePubkey12: ParsedTransaction = {
  txid: 'test-12-fake-pubkeys',
  version: 2,
  locktime: 0,
  inputs: [{
    txid: 'input1',
    vout: 0,
    scriptSig: '',
    witness: [
      '00',
      '00',
      // Witness script with 12 pubkeys of all zeros
      '0152' +
      ('2102' + '00'.repeat(32)).repeat(12) +
      '5cae'
    ],
    sequence: 0xffffffff
  }],
  outputs: [{
    value: 1000,
    scriptPubKey: '0020' + 'a'.repeat(64),
    scriptPubKeyType: 'witness_v0_scripthash'
  }],
  weight: 1500,
  size: 750,
  vsize: 375
};

runTest('P2WSH with 12 Fake Pubkeys', fakePubkey12, false, 80, true) ? spamPassCount++ : spamFailCount++;

// Test 9: Knotwork/444 magic prefix in OP_RETURN
const knotworkMagic: ParsedTransaction = {
  txid: 'test-knotwork-magic',
  version: 2,
  locktime: 0,
  inputs: [{
    txid: 'input1',
    vout: 0,
    scriptSig: '',
    sequence: 0xffffffff
  }],
  outputs: [
    {
      value: 0,
      scriptPubKey: '6a2001bc000a' + '48656c6c6f', // OP_RETURN with 0x01bc magic
      scriptPubKeyType: 'nulldata'
    },
    {
      value: 9000, // Small continuation output
      scriptPubKey: '00140000000000000000000000000000000000000000',
      scriptPubKeyType: 'witness_v0_keyhash'
    }
  ],
  weight: 300,
  size: 150,
  vsize: 75
};

runTest('Knotwork/444 Magic Prefix', knotworkMagic, false, 80, true) ? spamPassCount++ : spamFailCount++;

// Test 10: Oversized OP_RETURN (100 bytes) with continuation
const oversizedOpReturn: ParsedTransaction = {
  txid: 'test-oversized-opreturn',
  version: 2,
  locktime: 0,
  inputs: [{
    txid: 'input1',
    vout: 0,
    scriptSig: '',
    sequence: 0xffffffff
  }],
  outputs: [
    {
      value: 0,
      scriptPubKey: '6a4c64' + 'ff'.repeat(100), // 100 bytes
      scriptPubKeyType: 'nulldata'
    },
    {
      value: 5000, // Small continuation output
      scriptPubKey: '00140000000000000000000000000000000000000000',
      scriptPubKeyType: 'witness_v0_keyhash'
    }
  ],
  weight: 400,
  size: 200,
  vsize: 100
};

runTest('Oversized OP_RETURN (100 bytes) + Continuation', oversizedOpReturn, false, 80, true) ? spamPassCount++ : spamFailCount++;

// Test 11: Real JPEG inscription (simplified)
const jpegInscription: ParsedTransaction = {
  txid: 'test-jpeg-inscription',
  version: 2,
  locktime: 0,
  inputs: [{
    txid: 'input1',
    vout: 0,
    scriptSig: '',
    witness: [
      '00',
      '00',
      // Witness script with 20 pubkeys containing JPEG data
      '0152' +
      '2102ffd8ffe000104a46494600010100000100010000' + // JPEG header in "pubkey"
      ('2102' + '11'.repeat(32)).repeat(19) +
      '5eae' // OP_20 OP_CHECKMULTISIG
    ],
    sequence: 0xffffffff
  }],
  outputs: [{
    value: 546,
    scriptPubKey: '00140000000000000000000000000000000000000000',
    scriptPubKeyType: 'witness_v0_keyhash'
  }],
  weight: 2000,
  size: 1000,
  vsize: 500
};

runTest('JPEG Inscription (20 pubkeys)', jpegInscription, false, 80, true) ? spamPassCount++ : spamFailCount++;

// Test 12: Multiple chained P2WSH inputs with fake pubkeys
const multipleSpamInputs: ParsedTransaction = {
  txid: 'test-multiple-spam-inputs',
  version: 2,
  locktime: 0,
  inputs: [
    {
      txid: 'input1',
      vout: 0,
      scriptSig: '',
      witness: ['00', '00', '0152' + ('2102' + '00'.repeat(32)).repeat(11) + '5bae'],
      sequence: 0xffffffff
    },
    {
      txid: 'input2',
      vout: 0,
      scriptSig: '',
      witness: ['00', '00', '0152' + ('2102' + 'ff'.repeat(32)).repeat(11) + '5bae'],
      sequence: 0xffffffff
    },
    {
      txid: 'input3',
      vout: 0,
      scriptSig: '',
      witness: ['00', '00', '0152' + ('2102' + 'aa'.repeat(32)).repeat(11) + '5bae'],
      sequence: 0xffffffff
    }
  ],
  outputs: [{
    value: 1000,
    scriptPubKey: '00140000000000000000000000000000000000000000',
    scriptPubKeyType: 'witness_v0_keyhash'
  }],
  weight: 3000,
  size: 1500,
  vsize: 750
};

runTest('Multiple Spam Inputs (3x 11 pubkeys)', multipleSpamInputs, false, 80, true) ? spamPassCount++ : spamFailCount++;

// Test 13: P2WSH with repeating byte patterns
const repeatingPatterns: ParsedTransaction = {
  txid: 'test-repeating-patterns',
  version: 2,
  locktime: 0,
  inputs: [{
    txid: 'input1',
    vout: 0,
    scriptSig: '',
    witness: [
      '00',
      '00',
      // Pubkeys with repeating patterns (0x42424242... = "BBBB...")
      '0152' +
      '210242424242424242424242424242424242424242424242424242424242424242' +
      '210243434343434343434343434343434343434343434343434343434343434343' +
      '210244444444444444444444444444444444444444444444444444444444444444' +
      '210245454545454545454545454545454545454545454545454545454545454545' +
      '54ae' // OP_4 OP_CHECKMULTISIG
    ],
    sequence: 0xffffffff
  }],
  outputs: [{
    value: 1000,
    scriptPubKey: '00140000000000000000000000000000000000000000',
    scriptPubKeyType: 'witness_v0_keyhash'
  }],
  weight: 800,
  size: 400,
  vsize: 200
};

runTest('P2WSH with Repeating Byte Patterns', repeatingPatterns, false, 80, true) ? spamPassCount++ : spamFailCount++;

console.log(`\n✓ Negative Tests Passed (Spam Caught): ${spamPassCount}/${spamPassCount + spamFailCount}`);
console.log(`✗ Negative Tests Failed (Spam Missed): ${spamFailCount}/${spamPassCount + spamFailCount}\n`);

// ============================================================================
// EDGE CASE TESTS - Borderline transactions
// ============================================================================

console.log('════════════════════════════════════════════════════════');
console.log('EDGE CASE TESTS - Borderline Scenarios');
console.log('════════════════════════════════════════════════════════\n');

let edgePassCount = 0;
let edgeFailCount = 0;

// Test 14: Exactly 10 pubkeys (at threshold, should PASS)
const exactlyTenPubkeys: ParsedTransaction = {
  txid: 'test-10-pubkeys',
  version: 2,
  locktime: 0,
  inputs: [{
    txid: 'input1',
    vout: 0,
    scriptSig: '',
    witness: [
      '00',
      '00',
      '0152' +
      ('2102' + '11'.repeat(32)).repeat(10) +
      '5aae' // OP_10 OP_CHECKMULTISIG
    ],
    sequence: 0xffffffff
  }],
  outputs: [{
    value: 100000,
    scriptPubKey: '0020' + 'a'.repeat(64),
    scriptPubKeyType: 'witness_v0_scripthash'
  }],
  weight: 1000,
  size: 500,
  vsize: 250
};

runTest('Exactly 10 Pubkeys (at threshold)', exactlyTenPubkeys, true, 80, true) ? edgePassCount++ : edgeFailCount++;

// Test 15: Exactly 11 pubkeys (just over threshold, should REJECT)
const elevenPubkeys: ParsedTransaction = {
  txid: 'test-11-pubkeys',
  version: 2,
  locktime: 0,
  inputs: [{
    txid: 'input1',
    vout: 0,
    scriptSig: '',
    witness: [
      '00',
      '00',
      '0152' +
      ('2102' + '11'.repeat(32)).repeat(11) +
      '5bae' // OP_11 OP_CHECKMULTISIG
    ],
    sequence: 0xffffffff
  }],
  outputs: [{
    value: 100000,
    scriptPubKey: '0020' + 'a'.repeat(64),
    scriptPubKeyType: 'witness_v0_scripthash'
  }],
  weight: 1100,
  size: 550,
  vsize: 275
};

runTest('Exactly 11 Pubkeys (triggers threshold)', elevenPubkeys, false, 80, true) ? edgePassCount++ : edgeFailCount++;

// Test 16: Exactly 81 bytes OP_RETURN (just over limit, should get 40 points but PASS)
const eightyOneByte: ParsedTransaction = {
  txid: 'test-81byte-opreturn',
  version: 2,
  locktime: 0,
  inputs: [{
    txid: 'input1',
    vout: 0,
    scriptSig: '',
    sequence: 0xffffffff
  }],
  outputs: [
    {
      value: 0,
      scriptPubKey: '6a4c51' + 'bb'.repeat(81), // 81 bytes
      scriptPubKeyType: 'nulldata'
    },
    {
      value: 50000,
      scriptPubKey: '00140000000000000000000000000000000000000000',
      scriptPubKeyType: 'witness_v0_keyhash'
    }
  ],
  weight: 400,
  size: 200,
  vsize: 100
};

runTest('81-byte OP_RETURN (score 40, should PASS)', eightyOneByte, true, 80, true) ? edgePassCount++ : edgeFailCount++;

// Test 17: Conservative threshold test (score 60)
const continuationOnly: ParsedTransaction = {
  txid: 'test-continuation-only',
  version: 2,
  locktime: 0,
  inputs: [{
    txid: 'input1',
    vout: 0,
    scriptSig: '',
    sequence: 0xffffffff
  }],
  outputs: [
    {
      value: 0,
      scriptPubKey: '6a10' + '48656c6c6f', // Small OP_RETURN
      scriptPubKeyType: 'nulldata'
    },
    {
      value: 8000, // Small continuation output
      scriptPubKey: '00140000000000000000000000000000000000000000',
      scriptPubKeyType: 'witness_v0_keyhash'
    }
  ],
  weight: 250,
  size: 125,
  vsize: 62
};

runTest('Continuation Pattern Only (score 60, PASS at threshold 80)', continuationOnly, true, 80, true) ? edgePassCount++ : edgeFailCount++;

console.log(`\n✓ Edge Case Tests Passed: ${edgePassCount}/${edgePassCount + edgeFailCount}`);
console.log(`✗ Edge Case Tests Failed: ${edgeFailCount}/${edgePassCount + edgeFailCount}\n`);

// ============================================================================
// SUMMARY
// ============================================================================

const totalPass = passCount + spamPassCount + edgePassCount;
const totalFail = failCount + spamFailCount + edgeFailCount;
const totalTests = totalPass + totalFail;

console.log('════════════════════════════════════════════════════════');
console.log('FINAL SUMMARY');
console.log('════════════════════════════════════════════════════════');
console.log(`Total Tests: ${totalTests}`);
console.log(`✓ Passed: ${totalPass} (${((totalPass/totalTests)*100).toFixed(1)}%)`);
console.log(`✗ Failed: ${totalFail} (${((totalFail/totalTests)*100).toFixed(1)}%)`);
console.log('════════════════════════════════════════════════════════\n');

process.exit(totalFail > 0 ? 1 : 0);
