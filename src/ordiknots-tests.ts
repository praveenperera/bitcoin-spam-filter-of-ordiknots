/**
 * Ordiknots-Specific Test Suite
 * Tests the filter against actual ordiknots patterns discovered from analyzing
 * the taproot-wizards/ordiknots repository
 */

import { FilterEngine } from './filter-engine.js';
import { FilterConfig, ParsedTransaction } from './types.js';

function testTransaction(
  name: string,
  tx: ParsedTransaction,
  expectedReject: boolean,
  threshold: number = 80
): boolean {
  const config: FilterConfig = {
    threshold,
    enableP2WSHDetection: true,
    enableOpReturnDetection: true
  };

  const engine = new FilterEngine(config);
  const result = engine.evaluateTransaction(tx);

  const shouldReject = !result.accept;
  const passed = shouldReject === expectedReject;

  console.log(`\n${passed ? '✓' : '✗'} ${name}`);
  console.log(`  Expected: ${expectedReject ? 'REJECT' : 'ACCEPT'}, Got: ${result.accept ? 'ACCEPT' : 'REJECT'}`);
  console.log(`  Score: ${result.score.toFixed(2)} / ${threshold}`);
  console.log(`  Reason: ${result.message}`);

  if (result.detections.length > 0) {
    result.detections.forEach((det, i) => {
      console.log(`  Detection ${i + 1}: ${det.reason} (confidence: ${det.confidence}%)`);
      if (det.details) {
        console.log(`    Details: ${JSON.stringify(det.details)}`);
      }
    });
  }

  return passed;
}

console.log('═'.repeat(70));
console.log('ORDIKNOTS-SPECIFIC TESTS');
console.log('Based on analysis of taproot-wizards/ordiknots repository');
console.log('═'.repeat(70));

let passed = 0;
let failed = 0;

// ============================================================================
// Test 1: Ordiknots Chained OP_RETURN with ASCII "444" magic prefix
// ============================================================================

const ordiknotsChainedOpReturn: ParsedTransaction = {
  txid: 'ordiknots-chained-opreturn-test',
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
      // OP_RETURN with "444" (0x34 0x34 0x34) + index (0x00) + total (0x05) + data
      scriptPubKey: '6a0d34343434000548656c6c6f576f726c64',  // "444" + 0 + 5 + "HelloWorld"
      scriptPubKeyType: 'nulldata'
    },
    {
      value: 10000,  // Continuation output at vout=1 (ordiknots pattern)
      scriptPubKey: '00140000000000000000000000000000000000000000',
      scriptPubKeyType: 'witness_v0_keyhash'
    }
  ],
  weight: 300,
  size: 150,
  vsize: 75
};

testTransaction(
  'Ordiknots Chained OP_RETURN (ASCII "444" + continuation at vout=1)',
  ordiknotsChainedOpReturn,
  true,  // Should REJECT
  80
) ? passed++ : failed++;

// ============================================================================
// Test 2: Ordiknots P2WSH with exactly 20 pubkeys
// ============================================================================

const ordiknotsP2WSH20Pubkeys: ParsedTransaction = {
  txid: 'ordiknots-p2wsh-20pubkeys-test',
  version: 2,
  locktime: 0,
  inputs: [{
    txid: 'input1',
    vout: 0,
    scriptSig: '',
    witness: [
      '00',
      '00',
      // Witness script: OP_1 <real_pk> <19 fake pks with data> OP_20 OP_CHECKMULTISIG
      '0152' +  // OP_1 OP_2 (real pubkey)
      ('2102' + 'aa'.repeat(32)) +  // Real pubkey for signing
      ('2102' + '11'.repeat(32)).repeat(19) +  // 19 fake pubkeys
      '5eae'  // OP_20 OP_CHECKMULTISIG
    ],
    sequence: 0xffffffff
  }],
  outputs: [{
    value: 546,  // Dust limit
    scriptPubKey: '00140000000000000000000000000000000000000000',
    scriptPubKeyType: 'witness_v0_keyhash'
  }],
  weight: 2000,
  size: 1000,
  vsize: 500
};

testTransaction(
  'Ordiknots P2WSH with exactly 20 pubkeys (max capacity)',
  ordiknotsP2WSH20Pubkeys,
  true,  // Should REJECT
  80
) ? passed++ : failed++;

// ============================================================================
// Test 3: Ordiknots P2WSH with "444" prefix embedded in data
// ============================================================================

const ordiknotsP2WSHWith444: ParsedTransaction = {
  txid: 'ordiknots-p2wsh-444-prefix-test',
  version: 2,
  locktime: 0,
  inputs: [{
    txid: 'input1',
    vout: 0,
    scriptSig: '',
    witness: [
      '00',
      '00',
      // Witness script with "444" in the fake pubkey data
      '0152' +
      ('2102' + 'bb'.repeat(32)) +  // Real pubkey
      '21023434343400' + '11'.repeat(27) +  // Fake pk with "444" (0x343434) at start
      ('2102' + '22'.repeat(32)).repeat(10) +  // More fake pubkeys
      '5cae'  // OP_12 OP_CHECKMULTISIG
    ],
    sequence: 0xffffffff
  }],
  outputs: [{
    value: 546,
    scriptPubKey: '00140000000000000000000000000000000000000000',
    scriptPubKeyType: 'witness_v0_keyhash'
  }],
  weight: 1500,
  size: 750,
  vsize: 375
};

testTransaction(
  'Ordiknots P2WSH with "444" magic prefix in witness data',
  ordiknotsP2WSHWith444,
  true,  // Should REJECT
  80
) ? passed++ : failed++;

// ============================================================================
// Test 4: Ordiknots continuation pattern - second transaction in chain
// ============================================================================

const ordiknotsSecondInChain: ParsedTransaction = {
  txid: 'ordiknots-second-in-chain-test',
  version: 2,
  locktime: 0,
  inputs: [{
    txid: 'first-tx-in-chain',
    vout: 1,  // Spending continuation output from previous tx
    scriptSig: '',
    sequence: 0xffffffff
  }],
  outputs: [
    {
      value: 0,
      // OP_RETURN with "444" + index (0x01) + total (0x05)
      scriptPubKey: '6a0a343434340105' + 'deadbeef',  // "444" + 1 + 5 + data
      scriptPubKeyType: 'nulldata'
    },
    {
      value: 9000,  // Continuation output at vout=1, reduced by ~1000 sats (fees)
      scriptPubKey: '00140000000000000000000000000000000000000000',
      scriptPubKeyType: 'witness_v0_keyhash'
    }
  ],
  weight: 250,
  size: 125,
  vsize: 62
};

testTransaction(
  'Ordiknots second transaction in chain (chunk 1/5, continuation at vout=1)',
  ordiknotsSecondInChain,
  true,  // Should REJECT
  80
) ? passed++ : failed++;

// ============================================================================
// Test 5: Old-style magic prefix (0x01bc) - should still work
// ============================================================================

const oldStyleMagic: ParsedTransaction = {
  txid: 'old-style-magic-prefix-test',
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
      // OP_RETURN with 0x01bc magic (16-bit int 444)
      scriptPubKey: '6a2001bc000a' + '48656c6c6f',  // 0x01bc + index + total + data
      scriptPubKeyType: 'nulldata'
    },
    {
      value: 9000,
      scriptPubKey: '00140000000000000000000000000000000000000000',
      scriptPubKeyType: 'witness_v0_keyhash'
    }
  ],
  weight: 300,
  size: 150,
  vsize: 75
};

testTransaction(
  'Old-style magic prefix 0x01bc (backward compatibility)',
  oldStyleMagic,
  true,  // Should REJECT
  80
) ? passed++ : failed++;

// ============================================================================
// Test 6: Legitimate 15-pubkey multisig (should PASS)
// ============================================================================

const legitimate15Pubkeys: ParsedTransaction = {
  txid: 'legitimate-15-pubkeys-test',
  version: 2,
  locktime: 0,
  inputs: [{
    txid: 'input1',
    vout: 0,
    scriptSig: '',
    witness: [
      '00',
      '00',
      // High-entropy legitimate pubkeys (not repetitive patterns)
      '0158' +  // OP_8 (need 8 signatures)
      ('2102' + 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6') +
      ('2103' + 'b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1') +
      ('2102' + 'c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2') +
      ('2103' + 'd4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3') +
      ('2102' + 'e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4') +
      ('2103' + 'f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5') +
      ('2102' + 'a2b3c4d5e6f7a2b3c4d5e6f7a2b3c4d5e6f7a2b3c4d5e6f7a2b3c4d5e6f7') +
      ('2103' + 'b3c4d5e6f7a2b3c4d5e6f7a2b3c4d5e6f7a2b3c4d5e6f7a2b3c4d5e6f7a2') +
      ('2102' + 'c4d5e6f7a2b3c4d5e6f7a2b3c4d5e6f7a2b3c4d5e6f7a2b3c4d5e6f7a2b3') +
      ('2103' + 'd5e6f7a2b3c4d5e6f7a2b3c4d5e6f7a2b3c4d5e6f7a2b3c4d5e6f7a2b3c4') +
      ('2102' + 'e6f7a2b3c4d5e6f7a2b3c4d5e6f7a2b3c4d5e6f7a2b3c4d5e6f7a2b3c4d5') +
      ('2103' + 'f7a2b3c4d5e6f7a2b3c4d5e6f7a2b3c4d5e6f7a2b3c4d5e6f7a2b3c4d5e6') +
      ('2102' + 'a3b4c5d6e7f8a3b4c5d6e7f8a3b4c5d6e7f8a3b4c5d6e7f8a3b4c5d6e7f8') +
      ('2103' + 'b4c5d6e7f8a3b4c5d6e7f8a3b4c5d6e7f8a3b4c5d6e7f8a3b4c5d6e7f8a3') +
      ('2102' + 'c5d6e7f8a3b4c5d6e7f8a3b4c5d6e7f8a3b4c5d6e7f8a3b4c5d6e7f8a3b4') +
      '5fae'  // OP_15 OP_CHECKMULTISIG
    ],
    sequence: 0xffffffff
  }],
  outputs: [{
    value: 100000,
    scriptPubKey: '0020' + 'a'.repeat(64),
    scriptPubKeyType: 'witness_v0_scripthash'
  }],
  weight: 1800,
  size: 900,
  vsize: 450
};

testTransaction(
  'Legitimate 15-pubkey multisig (high-entropy, should PASS)',
  legitimate15Pubkeys,
  false,  // Should ACCEPT (below 10 pubkey threshold but not fake patterns)
  80
) ? passed++ : failed++;

// ============================================================================
// SUMMARY
// ============================================================================

console.log('\n' + '═'.repeat(70));
console.log('ORDIKNOTS TEST RESULTS');
console.log('═'.repeat(70));
console.log(`Total: ${passed + failed}`);
console.log(`✓ Passed: ${passed}`);
console.log(`✗ Failed: ${failed}`);
console.log(`Success Rate: ${((passed / (passed + failed)) * 100).toFixed(1)}%`);
console.log('═'.repeat(70));

if (failed > 0) {
  console.log('\n⚠ Some tests failed. Review detection logic.');
  process.exit(1);
} else {
  console.log('\n✅ All ordiknots tests passed! Filter successfully detects ordiknots patterns.');
  process.exit(0);
}
