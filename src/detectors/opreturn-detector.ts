import { ParsedTransaction, DetectionResult } from '../types.js';
import { TransactionParser } from '../parser.js';

// Ordiknots uses ASCII "444" as magic prefix (0x34 0x34 0x34)
const KNOTWORK_MAGIC_ASCII = Buffer.from([0x34, 0x34, 0x34]); // "444" in ASCII
// Also check for 16-bit integer representation (defensive)
const KNOTWORK_MAGIC_INT = Buffer.from([0x01, 0xbc]); // 444 in decimal as 16-bit int

export class ChainedOpReturnDetector {
  static detect(tx: ParsedTransaction): DetectionResult {
    const opReturnOutputs = tx.outputs.filter(out =>
      out.scriptPubKeyType === 'nulldata'
    );

    if (opReturnOutputs.length === 0) {
      return {
        detected: false,
        confidence: 0,
        reason: 'No OP_RETURN outputs found'
      };
    }

    let hasMagicPrefix = false;
    let hasChainPattern = false;
    let hasContinuationAtVout1 = false;
    let hasChunkMetadata = false;
    let score = 0;
    const details: any = {};
    const reasons: string[] = [];

    for (let i = 0; i < opReturnOutputs.length; i++) {
      const output = opReturnOutputs[i];
      const data = TransactionParser.extractOpReturnData(output.scriptPubKey);

      if (!data) continue;

      // Check for ASCII "444" magic prefix (ordiknots standard)
      if (data.length >= 3 &&
          data[0] === 0x34 && data[1] === 0x34 && data[2] === 0x34) {
        hasMagicPrefix = true;
        score = 95; // Very high confidence
        details.magicPrefix = 'ASCII-444';
        reasons.push('Ordiknots magic prefix "444" detected');

        // Check for chunk metadata (index + total)
        if (data.length >= 5) {
          const chunkIndex = data[3];
          const totalChunks = data[4];
          details.chunkIndex = chunkIndex;
          details.totalChunks = totalChunks;

          // Validate chunk metadata
          if (chunkIndex < totalChunks && totalChunks > 0 && totalChunks <= 25) {
            hasChunkMetadata = true;
            score += 5;
            reasons.push(`Valid chunk metadata (${chunkIndex}/${totalChunks})`);
          }
        }
      }

      // Also check for 16-bit int variant (defensive)
      if (data.length >= 2 && data[0] === 0x01 && data[1] === 0xbc) {
        if (!hasMagicPrefix) {  // Don't double-count
          hasMagicPrefix = true;
          score = 95;
          details.magicPrefix = 'INT-444';
          reasons.push('Knotwork magic prefix 0x01bc detected');
        }
      }
    }

    // Enhanced continuation detection
    // Ordiknots uses continuation output at vout=1 with ~8000-11000 sats
    if (tx.outputs.length >= 2) {
      const vout1 = tx.outputs[1];
      if (vout1.value >= 8000 && vout1.value <= 11000 &&
          vout1.scriptPubKeyType !== 'nulldata') {
        hasContinuationAtVout1 = true;
        score += 25;  // Specific ordiknots pattern
        details.continuationAtVout1 = vout1.value;
        reasons.push('Continuation output at vout=1');
      }
    }

    // Generic continuation pattern (broader detection)
    const hasContinuationOutput = tx.outputs.length >= 2 &&
      tx.outputs.some(out => out.value > 0 && out.value < 15000);

    if (hasContinuationOutput && opReturnOutputs.length > 0 && !hasContinuationAtVout1) {
      hasChainPattern = true;
      score += 20;  // Less specific than vout=1 pattern
      details.hasContinuationOutput = true;
      reasons.push('Generic continuation pattern');
    }

    // If we detected suspicious patterns, return immediately
    if (hasMagicPrefix || hasContinuationAtVout1 || hasChainPattern) {
      return {
        detected: true,
        confidence: score,
        reason: reasons.join('; '),
        details
      };
    }

    if (opReturnOutputs.length > 0) {
      const largestOpReturn = Math.max(...opReturnOutputs.map(out => {
        const data = TransactionParser.extractOpReturnData(out.scriptPubKey);
        return data ? data.length : 0;
      }));

      if (largestOpReturn > 80) {
        return {
          detected: true,
          confidence: 40,
          reason: `OP_RETURN data exceeds standard size (${largestOpReturn} bytes)`,
          details: { opReturnSize: largestOpReturn }
        };
      }
    }

    return {
      detected: false,
      confidence: 0,
      reason: 'No suspicious OP_RETURN patterns detected'
    };
  }
}
