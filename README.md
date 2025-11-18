# Bitcoin Spam Filter - Anti-ordiknots

A scriptable Bitcoin mempool policy filter designed to detect and block UTXO spam patterns, specifically targeting data embedding techniques like those documented in the [taproot-wizards/ordiknots](https://github.com/taproot-wizards/ordiknots) repository.

## Overview

This tool helps Bitcoin node operators identify and filter out spam transactions that use various data embedding techniques:

- **P2WSH Fake Multisig**: Detects transactions using fake pubkeys in CHECKMULTISIG scripts to embed arbitrary data
- **Chained OP_RETURN**: Identifies chains of OP_RETURN outputs with continuation patterns and "knotwork" magic prefixes
- **Custom Filters**: Scriptable filter engine supporting both JavaScript/TypeScript and Lua for custom detection rules

## Features

- 🔍 **Multiple Detection Engines**: Built-in detectors for common spam patterns
- 📊 **Scoring System**: Configurable threshold-based transaction rejection
- 🔧 **Scriptable**: Support for custom filters in JavaScript/TypeScript and Lua
- 🚀 **CLI Tool**: Command-line interface for testing and analyzing transactions
- 📦 **Modular**: Use as a library or standalone tool

## Installation

```bash
npm install
npm run build
```

## Quick Start

### Filter a Transaction

```bash
npm start filter <transaction-hex> --threshold 80 --verbose
```

### Analyze Transaction Structure

```bash
npm start analyze <transaction-hex>
```

### Run Tests

```bash
npm start test
```

## Usage

### CLI Examples

**Filter a transaction from hex:**
```bash
npm start filter 02000000000101... --threshold 75
```

**Analyze a transaction:**
```bash
npm start analyze 02000000000101...
```

**Filter with custom threshold:**
```bash
npm start filter tx.hex --threshold 50 --verbose
```

### Programmatic Usage

```typescript
import { TransactionParser, FilterEngine, FilterConfig } from './src/index.js';

const config: FilterConfig = {
  threshold: 80,
  enableP2WSHDetection: true,
  enableOpReturnDetection: true
};

const engine = new FilterEngine(config);

engine.addJSFilter((tx) => {
  return {
    accept: tx.weight < 400000,
    score: tx.weight > 400000 ? 100 : 0,
    detections: [],
    message: 'Weight check'
  };
});

const tx = TransactionParser.parseHex(txHex);
const result = engine.evaluateTransaction(tx);

if (!result.accept) {
  console.log('Transaction rejected:', result.message);
}
```

## Detection Methods

### P2WSH Fake Multisig Detection

Identifies suspicious patterns in P2WSH witness scripts based on analysis of [ordiknots](https://github.com/taproot-wizards/ordiknots):
- **Exactly 20 pubkeys** - Ordiknots uses maximum capacity (instant flag)
- Large number of pubkeys in CHECKMULTISIG (>10)
- High ratio of fake pubkeys (prefixed 0x02/0x03 with repetitive or zero-heavy data)
- **"444" magic prefix** in witness data (ordiknots signature)
- **Heavy padding patterns** in last pubkey (>20 zero bytes)
- Excessive witness script sizes

**Confidence scoring:**
- 20 pubkeys: Immediate 100% confidence (ordiknots max capacity)
- "444" prefix in data: Immediate flag as ordiknots
- High pubkey count (>10): Higher confidence
- Repetitive patterns in pubkey data: Higher confidence
- Multiple suspicious inputs: Cumulative scoring

**Enhancement:** Specifically targets ordiknots image/data embedding techniques

### Chained OP_RETURN Detection

Detects data embedding via chained OP_RETURN outputs with **improved ordiknots detection**:
- **ASCII "444" magic prefix** (0x34 0x34 0x34) - Primary ordiknots signature
- Legacy magic prefix (0x01bc / 444 as 16-bit int) - Backward compatibility
- **Continuation at vout=1** (~8000-11000 sats) - Specific ordiknots pattern
- **Chunk metadata validation** - Index/total chunk pattern (≤25 chunks)
- Generic continuation outputs (1000-15000 sats) - Broader detection
- Oversized OP_RETURN data (>80 bytes)

**Confidence scoring:**
- ASCII "444" prefix: 95% confidence (ordiknots standard)
- Continuation at vout=1: +25 points (specific pattern)
- Valid chunk metadata: +5 points (ordiknots format)
- Generic continuation: +20 points (broader pattern)
- Legacy 0x01bc prefix: 95% confidence (backward compatibility)
- Oversized OP_RETURN: 40% confidence

**Critical Fix:** Previous version checked for wrong magic prefix (0x01bc only). Now correctly detects ASCII "444" used by ordiknots.

## Custom Filters

### JavaScript/TypeScript Filters

```typescript
import { ParsedTransaction, FilterResult } from './src/types.js';

function customFilter(tx: ParsedTransaction): FilterResult {
  const hasLargeWitness = tx.inputs.some(input => 
    input.witness && input.witness.length > 15
  );
  
  return {
    accept: !hasLargeWitness,
    score: hasLargeWitness ? 70 : 0,
    detections: [],
    message: hasLargeWitness ? 'Large witness detected' : 'OK'
  };
}

engine.addJSFilter(customFilter);
```

### Lua Filters

**Note:** Lua scripting support is currently in development. The Lua engine (fengari) is designed for browser environments and is not functional in the Node.js runtime. For production use, implement custom filters using JavaScript/TypeScript as shown above.

Example Lua filter syntax (for future browser-based integration):

```lua
function evaluate_transaction(tx)
    local score = 0
    local accept = true
    
    for i, input in ipairs(tx.inputs) do
        if input.witness and #input.witness > 10 then
            score = score + 30
        end
    end
    
    if score >= 50 then
        accept = false
    end
    
    return {
        accept = accept,
        score = score,
        detections = {},
        message = "Lua filter result"
    }
end
```

**Current Status:** JavaScript/TypeScript filters are fully functional and recommended for all use cases.

## Configuration

```typescript
interface FilterConfig {
  threshold: number;
  enableP2WSHDetection: boolean;
  enableOpReturnDetection: boolean;
  customFilters?: string[];
}
```

- **threshold**: Spam score threshold for rejection (0-100+)
- **enableP2WSHDetection**: Enable P2WSH fake multisig detector
- **enableOpReturnDetection**: Enable chained OP_RETURN detector
- **customFilters**: Paths to custom filter scripts

## Architecture

```
src/
├── types.ts                    # TypeScript interfaces
├── parser.ts                   # Transaction parsing
├── filter-engine.ts            # Main filter orchestration
├── lua-engine.ts               # Lua scripting support
├── detectors/
│   ├── p2wsh-detector.ts      # P2WSH spam detection
│   └── opreturn-detector.ts   # OP_RETURN spam detection
├── cli.ts                      # Command-line interface
└── test.ts                     # Test suite

examples/
├── filters/
│   ├── high-witness-filter.ts  # Example TypeScript filter
│   └── fake-pubkey-filter.lua  # Example Lua filter
└── usage-example.ts            # Usage examples
```

## Testing

Run the built-in test suite:

```bash
npm start test
```

This will run tests against:
- P2WSH fake multisig spam transactions
- Chained OP_RETURN patterns
- Normal transactions (should pass)
- Custom filter functionality

## Integration with Bitcoin Core

To use this filter with a Bitcoin node's mempool policy:

1. Export transactions from mempool via RPC
2. Parse and filter using this tool
3. Reject transactions with scores above threshold
4. Optionally: Integrate via `testmempoolaccept` RPC call

## Testing & Documentation

### Comprehensive Test Suite

Run the full test suite including positive, negative, and edge cases:

```bash
npm run build
node dist/comprehensive-tests.js
```

**Test Coverage:**
- 7 positive tests (legitimate transactions that should pass)
- 6 negative tests (spam that should be caught)
- 4 edge case tests (borderline scenarios)

### Ordiknots-Specific Tests

Run tests specifically targeting ordiknots patterns (based on analysis of [taproot-wizards/ordiknots](https://github.com/taproot-wizards/ordiknots)):

```bash
npm run build
node dist/ordiknots-tests.js
```

**Test Coverage:**
- ASCII "444" magic prefix detection
- 16-bit int 0x01bc magic prefix (backward compatibility)
- Exactly 20 pubkeys (ordiknots max capacity)
- "444" prefix embedded in P2WSH witness data
- Continuation output at vout=1 pattern
- Chunk metadata validation
- High-entropy legitimate multisig (should pass)

### Documentation

**Detailed Analysis:**
- **[False Positive Analysis](docs/FALSE_POSITIVE_ANALYSIS.md)** - Statistical analysis of false positive risk (< 0.5%)
- **[Test Results](docs/TEST_RESULTS.md)** - Comprehensive test results and findings
- **[Entropy Detection Enhancement](docs/FALSE_POSITIVE_ANALYSIS.md#entropy-detection-enhancement)** - Proposed improvements using Shannon entropy

**Key Findings:**
- Successfully caught real JPEG inscription transaction
- False positive rate < 0.5% at default threshold (80)
- Recommended enhancement: Add Shannon entropy calculation for improved accuracy

## Contributing

To add new detection techniques:

1. Create a new detector in `src/detectors/`
2. Implement the `detect(tx: ParsedTransaction): DetectionResult` interface
3. Add tests in `src/comprehensive-tests.ts`
4. Update documentation in `docs/`

## License

MIT

## References

- [Ordiknots Repository](https://github.com/taproot-wizards/ordiknots) - Documentation of spam techniques
- [Bitcoin Core](https://github.com/bitcoin/bitcoin) - Bitcoin node implementation
- [Bitcoin Knots](https://github.com/bitcoinknots/bitcoin) - Enhanced Bitcoin node

## Disclaimer

This tool is for educational and research purposes. Use at your own risk. Always test thoroughly before deploying in production environments.
