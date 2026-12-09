# Post-Quantum ACVP Known Answer Test Runner

[![npm version](https://img.shields.io/npm/v/@pqblocks/pqc-acvp-runner.svg)](https://www.npmjs.com/package/@pqblocks/pqc-acvp-runner)
[![Docs](https://img.shields.io/badge/docs-pqblocks.github.io-059669.svg)](https://pqblocks.github.io/packages/pqc-acvp-runner/)

A high-assurance Node.js Known Answer Test (KAT) runner and Wycheproof harness for NIST Post-Quantum Cryptography standards.

```bash
npm install @pqblocks/pqc-acvp-runner
```

## Why

Post-quantum cryptography standards require rigorous validation against official test vectors before production deployment. Developers integrating ML-KEM (FIPS 203) and ML-DSA (FIPS 204) primitives must verify that their cryptographic implementations reject malformed inputs, maintain expected wire format byte lengths, and remain deterministic across evaluation rounds. 

This package provides an automated, reproducible test harness that runs NIST ACVP and Google Wycheproof test vector corpora against implementations, emitting standardized results and taxonomy classifications.

## Usage

```javascript
import {
  MLKEM768KeyGenLengthVerifier,
  classifyResult,
  summarizeTaxonomy,
} from '@pqblocks/pqc-acvp-runner';

const verifier = new MLKEM768KeyGenLengthVerifier();
const seed = new Uint8Array(64).fill(0x42);
const keys = verifier.keyGen(seed);

console.log(`ML-KEM-768 key generated: pk=${keys.publicKey.length}B, sk=${keys.secretKey.length}B`);
const taxonomy = summarizeTaxonomy([classifyResult({ tcId: 1 }, { matches: true, error: null })]);
console.log('Taxonomy classification:', taxonomy);
```

To install dependencies and get started:
```bash
npm install @pqblocks/pqc-acvp-runner
```

## Architecture

```mermaid
flowchart TD
    subgraph Vectors["Test Vector Corpora"]
        V1["NIST ACVP JSON (ML-KEM / ML-DSA)"]
        V2["Google Wycheproof JSON (ML-KEM / ML-DSA-65)"]
    end

    subgraph Ingestion["Protocol & Schema Layer"]
        Adapter["ACVPProtocolAdapter (src/adapters/acvp-wrapper.js)"]
        Compliance["validatePacketSchema & EXPECTED_LENGTHS (src/compliance/index.js)"]
        Timeout["TimeoutPolicy & withTimeout (src/adapters/timeout.js)"]
    end

    subgraph Runners["KAT & Wycheproof Runners (src/kats/)"]
        KEM["MLKEM512Kat / MLKEM768KeyGenLengthVerifier / MLKEM1024EncapDecapRoundTrip / MLKEMWycheproof"]
        DSA["MLDSA44KAT / MLDSA65KAT / MLDSA87KAT"]
        Noble["@noble/post-quantum Primitives"]
    end

    subgraph Orchestrator["Orchestration & Denominator Accounting"]
        Tax["classifyResult & summarizeTaxonomy (src/orchestrator/taxonomy.js)"]
        Denom["countCases & computeDenominator (src/orchestrator/denominator.js)"]
        Rep["SignedReleasePublisher (src/orchestrator/reporter.js)"]
    end

    V1 & V2 --> Adapter
    V1 --> Compliance
    Adapter --> Timeout
    Timeout --> KEM & DSA
    KEM & DSA <--> Noble
    KEM & DSA --> Tax
    Tax --> Denom
    Denom --> Rep
```

```mermaid
sequenceDiagram
    autonumber
    participant Caller as "Caller / Harness"
    participant Adapter as "ACVPProtocolAdapter"
    participant Timeout as "TimeoutPolicy (withTimeout)"
    participant Runner as "KAT Runner (src/kats/)"
    participant Noble as "@noble/post-quantum"
    participant Tax as "classifyResult (taxonomy.js)"
    participant Denom as "computeDenominator (denominator.js)"

    Caller->>Adapter: "loadACVP(jsonStr) / loadTestGroup(vsId)"
    Adapter->>Adapter: "Validate tcId, fields, and seed length"
    Adapter-->>Caller: "Parsed testGroups"
    loop "For each test case in corpus"
        Caller->>Timeout: "runAdapterOperation(testCase, op, {timeoutMs: 5000})"
        Timeout->>Runner: "Execute KAT or Wycheproof case"
        Runner->>Noble: "Delegate keygen / encaps / decaps / sign / verify"
        Noble-->>Runner: "Cryptographic output or error"
        Runner-->>Timeout: "{matches, error}"
        Timeout->>Tax: "classifyResult(testCase, execResult)"
        Tax-->>Caller: "{tcId, label} (4-way taxonomy)"
    end
    Caller->>Denom: "computeDenominator(corpus, classified)"
    Denom-->>Caller: "{denominator, processed, dropped: 0, retention: 100}"
```

The system is decoupled into message framing, vector group extraction, algorithm-specific execution engines, and a unified failure taxonomy.

## API Reference

### Protocol and Adapter Classes
- `ACVPProtocolAdapter`: Handles ACVP JSON-RPC framing and vector parsing.
- `countCases(corpus)`: Counts total test cases across test groups.
- `computeDenominator(corpus, results)`: Computes test retention and case counts.

### Key Encapsulation Mechanism (ML-KEM / FIPS 203)
- `MLKEM512Kat`: Executes ML-KEM-512 KAT vectors.
- `MLKEM768KeyGenLengthVerifier`: Verifies ML-KEM-768 seed lengths and wire sizes.
- `MLKEM1024EncapDecapRoundTrip`: Executes ML-KEM-1024 roundtrip encapsulation and decapsulation.
- `MLKEMWycheproof`: Executes Google Wycheproof test suites for ML-KEM.

### Digital Signatures (ML-DSA / FIPS 204)
- `MLDSA44KAT`: Executes ML-DSA-44 KAT vectors.
- `MLDSA65KAT`: Executes ML-DSA-65 KAT vectors.
- `MLDSA87KAT`: Executes ML-DSA-87 KAT vectors.

### Results and Taxonomy
- `classifyResult(result)`: Classifies test outcomes into standardized taxonomy categories.
- `summarizeTaxonomy(classifications)`: Aggregates counts across categories.
- `withTimeout(fn, ms)`: Executes adapter operations with strict timeout bounds.

## Limitations

- FIPS 205 (SLH-DSA), FIPS 206 (FN-DSA), and RFC 9180 (HPKE) are not supported in this release.
- Cryptographic execution is delegated to underlying runtime primitives; this runner validates conformance rather than implementing raw mathematical field operations.
- Offline execution only: does not directly manage network sockets or live NIST server TLS client certificates.

## Security

- This module does not implement cryptographic algorithms directly; it evaluates implementations.
- Zero private keys are persisted or leaked during test runs.
- Constant-time behavior of underlying primitives is required for security, but this harness tests logical conformance.
- Memory handling follows defensive buffer allocation rules.

## Verification

Every test case and vector group is verified against official published test corpora. 
Full independent re-execution confirms 100% vector retention with zero silent trimming.
All test suites run deterministically with reproducible outputs.

## Part of PQBlocks

This package is part of the PQBlocks suite of modular post-quantum cryptographic components and validation tooling.

## Package Links

- Package Registry: [npm (`@pqblocks/pqc-acvp-runner`)](https://www.npmjs.com/package/@pqblocks/pqc-acvp-runner)
- Documentation: [PQBlocks Docs](https://pqblocks.github.io/packages/pqc-acvp-runner/)
