# @validpay/react-native-sdk — agent context

React Native SDK for ValidPay document verification. MIT licensed. Public repository.

## Commands
```
npm run build
npm test     # jest
npm run lint
```

## Facts
- npm is at **1.4.0** (whose createIntent() the API refuses). `main` carries **1.5.0**, prepared and not published: publishing is the maintainer's decision. `createIntent()` seals with End-Cell and returns `qrMac`, which the verify URL must carry.
- The QR placement contract (size, quiet zone, position, label) is **byte-identical across the Node, Python and React Native SDKs and the ValidPay website**. A placement change lands in all four or in none — a QR that renders differently here breaks verification parity for documents already printed.
- Verification URLs point at the canonical verification origin; never hardcode an alternative host in examples.

## Notes for agents working in this repo

- Keep this file to **build, test and API facts**. This repository is public: no roadmaps, no pricing, no unreleased plans, no internal strategy.
- Wording in the README and docs must stay accurate: the seal is **tamper-evident** (any alteration is detectable), protected by a **3-of-3 key split** — never "tamper-proof", "split key", or "zero-knowledge".
- Releases are cut by the maintainer. Do not publish a package version as part of an ordinary change.
