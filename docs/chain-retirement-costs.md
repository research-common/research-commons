# Bare controller retirement costs

Feasibility evidence for [Alternative B](DESIGN-notes-chain-retirement.md)
in [#345](https://github.com/research-common/research-commons/issues/345).
December 21, 2026. All figures below concern a proposed operation. No live
key was retired. The contract experiment ran locally. The Bitcoin transaction
sizes are modeled. The USD figures apply historical market data to those
gas counts and sizes. No funds were spent.

**What the extra fee buys.** With six Ed25519 controllers, Bitcoin publication
was cheaper under every scenario below. The Ethereum registry pays once for
signature checks and a permanent, directly provable answer for later readers.
That advantage matters when many independent readers check a key
only occasionally. It matters less for a reader already indexing every Bitcoin block.
Neither chain stores the underlying Commons history. We have no benchmark
of full reader bootstrap, indexing, proof retrieval or replay.

## What was measured

A disposable Anvil 1.7.1 chain ran Osaka rules with the transaction gas cap
enabled. Solidity 0.8.33 used the IR pipeline and optimizer with 200 runs.
The two immutable registries used synthetic commitments and a test domain.
For each layout the same signer authorized the same request bytes, resetting
the test chain between layouts. Gas includes transaction overhead and calldata.

| Operation | EIP-191 secp256k1 gas | Ed25519 gas |
|---|---:|---:|
| Publish 292 bytes to an account with no code | 30,460 | 30,760 |
| Verify and store one digest | 52,255 | 1,996,879 |
| Verify and store the decision in five words | 140,774 | 2,085,222 |
| Verify and store the complete signed decision in seven words | 185,052 | 2,129,581 |
| Six complete decisions in one transaction | 1,010,309 | 12,648,878 |
| Same six decisions submitted separately | 1,110,426 | 12,748,899 |
| Deploy the seven-word registry once per algorithm | 444,845 | 1,306,930 |

The call encoded a four-byte selector and nine ABI words for key, keep flag,
D, L, M, digest of R, two signature halves and recovery byte. The test signed
a 32-byte Keccak digest binding the operation, network genesis, chain id,
contract, algorithm and decision fields. It did not freeze a production
domain, activation rule, code identity or manifest encoding.

- **Data alone.** The transaction succeeded and left the registry empty.
  The [calldata floor](https://eips.ethereum.org/EIPS/eip-7623) applied.
  Calls with verification exceeded that floor. Their ordinary calldata
  charge was just 3,784 or 3,904 gas respectively, already included above.
- **Storage.** Five words retain packed metadata and four commitments or ids.
  About 44,300 additional gas retains the signature too. Seven words let a
  reader check the authorization again using state alone. A single digest
  makes even the cutoff depend on another source.
- **Verification.** The secp256k1 path used EIP-191 and address recovery.
  Self-paid and relayed submissions consumed identical gas. The Ed25519
  path used Solidity SHA-512, curve arithmetic and the
  [ModExp precompile](https://eips.ethereum.org/EIPS/eip-7883). The six
  individual Ed25519 calls ranged from 2,095,489 to 2,156,597 gas.
- **Batching.** One loop exhausted the [16,777,216 gas cap](https://eips.ethereum.org/EIPS/eip-7825)
  as memory grew. A separate call frame per verification let six fit. This
  saved only 0.8% on Ed25519. Prefer separate transactions for independent
  collections unless atomic retirement is necessary. Simulate actual inputs.

The local checks exercised empty and occupied storage proofs against local
roots, stale proofs under a later root, both Boolean interfaces, keep and
none, altered requests, wrong domains, replay and conflicting cutoffs.
The [Commons signature package](../internal/sig) reproduced and verified
16 signatures, eight per algorithm. The Ed25519 verifier rejected all 12
[negative signature vectors](DESIGN-notes-wire-format.vectors.json).
These are spot checks of an unaudited prototype. This docs change ships
neither the harness nor a verifier. A production proposal needs independently
reproducible code, full differential tests and an end-to-end Commons reader.

### Bitcoin transaction model

Use the [candidate output sizes](DESIGN-notes-chain-retirement.md#what-is-in-the-output)
and a native P2WPKH funding input and change output. Allow 82 stripped bytes
before markers and 110 witness bytes including marker and flag, a 72-byte
signature including sighash, compressed key and framing. Round
[weight divided by four](https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki)
up once per transaction. For n outputs of size B the result is
`ceil((4 × (82 + n × B) + 110) / 4)` vbytes.

| Marker signer | Output alone | One transaction | Six markers sharing one input and change |
|---|---:|---:|---:|
| secp256k1 | 236 | 346 | 1,526 |
| Ed25519 | 247 | 357 | 1,592 |

The model assumes compatible [relay policy](https://bitcoincore.org/en/releases/30.0/).
No propagation, confirmation or actual Bitcoin spend was tested.

## Historical daily costs

All windows end December 20, 2026 inclusive, in UTC. Take daily mean sat/vB
and BTC/USD from [Bitcoin Is Data](https://bitcoinisdata.com/tx_fee_vbyte/),
daily mean [gas price in wei](https://etherscan.io/chart/gasprice?output=csv)
and [ETH/USD](https://etherscan.io/chart/etherprice?output=csv) from Etherscan.
All dates were present. Every day has equal weight.

| First day | Days | Mean BTC/USD | Mean sat/vB | Mean ETH/USD | Mean gwei |
|---|---:|---:|---:|---:|---:|
| 2026-11-21 | 30 | 51,993.21 | 2.849 | 1,542.11 | 1.636 |
| 2026-09-21 | 91 | 70,012.94 | 2.220 | 2,090.63 | 1.327 |
| 2025-12-21 | 365 | 72,450.78 | 2.100 | 2,186.00 | 0.959 |

Calculate the USD cost **on each date**, then average. For Bitcoin use
`ceil(vbytes × sat/vB) × BTC/USD / 10^8`. For Ethereum use
`gas used × gwei × ETH/USD / 10^9`. Multiplying two period averages loses
the relationship between fees and prices on the same day. For example,
the annual mean of paired costs is $2.05233 per million gas.

Each cell gives **mean USD across all days / mean USD on the lowest-fee 10%
of days**. Rank each network's dates by fee rate. Give the boundary observation
fractional weight to fill exactly 10% and split any boundary ties equally.
This is the mean within the decile, distinct from its upper threshold.

| Operation | 30 days | 91 days | 365 days |
|---|---:|---:|---:|
| Bitcoin, one secp256k1 marker | 0.50 / 0.22 | 0.51 / 0.30 | 0.52 / 0.29 |
| Bitcoin, one Ed25519 marker | 0.52 / 0.22 | 0.53 / 0.31 | 0.54 / 0.30 |
| Ethereum, Ed25519 bytes alone | 0.075 / 0.030 | 0.082 / 0.039 | 0.063 / 0.030 |
| Ethereum, one full secp256k1 record | 0.45 / 0.18 | 0.49 / 0.24 | 0.38 / 0.18 |
| Ethereum, one full Ed25519 record | 5.22 / 2.08 | 5.68 / 2.71 | 4.37 / 2.06 |
| Bitcoin, six Ed25519 markers batched | 2.30 / 1.00 | 2.36 / 1.40 | 2.40 / 1.34 |
| Ethereum, six full Ed25519 records batched | 31.03 / 12.36 | 33.76 / 16.12 | 25.96 / 12.24 |
| Ethereum, six full Ed25519 records separately | 31.28 / 12.46 | 34.03 / 16.25 | 26.16 / 12.34 |
| Deploy secp256k1 registry | 1.09 / 0.43 | 1.19 / 0.57 | 0.91 / 0.43 |
| Deploy Ed25519 registry | 3.21 / 1.28 | 3.49 / 1.67 | 2.68 / 1.27 |

Deployment is shared and excluded from the retirement rows. Estimates omit
funding transactions, relayer premiums, fee bumps and reader infrastructure.

## How much do daily averages hide?

Use the same windows and a separate hourly study. Pair observations with
[Coinbase Exchange](https://docs.cdp.coinbase.com/api-reference/exchange-api/rest-api/products/get-product-candles)
BTC-USD or ETH-USD hourly closes. For each network, average the lowest 10%
of hourly rates using the weighting above. These estimates change both the
sampling interval and the fee statistic relative to the daily market series.

- **Bitcoin.** Derived from [Bitview (bitview.space)](https://bitview.space/api/)
  under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Group
  52,128 blocks with usable observations by header timestamp. Take the median
  of the blocks' [virtual-size-weighted median effective rates](https://bitview.space/api/series/tx_effective_fee_rate_median)
  in each hour. Omit 4, 7 and 31 hours without usable data respectively.
- **Ethereum.** Mean base fee per block in each hour, all 8,760 hours.
  [Xatu](https://ethpandaops.io/data/xatu/) canonical beacon data supplied
  2,607,256 records. Canonical execution data filled 10,456 heights and
  [PublicNode](https://ethereum-rpc.publicnode.com/) supplied 71 more
  by block number, covering 24,057,254 through 26,675,036. For the USD
  scenario below add an **assumed** 0.01 gwei priority fee to each base fee.
  Actual tips and inclusion vary.

| Lowest tenth of hours | 30 days | 91 days | 365 days |
|---|---:|---:|---:|
| Bitcoin median rate, sat/vB | 0.1300 | 0.1281 | 0.1562 |
| Ethereum base fee, gwei before tip | 0.04709 | 0.04158 | 0.03440 |
| Six Bitcoin Ed25519 markers batched, USD | 0.12 | 0.14 | 0.18 |
| Six full Ethereum Ed25519 records batched, USD including assumed tip | 1.17 | 1.44 | 1.42 |

**Sensitivity.** Holding the statistic constant and first averaging each
day's hourly readings raises the annual lowest-decile estimates from 0.156
to 0.757 sat/vB and from 0.0344 to 0.0425 gwei before tips. Using Bitcoin
fees divided by total block virtual size instead of block medians gives
$1.17 for the six-marker batch in the cheapest tenth of hours over the year.
Using [GasNow standard quotes](https://gasnow.tools/gas-history/ethereum.html)
sampled every five minutes and grouped hourly gives $0.96 for the Ethereum
batch in the cheapest tenth of the last month's hours. The quote series did
not cover the longer windows.

Over the year, consecutive hours at or below each series' 10th percentile
lasted a median of one hour for Bitcoin and two for Ethereum. A missing hour
breaks a run. These are retrospective observations. They cannot predict the
next block or prove a fee persisted throughout an hour. Waiting for a low
fee is only reasonable while the key is secure.
