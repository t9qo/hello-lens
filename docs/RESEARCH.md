# Background

| Source | Used for |
|---|---|
| [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446), TLS 1.3 | Handshake layout, HelloRetryRequest marker |
| [RFC 9849](https://datatracker.ietf.org/doc/html/rfc9849), Encrypted Client Hello (March 2026) | Extension `0xfe0d`, outer and inner forms, GREASE ECH |
| [arXiv:2605.02978](https://arxiv.org/pdf/2605.02978), Observability for Post-Quantum TLS Readiness | A passive capture proves what one session negotiated, not what an endpoint supports. Unknown fields should stay unknown |
| [Hajda et al., IFIP Networking 2026](https://dl.ifip.org/db/conf/networking/networking2026/1571261276.pdf) | Daily GREASE ECH handshakes in Firefox telemetry far outnumber genuine ones, so the extension alone is weak evidence |
| [Traefik community report](https://community.traefik.io/t/tcp-router-hostsni-routing-fails-on-post-quantum-ml-kem-tls-1-3-connections-due-to-clienthello-fragmentation/29730) | A user-reported case of the failure this tool looks for |

## Test data

`tests/data/*.pcap` are real handshakes between a Go `crypto/tls` client and server on loopback, with an MSS of 1400. `offload.pcap` was taken with segmentation offload on and `loopback.pcap` with it off. All names end in `example.test`. To record your own, run `go build -o hs . && sudo python3 sniff.py out.pcap` in `tools/capture`.

The unit tests also build packets for cases that are hard to record: a name cut in half, reordering, retransmission, sequence wrap, VLAN, IPv6, pcapng and damaged files.
