# hello-lens

Explain TLS connections that started failing after post-quantum key exchange was switched on.

A hybrid `X25519MLKEM768` key share adds about 1.2 KB to the TLS ClientHello, so the message often no longer fits in one TCP segment. Proxies, load balancers and filters that look for the server name in the first segment can then fail, while DNS, TCP and the server all look healthy. `hello-lens` reads a packet capture and shows, for each connection, whether that is what happened.

```console
$ python hello_lens.py tests/data/loopback.pcap
127.0.0.1:47084 -> 127.0.0.1:38547  fallback.example.test
  ClientHello 1522 bytes in 2 segment(s); name complete in segment 1
  offered  X25519MLKEM768, x25519
  selected x25519 (TLS1.3)
...
5 handshakes | 2 split | 0 with the name past segment 1 | 2 offered PQ | 1 negotiated PQ | 0 without ServerHello
```

## Use

Python 3.10 or newer, no dependencies. Only capture traffic you are allowed to inspect.

```bash
tcpdump -i eth0 -w tls.pcap 'tcp port 443'
python hello_lens.py tls.pcap
python hello_lens.py tls.pcap --json --redact   # hide names and addresses before sharing
```

## What it answers

| Question | Field |
|---|---|
| Was the ClientHello split, and into how many segments? | `hello_segments` |
| Would a device that reads one segment still see the name? | `first_segment_sni` |
| Is the capture hiding the split? | `offload_suspected` |
| Did the client offer a post-quantum group? | `pq_offered` |
| Did the server accept it? | `pq_negotiated` |
| Did the server never answer? | `selected_version` is null |

Three results worth knowing, each covered by a test:

- **A split hello does not always hide the name.** It depends on where the client puts the SNI extension. Go's client sends it early, so the name stays in segment 1.
- **Offered is not negotiated.** A capture can show a post-quantum offer and a classical session.
- **A capture taken on the sending host can lie.** With segmentation offload the kernel hands the capture one oversized frame. `hello-lens` compares frame sizes with the announced MSS and reports the split as unknown.

## Limits

- TCP only. QUIC Initial packets are not decoded.
- Reads the first ClientHello and ServerHello of each connection. After a HelloRetryRequest it reports the retry and the requested group, not the second hello.
- An ECH extension is reported as present, never as "real". GREASE ECH is designed to look the same, so the visible name may be a public name.
- IP fragments are skipped, and the whole capture is loaded into memory.
- It shows what the capture proves. A missing ServerHello can also mean packet loss or one-way capture.

## Related tools

[pqsniff](https://github.com/xydac/pqsniff) and [pqc-flow](https://github.com/CipherIQ/pqc-flow) inventory post-quantum use on live networks, QUIC included. Use those for monitoring. `hello-lens` is for diagnosing one capture: where the message was cut and what a one-segment parser would miss.

Background and sources: [docs/RESEARCH.md](docs/RESEARCH.md). License: MIT.

## Tests

```bash
python -m unittest discover -s tests
```
