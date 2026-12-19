# cf_speedtest UDP protocol (version 1)

The client (`src/udp.rs`) talks to the Worker's `connect()` handler (`server/src/index.ts`)
through a Spectrum UDP application with a Worker origin. Spectrum groups datagrams by client
IP and source port into a *flow*, and each flow is one `connect()` invocation, so per-flow
state lives in that invocation.

All integers are big-endian. Every packet starts with an 8-byte header:

| Offset | Size | Field                  |
|-------:|-----:|------------------------|
| 0      | 4    | magic `CFSU` (0x43465355) |
| 4      | 1    | version (1)            |
| 5      | 1    | type                   |
| 6      | 2    | reserved (0)           |

Packets with a wrong magic or version are ignored.

## Anti-amplification

A spoofed source address can't read replies, so:

- Requests answered without a cookie (HELLO, PING) must be at least as long as their reply.
- Requests that make the server send a lot (DOWN_REQ) or a variable-size reply (STATS_REQ)
  must carry the 16-byte cookie the flow was given in HELLO_ACK.

## Messages

| Type | Name       | Direction | Body (after the header) |
|-----:|------------|-----------|-------------------------|
| 1    | HELLO      | c → s     | nonce u64; padded to 64 bytes |
| 2    | HELLO_ACK  | s → c     | nonce u64, cookie [16], max_payload u16, min_payload u16, max_rate_kbps u32, max_duration_ms u32 |
| 3    | PING       | c → s     | seq u32, client_ts u64; padded to 32 bytes |
| 4    | PONG       | s → c     | seq u32, client_ts u64 (echoed), pings_received_so_far u32 |
| 5    | DOWN_REQ   | c → s     | cookie [16], test_id u32, rate_kbps u32, duration_ms u32, payload_len u16 |
| 6    | DOWN_DATA  | s → c     | test_id u32, seq u32, server_ms u32; padded to payload_len |
| 7    | DOWN_DONE  | s → c     | test_id u32, packets_sent u32, elapsed_ms u32 (sent 3 times) |
| 8    | UP_DATA    | c → s     | test_id u32, seq u32; padded (no reply) |
| 9    | STATS_REQ  | c → s     | cookie [16], test_id u32; padded to 64 bytes |
| 10   | STATS      | s → c     | test_id u32, pings_received u32, up_packets u32, up_bytes u64, up_first_ms u32, up_last_ms u32, up_max_seq u32, up_reordered u32, bin_count u16, bins [bin_count × u32] |
| 11   | KEEPALIVE  | c → s     | none (keeps the flow open during a download) |

`bins` are the bytes received in each second of the upload that matches `test_id`,
counted from its first packet.

## Test sequence (per flow)

1. HELLO until HELLO_ACK (5 tries, 400 ms each).
2. Flow 0 only: 50 PINGs at 20 ms intervals, then STATS_REQ for the server's PING count.
   Upload loss = sent − server count; download loss = server count − PONGs received.
3. DOWN_REQ (resent until the first DOWN_DATA). The server paces DOWN_DATA at the requested
   rate, then sends DOWN_DONE with the number it sent. Download loss = sent − received.
4. UP_DATA paced at the requested rate, then STATS_REQ. Upload loss = sent − up_packets.

## Server limits

`max_payload` 1200 bytes (Spectrum drops fragmented datagrams), `max_rate_kbps` 400 000 per
flow, `max_duration_ms` 30 000, and at most 2 GiB sent per flow.
