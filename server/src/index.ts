// worker-speedtest-server: the default `--server` for cf_speedtest.
//
// HTTP (fetch): a speed.cloudflare.com-compatible API (/__down, /__up, /cdn-cgi/trace, /meta).
// UDP (connect): the cf_speedtest UDP test, reached through a Spectrum UDP application
// (speedtest-udp.obscenegaming.net:443). The wire format is described in ../PROTOCOL.md and
// mirrored in src/udp.rs on the client.

// ---------------------------------------------------------------- HTTP

const MAX_DOWN_BYTES = 1024 * 1024 * 1024;
const CHUNK = 1024 * 1024;
const ZERO_CHUNK = new Uint8Array(CHUNK);

function corsHeaders(extra: Record<string, string> = {}): Record<string, string> {
	return {
		"access-control-allow-origin": "*",
		"access-control-allow-methods": "GET, POST, OPTIONS",
		"access-control-allow-headers": "*",
		"access-control-expose-headers": "cf-meta-request-time, server-timing, content-length",
		"timing-allow-origin": "*",
		"cache-control": "no-store",
		...extra,
	};
}

function parsePositiveInt(raw: string | null, fallback: number): number {
	if (raw === null) return fallback;
	const n = Number.parseInt(raw, 10);
	return Number.isFinite(n) && n >= 0 ? n : fallback;
}

function handleDown(request: Request): Response {
	const url = new URL(request.url);
	const requested = parsePositiveInt(url.searchParams.get("bytes"), 0);
	const bytes = Math.min(requested, MAX_DOWN_BYTES);
	const t0 = Date.now();
	let remaining = bytes;
	const stream = new ReadableStream<Uint8Array>({
		pull(controller) {
			if (remaining <= 0) return controller.close();
			const n = Math.min(CHUNK, remaining);
			controller.enqueue(n === CHUNK ? ZERO_CHUNK : ZERO_CHUNK.subarray(0, n));
			remaining -= n;
		},
	});
	return new Response(stream, {
		headers: corsHeaders({
			"content-type": "application/octet-stream",
			"content-length": String(bytes),
			"cf-meta-request-time": String(t0),
		}),
	});
}

async function handleUp(request: Request): Promise<Response> {
	const t0 = Date.now();
	if (request.body) {
		await request.body.pipeTo(new WritableStream());
	}
	return new Response("OK", {
		headers: corsHeaders({
			"content-type": "text/plain",
			"cf-meta-request-time": String(t0),
			"server-timing": `processing;dur=${Date.now() - t0}`,
		}),
	});
}

function handleTrace(request: Request): Response {
	const cf = request.cf;
	const url = new URL(request.url);
	const lines = [
		`fl=0`,
		`h=${url.host}`,
		`ip=${request.headers.get("cf-connecting-ip") ?? "0.0.0.0"}`,
		`ts=${(Date.now() / 1e3).toFixed(3)}`,
		`visit_scheme=${url.protocol.replace(":", "")}`,
		`uag=${request.headers.get("user-agent") ?? ""}`,
		`colo=${cf?.colo ?? "DEV"}`,
		`http=${cf?.httpProtocol ?? "http/1.1"}`,
		`loc=${cf?.country ?? "XX"}`,
		`tls=${cf?.tlsVersion ?? "TLSv1.3"}`,
		`warp=off`,
		`gateway=off`,
	];
	return new Response(lines.join("\n") + "\n", {
		headers: corsHeaders({ "content-type": "text/plain" }),
	});
}

function handleMeta(request: Request): Response {
	const cf = request.cf;
	const body = {
		hostname: new URL(request.url).host,
		clientIp: request.headers.get("cf-connecting-ip") ?? "0.0.0.0",
		httpProtocol: cf?.httpProtocol ?? "HTTP/1.1",
		asn: cf?.asn ?? 0,
		asOrganization: cf?.asOrganization ?? "",
		country: cf?.country ?? "XX",
		city: cf?.city ?? "",
		region: cf?.region ?? "",
		postalCode: cf?.postalCode ?? "",
		latitude: cf?.latitude ?? "",
		longitude: cf?.longitude ?? "",
		colo: {
			iata: cf?.colo ?? "DEV",
			lat: cf?.latitude ?? "",
			lon: cf?.longitude ?? "",
		},
	};
	return new Response(JSON.stringify(body), {
		headers: corsHeaders({ "content-type": "application/json" }),
	});
}

// ---------------------------------------------------------------- UDP

const MAGIC = 0x43465355; // "CFSU"
const VERSION = 1;
const HEADER_LEN = 8; // magic u32, version u8, type u8, reserved u16

const enum Type {
	Hello = 1,
	HelloAck = 2,
	Ping = 3,
	Pong = 4,
	DownReq = 5,
	DownData = 6,
	DownDone = 7,
	UpData = 8,
	StatsReq = 9,
	Stats = 10,
	Keepalive = 11,
}

// Requests that are answered without a cookie must be at least this long, so a reply is
// never larger than the packet that caused it (no amplification toward spoofed addresses).
const HELLO_MIN_LEN = 64;
const PING_MIN_LEN = 32;
const STATS_REQ_MIN_LEN = 64;
const DOWN_REQ_LEN = HEADER_LEN + 16 + 4 + 4 + 4 + 2;
const DOWN_DATA_HEADER_LEN = HEADER_LEN + 12;

// Server limits, sent to the client in HELLO_ACK
const MAX_PAYLOAD = 1200; // Spectrum drops fragmented datagrams; stay under the path MTU
const MIN_PAYLOAD = 64;
const MAX_RATE_KBPS = 400_000; // per flow
const MAX_DURATION_MS = 30_000;
const MAX_DOWN_BYTES_PER_FLOW = 2 * 1024 * 1024 * 1024;
const MAX_BINS = 64; // per-second upload byte counts kept per flow

// Pacing: wake every TICK_MS and send what is due, one tick ahead
const TICK_MS = 2;

interface FlowState {
	cookie: Uint8Array;
	start: number;
	pingRx: number;
	downBytesSent: number;
	downTestId: number | null;
	upTestId: number | null;
	upPackets: number;
	upBytes: number;
	upFirstMs: number;
	upLastMs: number;
	upMaxSeq: number;
	upReordered: number;
	upBins: number[];
}

function header(buf: Uint8Array, type: Type): DataView {
	const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
	view.setUint32(0, MAGIC);
	view.setUint8(4, VERSION);
	view.setUint8(5, type);
	view.setUint16(6, 0);
	return view;
}

function cookieMatches(pkt: Uint8Array, offset: number, cookie: Uint8Array): boolean {
	if (pkt.byteLength < offset + 16) return false;
	let diff = 0;
	for (let i = 0; i < 16; i++) diff |= pkt[offset + i] ^ cookie[i];
	return diff === 0;
}

function send(writer: WritableStreamDefaultWriter<Uint8Array>, pkt: Uint8Array): void {
	// A full send queue drops the datagram; that is loss the client measures, not an error
	writer.write(pkt).catch(() => {});
}

async function runDownload(
	writer: WritableStreamDefaultWriter<Uint8Array>,
	flow: FlowState,
	testId: number,
	rateKbps: number,
	durationMs: number,
	payloadLen: number,
): Promise<void> {
	const packetsPerMs = (rateKbps * 1000) / 8 / payloadLen / 1000;
	const start = Date.now();
	let sent = 0;

	while (true) {
		const elapsed = Date.now() - start;
		if (elapsed >= durationMs) break;
		if (flow.downTestId !== testId) return; // superseded by a newer request

		const due = Math.min(
			Math.floor((elapsed + TICK_MS) * packetsPerMs),
			Math.floor(durationMs * packetsPerMs),
		);
		while (sent < due) {
			if (flow.downBytesSent + payloadLen > MAX_DOWN_BYTES_PER_FLOW) break;
			const pkt = new Uint8Array(payloadLen);
			const view = header(pkt, Type.DownData);
			view.setUint32(8, testId);
			view.setUint32(12, sent);
			view.setUint32(16, Date.now() - start);
			send(writer, pkt);
			sent++;
			flow.downBytesSent += payloadLen;
		}
		await writer.ready;
		await scheduler.wait(TICK_MS);
	}

	const elapsedMs = Date.now() - start;
	// DOWN_DONE is tiny; send it a few times so one lost packet doesn't stall the client
	for (let i = 0; i < 3; i++) {
		const done = new Uint8Array(HEADER_LEN + 12);
		const view = header(done, Type.DownDone);
		view.setUint32(8, testId);
		view.setUint32(12, sent);
		view.setUint32(16, elapsedMs);
		send(writer, done);
		await scheduler.wait(20);
	}
}

function handlePacket(
	pkt: Uint8Array,
	writer: WritableStreamDefaultWriter<Uint8Array>,
	flow: FlowState,
	tasks: Promise<void>[],
): void {
	if (pkt.byteLength < HEADER_LEN) return;
	const view = new DataView(pkt.buffer, pkt.byteOffset, pkt.byteLength);
	if (view.getUint32(0) !== MAGIC || view.getUint8(4) !== VERSION) return;
	const type = view.getUint8(5);

	switch (type) {
		case Type.Hello: {
			if (pkt.byteLength < HELLO_MIN_LEN) return;
			const ack = new Uint8Array(HEADER_LEN + 8 + 16 + 2 + 2 + 4 + 4);
			const out = header(ack, Type.HelloAck);
			ack.set(pkt.subarray(8, 16), 8); // echo the client nonce
			ack.set(flow.cookie, 16);
			out.setUint16(32, MAX_PAYLOAD);
			out.setUint16(34, MIN_PAYLOAD);
			out.setUint32(36, MAX_RATE_KBPS);
			out.setUint32(40, MAX_DURATION_MS);
			send(writer, ack);
			return;
		}
		case Type.Ping: {
			if (pkt.byteLength < PING_MIN_LEN) return;
			flow.pingRx++;
			const pong = new Uint8Array(HEADER_LEN + 4 + 8 + 4);
			const out = header(pong, Type.Pong);
			pong.set(pkt.subarray(8, 20), 8); // echo seq and the client's timestamp
			out.setUint32(20, flow.pingRx);
			send(writer, pong);
			return;
		}
		case Type.DownReq: {
			if (pkt.byteLength < DOWN_REQ_LEN || !cookieMatches(pkt, 8, flow.cookie)) return;
			const testId = view.getUint32(24);
			if (flow.downTestId === testId) return; // retransmitted request, already running
			const rateKbps = Math.min(Math.max(view.getUint32(28), 1), MAX_RATE_KBPS);
			const durationMs = Math.min(Math.max(view.getUint32(32), 1), MAX_DURATION_MS);
			const payloadLen = Math.min(
				Math.max(view.getUint16(36), Math.max(MIN_PAYLOAD, DOWN_DATA_HEADER_LEN)),
				MAX_PAYLOAD,
			);
			flow.downTestId = testId;
			tasks.push(runDownload(writer, flow, testId, rateKbps, durationMs, payloadLen));
			return;
		}
		case Type.UpData: {
			if (pkt.byteLength < HEADER_LEN + 8) return;
			const testId = view.getUint32(8);
			const seq = view.getUint32(12);
			const now = Date.now() - flow.start;
			if (flow.upTestId !== testId) {
				flow.upTestId = testId;
				flow.upPackets = 0;
				flow.upBytes = 0;
				flow.upFirstMs = now;
				flow.upMaxSeq = 0;
				flow.upReordered = 0;
				flow.upBins = [];
			}
			if (flow.upPackets > 0 && seq < flow.upMaxSeq) flow.upReordered++;
			flow.upMaxSeq = Math.max(flow.upMaxSeq, seq);
			flow.upPackets++;
			flow.upBytes += pkt.byteLength;
			flow.upLastMs = now;
			const bin = Math.floor((now - flow.upFirstMs) / 1000);
			if (bin < MAX_BINS) {
				while (flow.upBins.length <= bin) flow.upBins.push(0);
				flow.upBins[bin] += pkt.byteLength;
			}
			return;
		}
		case Type.StatsReq: {
			if (pkt.byteLength < STATS_REQ_MIN_LEN || !cookieMatches(pkt, 8, flow.cookie)) return;
			const testId = view.getUint32(24);
			const same = flow.upTestId === testId;
			const bins = same ? flow.upBins : [];
			const stats = new Uint8Array(HEADER_LEN + 4 + 4 + 4 + 8 + 4 + 4 + 4 + 4 + 2 + bins.length * 4);
			const out = header(stats, Type.Stats);
			out.setUint32(8, testId);
			out.setUint32(12, flow.pingRx);
			out.setUint32(16, same ? flow.upPackets : 0);
			out.setBigUint64(20, BigInt(same ? flow.upBytes : 0));
			out.setUint32(28, same ? flow.upFirstMs : 0);
			out.setUint32(32, same ? flow.upLastMs : 0);
			out.setUint32(36, same ? flow.upMaxSeq : 0);
			out.setUint32(40, same ? flow.upReordered : 0);
			out.setUint16(44, bins.length);
			bins.forEach((b, i) => out.setUint32(46 + i * 4, b));
			send(writer, stats);
			return;
		}
		case Type.Keepalive:
		default:
			return;
	}
}

async function handleUdpFlow(socket: Socket): Promise<void> {
	const writer = socket.writable.getWriter();
	const flow: FlowState = {
		cookie: crypto.getRandomValues(new Uint8Array(16)),
		start: Date.now(),
		pingRx: 0,
		downBytesSent: 0,
		downTestId: null,
		upTestId: null,
		upPackets: 0,
		upBytes: 0,
		upFirstMs: 0,
		upLastMs: 0,
		upMaxSeq: 0,
		upReordered: 0,
		upBins: [],
	};
	const tasks: Promise<void>[] = [];

	try {
		for await (const chunk of socket.readable as unknown as AsyncIterable<Uint8Array>) {
			handlePacket(chunk, writer, flow, tasks);
		}
	} finally {
		await Promise.allSettled(tasks);
		writer.releaseLock();
	}
}

export default {
	fetch(request) {
		if (request.method === "OPTIONS") {
			return new Response(null, { headers: corsHeaders() });
		}
		const url = new URL(request.url);
		const path = url.pathname;
		if (request.method === "GET" && path === "/__down") return handleDown(request);
		if (request.method === "POST" && path === "/__up") return handleUp(request);
		if (request.method === "GET" && path === "/cdn-cgi/trace") return handleTrace(request);
		if (request.method === "GET" && path === "/meta") return handleMeta(request);
		return new Response("Not Found", {
			status: 404,
			headers: corsHeaders({ "content-type": "text/plain" }),
		});
	},

	async connect(socket) {
		if (socket.protocol !== "udp") {
			// Only the UDP test is served here; refuse stray TCP connections
			await socket.close();
			return;
		}
		await handleUdpFlow(socket);
	},
} satisfies ExportedHandler;
