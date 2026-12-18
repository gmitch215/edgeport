// run against a live `wrangler dev -c test/inbound/wrangler.jsonc`:
//   node --experimental-strip-types test/inbound/bench-udp.ts [host]
// prints one JSON line per variant: echo equality, sequential p50/p99 and flow-parallel throughput
import dgram from 'node:dgram';

const HOST = process.argv[2] ?? '127.0.0.1';
const VARIANTS = [
	{ name: 'stream', port: 19000 },
	{ name: 'return', port: 19001 }
];
const LATENCY_COUNT = 2000;
const WARMUP = 200;
const FLOWS = 8;
const WINDOW = 8;
const THROUGHPUT_MS = 5000;

function socketFor(port: number): Promise<dgram.Socket> {
	const s = dgram.createSocket('udp4');
	return new Promise((resolve) => {
		s.connect(port, HOST, () => resolve(s));
	});
}

function nextMessage(s: dgram.Socket, timeoutMs = 2000): Promise<Buffer> {
	return new Promise((resolve, reject) => {
		const timer = setTimeout(() => reject(new Error('no reply')), timeoutMs);
		s.once('message', (m) => {
			clearTimeout(timer);
			resolve(m);
		});
	});
}

async function equality(port: number): Promise<boolean> {
	const s = await socketFor(port);
	try {
		for (const size of [1, 2, 63, 512, 1199, 1200]) {
			const payload = Buffer.alloc(size, size & 0xff);
			payload[0] = 0x61; // never starts with the object's "push:" or "big" commands
			const got = nextMessage(s);
			s.send(payload);
			if (!payload.equals(await got)) return false;
		}
		return true;
	} finally {
		s.close();
	}
}

async function latency(port: number) {
	const s = await socketFor(port);
	const payload = Buffer.alloc(64, 0x61);
	const times: number[] = [];
	for (let i = 0; i < WARMUP + LATENCY_COUNT; i++) {
		const got = nextMessage(s);
		const t0 = process.hrtime.bigint();
		s.send(payload);
		await got;
		if (i >= WARMUP) times.push(Number(process.hrtime.bigint() - t0) / 1e6);
	}
	s.close();
	times.sort((a, b) => a - b);
	const at = (q: number) => times[Math.min(times.length - 1, Math.floor(q * times.length))]!;
	return { p50_ms: at(0.5), p99_ms: at(0.99), max_ms: times.at(-1)! };
}

async function throughput(port: number) {
	const payload = Buffer.alloc(64, 0x61);
	let echoed = 0;
	const t0 = Date.now();
	await Promise.all(
		Array.from({ length: FLOWS }, async () => {
			const s = await socketFor(port);
			let inflight = 0;
			await new Promise<void>((resolve) => {
				const fill = () => {
					while (inflight < WINDOW && Date.now() - t0 < THROUGHPUT_MS) {
						inflight++;
						s.send(payload);
					}
				};
				s.on('message', () => {
					inflight--;
					echoed++;
					if (Date.now() - t0 >= THROUGHPUT_MS) {
						if (inflight <= 0) resolve();
					} else fill();
				});
				fill();
				setTimeout(resolve, THROUGHPUT_MS + 1500);
			});
			s.close();
		})
	);
	const secs = (Date.now() - t0) / 1000;
	return { datagrams: echoed, seconds: secs, per_second: echoed / secs };
}

for (const v of VARIANTS) {
	const equal = await equality(v.port);
	const lat = await latency(v.port);
	const thr = await throughput(v.port);
	console.log(
		JSON.stringify({ variant: v.name, equal, ...lat, flows: FLOWS, window: WINDOW, ...thr })
	);
}
