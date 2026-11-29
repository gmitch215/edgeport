/// <reference types="vite/client" />
import { describe, expect, it } from 'vitest';

const RELATIVE = /(?:\bfrom\s+|\bimport\s*\(\s*|\bimport\s+)(['"])(\.{1,2}(?:\/[^'"]*)?)\1/g;
const files = import.meta.glob<string>('../../src/**/*.ts', {
	query: '?raw',
	import: 'default',
	eager: true
});

describe('relative specifiers in src', () => {
	it('end in .js so the emitted .d.ts files resolve under node16 and nodenext (issue 67)', () => {
		expect(Object.keys(files).length).toBeGreaterThan(50);
		const bad: string[] = [];
		for (const [file, text] of Object.entries(files)) {
			for (const m of text.matchAll(RELATIVE)) {
				if (!/\.(js|json)$/.test(m[2]!)) bad.push(`${file}: ${m[2]}`);
			}
		}
		expect(bad).toEqual([]);
	});
});
