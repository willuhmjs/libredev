import { describe, expect, it } from 'vitest';
import { decodeControl, encodeControl, isUuid } from './protocol';

const SESSION = '123e4567-e89b-42d3-a456-426614174000';

describe('terminal control protocol', () => {
	it('decodes explicit ready, resize, and exit wire frames', () => {
		expect(decodeControl(`{"type":"ready","session":"${SESSION}"}`)).toEqual({
			type: 'ready',
			session: SESSION,
		});
		expect(decodeControl('{"type":"resize","cols":120,"rows":40}')).toEqual({
			type: 'resize',
			cols: 120,
			rows: 40,
		});
		expect(decodeControl('{"type":"exit","code":7}')).toEqual({ type: 'exit', code: 7 });
		expect(decodeControl('{"type":"exit","code":null}')).toEqual({
			type: 'exit',
			code: null,
		});
		expect(decodeControl('{"type":"exit"}')).toEqual({ type: 'exit', code: null });
	});

	it('encodes exact JSON control frames', () => {
		expect(encodeControl({ type: 'ready', session: SESSION })).toBe(
			`{"type":"ready","session":"${SESSION}"}`
		);
		expect(encodeControl({ type: 'resize', cols: 120, rows: 40 })).toBe(
			'{"type":"resize","cols":120,"rows":40}'
		);
		expect(encodeControl({ type: 'exit', code: null })).toBe('{"type":"exit","code":null}');
	});

	it('rejects malformed frames, invalid values, and unknown fields', () => {
		const frames = [
			'not json',
			'null',
			'[]',
			'{"type":"unknown"}',
			'{"type":"ready","session":"not-a-uuid"}',
			`{"type":"ready","session":"${SESSION}","extra":true}`,
			'{"type":"resize","cols":0,"rows":24}',
			'{"type":"resize","cols":80,"rows":1001}',
			'{"type":"resize","cols":80.5,"rows":24}',
			'{"type":"exit","code":"0"}',
		];
		for (const frame of frames) {
			expect(() => decodeControl(frame), frame).toThrow('Invalid terminal control frame');
		}
		expect(isUuid(SESSION)).toBe(true);
		expect(isUuid('123e4567e89b42d3a456426614174000')).toBe(false);
		expect(isUuid(null)).toBe(false);
	});
});
