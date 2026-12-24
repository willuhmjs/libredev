import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	applyEvaluation,
	buildEvaluationFrame,
	createEvaluationTransport,
	createParameterEvaluator,
	evaluationFromValidations,
	parseEvaluationFrame,
	pruneHiddenValues,
} from './parameter-evaluation';
import { describeParameter } from './api/parameters';
import type { ParameterEvaluation } from './api/parameters';
import type { JsonValue } from './api/types.gen';

afterEach(() => {
	vi.unstubAllGlobals();
	vi.useRealTimers();
});

function descriptor(name: string, extra: Record<string, unknown> = {}) {
	return describeParameter({ name, schema: { type: 'string', ...extra } });
}

function evaluationOf(
	parameters: { name: string; value?: string; schema?: Record<string, unknown> }[],
	diagnostics: ParameterEvaluation['diagnostics'] = []
): ParameterEvaluation {
	return {
		parameters: parameters.map((parameter) => ({
			name: parameter.name,
			value: parameter.value ?? '',
			schema: (parameter.schema ?? { type: 'string' }) as JsonValue,
		})),
		diagnostics,
	};
}

describe('applyEvaluation', () => {
	it('replaces descriptors with the evaluated order and drops hidden parameters', () => {
		const result = applyEvaluation(
			evaluationOf([
				{ name: 'tier', value: 'gpu' },
				{
					name: 'gpu_count',
					value: '2',
					schema: {
						type: 'number',
						title: 'GPU count',
						'x-libredev': { required: true },
					},
				},
			])
		);
		expect(result.descriptors.map((d) => d.name)).toEqual(['tier', 'gpu_count']);
		expect(result.descriptors[1].title).toBe('GPU count');
		expect(result.descriptors[1].required).toBe(true);
		expect(result.errors).toEqual({});
	});

	it('carries evaluated conditional defaults and visible options into descriptors', () => {
		const result = applyEvaluation(
			evaluationOf([
				{
					name: 'size',
					value: 'a100',
					schema: {
						type: 'string',
						default: 'a100',
						'x-libredev': {
							options: [{ value: 'a100', name: 'A100', description: '', icon: '' }],
						},
					},
				},
			])
		);
		expect(result.descriptors[0].default).toBe('a100');
		expect(result.descriptors[0].options.map((option) => option.name)).toEqual(['A100']);
	});

	it('splits error and warning diagnostics by severity', () => {
		const result = applyEvaluation(
			evaluationOf(
				[{ name: 'tier' }],
				[
					{ severity: 'error', field: 'tier', code: 'option_invalid', message: 'bad tier' },
					{ severity: 'error', field: 'tier', code: 'pattern', message: 'second error' },
					{
						severity: 'warning',
						field: 'name',
						code: 'unresolved_reference',
						message: 'default references unknown `owner.nope`',
					},
				]
			)
		);
		expect(result.errors).toEqual({ tier: 'bad tier' });
		expect(result.warnings).toHaveLength(1);
	});
});

describe('pruneHiddenValues', () => {
	it('drops edits for parameters that are no longer visible', () => {
		const visible = [descriptor('tier'), descriptor('gpu_count')];
		expect(pruneHiddenValues({ tier: 'gpu', gpu_count: '4', gpu_type: 'a100' }, visible)).toEqual({
			tier: 'gpu',
			gpu_count: '4',
		});
	});
});

describe('evaluationFromValidations', () => {
	it('keeps the first message per field', () => {
		expect(
			evaluationFromValidations([
				{ field: 'tier', detail: 'first' },
				{ field: 'tier', detail: 'second' },
				{ field: 'count', detail: 'low' },
			])
		).toEqual({ tier: 'first', count: 'low' });
	});
});

describe('createParameterEvaluator', () => {
	it('debounces bursts into one evaluation of the newest inputs', async () => {
		vi.useFakeTimers();
		const transport = vi.fn(
			async (inputs) => evaluationOf([{ name: 'tier', value: 'gpu' }], []) && inputs
		);
		const onResult = vi.fn();
		const onPendingChange = vi.fn();
		const evaluator = createParameterEvaluator({
			transport: async (inputs) => {
				await transport(inputs);
				return evaluationOf([{ name: 'tier', value: 'gpu' }]);
			},
			onResult,
			onPendingChange,
		});
		evaluator.submit([{ name: 'tier', value: 'c' }]);
		evaluator.submit([{ name: 'tier', value: 'cp' }]);
		evaluator.submit([{ name: 'tier', value: 'cpu' }]);
		await vi.advanceTimersByTimeAsync(100);
		expect(transport).not.toHaveBeenCalled();
		await vi.advanceTimersByTimeAsync(300);
		expect(transport).toHaveBeenCalledTimes(1);
		expect(transport).toHaveBeenCalledWith([{ name: 'tier', value: 'cpu' }]);
		expect(onPendingChange).toHaveBeenNthCalledWith(1, true);
		expect(onPendingChange).toHaveBeenNthCalledWith(2, false);
		expect(onResult).toHaveBeenCalledTimes(1);
	});

	it('discards an older request that resolves after a newer one', async () => {
		vi.useFakeTimers();
		const resolvers: ((value: ParameterEvaluation) => void)[] = [];
		const onResult = vi.fn();
		const evaluator = createParameterEvaluator({
			transport: () => new Promise<ParameterEvaluation>((resolve) => resolvers.push(resolve)),
			onResult,
		});
		evaluator.submit([{ name: 'tier', value: 'a' }]);
		await vi.advanceTimersByTimeAsync(300);
		evaluator.submit([{ name: 'tier', value: 'b' }]);
		await vi.advanceTimersByTimeAsync(300);
		expect(resolvers).toHaveLength(2);
		resolvers[1](evaluationOf([{ name: 'second' }]));
		resolvers[0](evaluationOf([{ name: 'first' }]));
		await vi.advanceTimersByTimeAsync(0);
		expect(onResult).toHaveBeenCalledTimes(1);
		expect(onResult.mock.calls[0][0].descriptors.map((d: { name: string }) => d.name)).toEqual([
			'second',
		]);
	});

	it('routes 400 validation envelopes to onValidation and keeps old descriptors', async () => {
		vi.useFakeTimers();
		const onResult = vi.fn();
		const onValidation = vi.fn();
		const evaluator = createParameterEvaluator({
			transport: async () => {
				const error: Error & { validations?: unknown } = new Error('Invalid request.');
				error.validations = [{ field: 'ghost', detail: 'is not present in the version schema' }];
				throw error;
			},
			onResult,
			onValidation,
		});
		evaluator.submit([{ name: 'ghost', value: 'x' }]);
		await vi.advanceTimersByTimeAsync(300);
		expect(onValidation).toHaveBeenCalledWith({
			ghost: 'is not present in the version schema',
		});
		expect(onResult).not.toHaveBeenCalled();
	});

	it('reset() drops in-flight results', async () => {
		vi.useFakeTimers();
		let resolve: ((value: ParameterEvaluation) => void) | undefined;
		const onResult = vi.fn();
		const evaluator = createParameterEvaluator({
			transport: () => new Promise<ParameterEvaluation>((r) => (resolve = r)),
			onResult,
		});
		evaluator.submit([{ name: 'tier', value: 'a' }]);
		await vi.advanceTimersByTimeAsync(300);
		evaluator.reset();
		resolve?.(evaluationOf([{ name: 'late' }]));
		await vi.advanceTimersByTimeAsync(0);
		expect(onResult).not.toHaveBeenCalled();
	});
});

describe('evaluation frames', () => {
	it('builds the client frame contract', () => {
		expect(JSON.parse(buildEvaluationFrame(7, [{ name: 'tier', value: 'gpu' }]))).toEqual({
			id: '7',
			parameters: [{ name: 'tier', value: 'gpu' }],
			previous: [],
		});
	});

	it('parses result, failure, and malformed frames', () => {
		const ok = parseEvaluationFrame(
			JSON.stringify({
				id: '3',
				ok: true,
				parameters: [{ name: 'a', schema: {}, value: '' }],
				diagnostics: [],
			})
		);
		expect(ok.kind).toBe('result');
		const failure = parseEvaluationFrame(
			JSON.stringify({
				id: '4',
				ok: false,
				error: {
					message: 'Invalid request.',
					code: 'VALIDATION_FAILED',
					validations: [{ field: 'ghost', detail: 'unknown' }],
				},
			})
		);
		expect(failure).toMatchObject({
			kind: 'failure',
			id: '4',
			message: 'Invalid request.',
			validations: [{ field: 'ghost', detail: 'unknown' }],
		});
		expect(parseEvaluationFrame('not json').kind).toBe('malformed');
		expect(parseEvaluationFrame('[1]').kind).toBe('malformed');
	});
});

/** Minimal WebSocket double driving the transport tests. */
class FakeSocket {
	static OPEN = 1;
	readyState = 1;
	sent: string[] = [];
	onmessage: ((event: { data: string }) => void) | null = null;
	onclose: (() => void) | null = null;
	onerror: (() => void) | null = null;
	send(data: string): void {
		this.sent.push(data);
	}
	reply(payload: unknown): void {
		this.onmessage?.({ data: JSON.stringify(payload) });
	}
	closeNow(): void {
		this.readyState = 3;
		this.onclose?.();
	}
}

describe('createEvaluationTransport', () => {
	it('prefers the socket and matches replies by request id', async () => {
		vi.stubGlobal('WebSocket', FakeSocket);
		vi.stubGlobal('window', { location: { protocol: 'http:', host: 'ld.test' } });
		const sockets: FakeSocket[] = [];
		const transport = createEvaluationTransport('tpl', 'ver', (url) => {
			const socket = new FakeSocket();
			expect(url).toBe('ws://ld.test/api/v1/templates/tpl/versions/ver/parameters/evaluate-ws');
			sockets.push(socket);
			return socket as unknown as WebSocket;
		});
		const first = transport([{ name: 'tier', value: 'gpu' }]);
		const second = transport([{ name: 'tier', value: 'cpu' }]);
		expect(sockets).toHaveLength(1);
		expect(JSON.parse(sockets[0].sent[0]).id).toBe('1');
		expect(JSON.parse(sockets[0].sent[1]).id).toBe('2');
		// Answer out of order: the ids keep the promises aligned.
		sockets[0].reply({
			id: '2',
			ok: true,
			parameters: [{ name: 'b', schema: {}, value: 'cpu' }],
			diagnostics: [],
		});
		sockets[0].reply({
			id: '1',
			ok: true,
			parameters: [{ name: 'a', schema: {}, value: 'gpu' }],
			diagnostics: [],
		});
		expect((await first).parameters[0].name).toBe('a');
		expect((await second).parameters[0].name).toBe('b');
	});

	it('carries previous values in socket evaluation frames', async () => {
		vi.stubGlobal('WebSocket', FakeSocket);
		vi.stubGlobal('window', { location: { protocol: 'http:', host: 'ld.test' } });
		let socket: FakeSocket | undefined;
		const transport = createEvaluationTransport(
			'tpl',
			'ver',
			() => {
				socket = new FakeSocket();
				return socket as unknown as WebSocket;
			},
			[{ name: 'region', value: 'eu-west' }]
		);

		const request = transport([{ name: 'count', value: '4' }]);
		expect(JSON.parse(socket!.sent[0]).previous).toEqual([{ name: 'region', value: 'eu-west' }]);
		socket!.reply({ id: '1', ok: true, parameters: [], diagnostics: [] });
		await request;
	});

	it('rejects pending requests with the failure frame validations', async () => {
		vi.stubGlobal('WebSocket', FakeSocket);
		vi.stubGlobal('window', { location: { protocol: 'https:', host: 'ld.test' } });
		let socket: FakeSocket | undefined;
		const transport = createEvaluationTransport('tpl', 'ver', () => {
			socket = new FakeSocket();
			return socket as unknown as WebSocket;
		});
		const request = transport([]);
		socket!.reply({
			id: '1',
			ok: false,
			error: { message: 'Invalid request.', validations: [{ field: 'ghost', detail: 'nope' }] },
		});
		await expect(request).rejects.toMatchObject({ message: 'Invalid request.' });
		await expect(request).rejects.toHaveProperty('validations');
	});

	it('falls back to the one-shot route once the socket is gone', async () => {
		const fetchMock = vi.fn(
			async () =>
				new Response(
					JSON.stringify({
						parameters: [{ name: 'a', schema: { type: 'string' }, value: 'f' }],
						diagnostics: [],
					}),
					{ headers: { 'Content-Type': 'application/json' } }
				)
		);
		vi.stubGlobal('fetch', fetchMock);
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		// No WebSocket global at all: every request uses POST evaluate.
		vi.stubGlobal('WebSocket', undefined);
		const transport = createEvaluationTransport('tpl', 'ver');
		const evaluation = await transport([{ name: 'tier', value: 'cpu' }]);
		expect(evaluation.parameters[0].value).toBe('f');
		expect(fetchMock).toHaveBeenCalledOnce();
		const [path, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
		expect(path).toBe('/api/v1/templates/tpl/versions/ver/parameters/evaluate');
		expect(init.method).toBe('POST');
	});

	it('includes durable previous values in one-shot evaluation requests', async () => {
		const fetchMock = vi.fn(
			async () =>
				new Response(JSON.stringify({ parameters: [], diagnostics: [] }), {
					headers: { 'Content-Type': 'application/json' },
				})
		);
		vi.stubGlobal('fetch', fetchMock);
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		vi.stubGlobal('WebSocket', undefined);
		const transport = createEvaluationTransport('tpl', 'ver', undefined, [
			{ name: 'region', value: 'eu-west' },
		]);

		await transport([{ name: 'count', value: '4' }]);
		const [, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
		expect(JSON.parse(String(init.body))).toEqual({
			parameters: [{ name: 'count', value: '4' }],
			previous: [{ name: 'region', value: 'eu-west' }],
		});
	});
});
