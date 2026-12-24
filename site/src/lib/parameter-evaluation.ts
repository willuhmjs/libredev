/**
 * The reactive half of dynamic parameter evaluation (mirror of the server's
 * `templates/parameters.rs` contract).
 *
 * The creation forms call this whenever an input changes: the debounced
 * evaluator re-runs the server-side evaluation (WebSocket, falling back to
 * the one-shot POST) and the results replace the visible descriptors —
 * conditional defaults, interpolated titles/descriptions, visible options,
 * and per-field errors. Keeping the merge, error mapping, and request-id
 * bookkeeping in one pure module is what lets both creation pages and the
 * vitest suite share exactly the logic the pages run.
 */

import type { BuildParameter } from './api/types.gen';
import {
	describeParameter,
	evaluateVersionParameters,
	parameterEvaluationSocketUrl,
	type ParameterDescriptor,
	type ParameterDiagnostic,
	type ParameterEvaluation,
} from './api/parameters';

/** How long a keystroke pause must be before re-evaluating (spec: per
 * keystroke is wasteful; 300 ms feels immediate and coalesces typing). */
export const EVALUATION_DEBOUNCE_MS = 300;

export interface EvaluationResult {
	/** Evaluated descriptors in server order; hidden parameters are gone. */
	descriptors: ParameterDescriptor[];
	/** First error message per parameter field. */
	errors: Record<string, string>;
	/** Non-blocking diagnostics (e.g. unresolved interpolation). */
	warnings: ParameterDiagnostic[];
}

/** Fold one evaluation into renderable descriptors + per-field errors. */
export function applyEvaluation(evaluation: ParameterEvaluation): EvaluationResult {
	const descriptors = evaluation.parameters.map((parameter) =>
		describeParameter({ name: parameter.name, schema: parameter.schema })
	);
	const errors: Record<string, string> = {};
	const warnings: ParameterDiagnostic[] = [];
	for (const diagnostic of evaluation.diagnostics) {
		if (diagnostic.severity === 'error') {
			if (!(diagnostic.field in errors)) errors[diagnostic.field] = diagnostic.message;
		} else {
			warnings.push(diagnostic);
		}
	}
	return { descriptors, errors, warnings };
}

/** Map a rejected evaluation's validation envelope (unknown parameter names
 * arrive as a 400 with per-field validations, mirroring enqueue refusal). */
export function evaluationFromValidations(
	validations: readonly { field: string; detail: string }[] | undefined
): Record<string, string> {
	const errors: Record<string, string> = {};
	if (validations) {
		for (const validation of validations) {
			if (!(validation.field in errors)) {
				errors[validation.field] = validation.detail;
			}
		}
	}
	return errors;
}

/** Drop edits for parameters the evaluation hid, so a value typed under
 * yesterday's conditions can never ride along into the create request. */
export function pruneHiddenValues(
	values: Readonly<Record<string, string>>,
	descriptors: readonly Pick<ParameterDescriptor, 'name'>[]
): Record<string, string> {
	const visible = new Set(descriptors.map((descriptor) => descriptor.name));
	const pruned: Record<string, string> = {};
	for (const [name, value] of Object.entries(values)) {
		if (visible.has(name)) pruned[name] = value;
	}
	return pruned;
}

// ---------------------------------------------------------------------------
// Debounced latest-wins coordinator
// ---------------------------------------------------------------------------

export interface ParameterEvaluatorOptions {
	/** Runs one evaluation (fetch or socket); the coordinator owns ordering. */
	transport(inputs: BuildParameter[]): Promise<ParameterEvaluation>;
	onResult(result: EvaluationResult): void;
	onPendingChange?(pending: boolean): void;
	/** Transport failure (network, 5xx): keeps the previous result intact. */
	onFailure?(error: unknown): void;
	/** Map a 400 validation envelope onto errors without losing descriptors. */
	onValidation?(fields: Record<string, string>): void;
	delayMs?: number;
}

export interface ParameterEvaluator {
	/** Called on every form change; debounced, and only the newest request's
	 * result is ever applied (out-of-order replies are dropped). */
	submit(inputs: BuildParameter[]): void;
	/** Forget any in-flight result (template/version switch). */
	reset(): void;
	dispose(): void;
}

/**
 * Debounce + last-issued-wins state machine. The result of an older request
 * that resolves after a newer one was issued is discarded, matching the
 * socket protocol's request-id discipline on the fetch fallback path.
 */
export function createParameterEvaluator(options: ParameterEvaluatorOptions): ParameterEvaluator {
	const delay = options.delayMs ?? EVALUATION_DEBOUNCE_MS;
	let timer: ReturnType<typeof setTimeout> | undefined;
	let latestInputs: BuildParameter[] | null = null;
	let generation = 0;
	let disposed = false;

	const run = () => {
		timer = undefined;
		if (disposed || latestInputs === null) return;
		const inputs = latestInputs;
		const issued = ++generation;
		options.onPendingChange?.(true);
		void options
			.transport(inputs)
			.then((evaluation) => {
				if (disposed || issued !== generation) return;
				options.onPendingChange?.(false);
				options.onResult(applyEvaluation(evaluation));
			})
			.catch((error: unknown) => {
				if (disposed || issued !== generation) return;
				options.onPendingChange?.(false);
				const validations = (error as { validations?: { field: string; detail: string }[] })
					?.validations;
				if (validations && validations.length > 0) {
					options.onValidation?.(evaluationFromValidations(validations));
					return;
				}
				options.onFailure?.(error);
			});
	};

	return {
		submit(inputs) {
			if (disposed) return;
			latestInputs = inputs;
			if (timer !== undefined) clearTimeout(timer);
			timer = setTimeout(run, delay);
		},
		reset() {
			generation += 1;
			latestInputs = null;
			if (timer !== undefined) {
				clearTimeout(timer);
				timer = undefined;
			}
			options.onPendingChange?.(false);
		},
		dispose() {
			disposed = true;
			if (timer !== undefined) clearTimeout(timer);
			timer = undefined;
			generation += 1;
		},
	};
}

// ---------------------------------------------------------------------------
// WebSocket evaluation socket (request/response over one connection)
// ---------------------------------------------------------------------------

/** One client frame: `{ id, parameters, previous }`. The server echoes the
 * id so stale replies can be dropped — the socket stays open across edits. */
export function buildEvaluationFrame(
	id: number,
	parameters: BuildParameter[],
	previous: BuildParameter[] = []
): string {
	return JSON.stringify({ id: String(id), parameters, previous });
}

export type EvaluationFrame =
	| { kind: 'result'; id: string; result: ParameterEvaluation }
	| {
			kind: 'failure';
			id: string | null;
			message: string;
			validations?: { field: string; detail: string }[];
	  }
	| { kind: 'malformed' };

/** Parse one server frame. Frames without a usable `id` (malformed request
 * answers) surface as failures without an id and never match a pending
 * request unless exactly one is outstanding. */
export function parseEvaluationFrame(text: string): EvaluationFrame {
	let payload: Record<string, unknown>;
	try {
		const parsed: unknown = JSON.parse(text);
		if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
			return { kind: 'malformed' };
		}
		payload = parsed as Record<string, unknown>;
	} catch {
		return { kind: 'malformed' };
	}
	const id = typeof payload.id === 'string' ? payload.id : null;
	if (payload.ok === true && Array.isArray(payload.parameters)) {
		return {
			kind: 'result',
			id: id ?? '',
			result: {
				parameters: payload.parameters as ParameterEvaluation['parameters'],
				diagnostics: Array.isArray(payload.diagnostics)
					? (payload.diagnostics as ParameterDiagnostic[])
					: [],
			},
		};
	}
	if (payload.ok === false || payload.error !== undefined) {
		const envelope = (
			typeof payload.error === 'object' && payload.error !== null ? payload.error : payload
		) as Record<string, unknown>;
		const message = typeof envelope.message === 'string' ? envelope.message : 'Evaluation failed';
		const validations = Array.isArray(envelope.validations)
			? (envelope.validations as { field: string; detail: string }[])
			: undefined;
		return { kind: 'failure', id, message, validations };
	}
	return { kind: 'malformed' };
}

/**
 * Transport over one long-lived evaluation socket with automatic one-shot
 * fallback. Each `submit` from the coordinator rides the socket when it is
 * open; replies are matched by request id. Any socket trouble downgrades
 * that request (and later ones) to `evaluateVersionParameters`, so a form
 * never stops reacting because a proxy refused an upgrade.
 */
export function createEvaluationTransport(
	templateId: string,
	versionId: string,
	openSocket: (url: string) => WebSocket = (url) => new WebSocket(url),
	previous: BuildParameter[] = []
): (inputs: BuildParameter[]) => Promise<ParameterEvaluation> {
	let socket: WebSocket | null = null;
	let socketUsable = typeof WebSocket !== 'undefined';
	let sequence = 0;
	const pending = new Map<
		string,
		{ resolve: (value: ParameterEvaluation) => void; reject: (reason: unknown) => void }
	>();

	const failPending = (error: unknown) => {
		for (const waiter of pending.values()) waiter.reject(error);
		pending.clear();
	};

	const ensureSocket = (): WebSocket | null => {
		if (
			!socketUsable ||
			(socket !== null &&
				(socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CONNECTING))
		) {
			return socket;
		}
		socket = openSocket(parameterEvaluationSocketUrl(templateId, versionId));
		socket.onmessage = (event: MessageEvent) => {
			const frame = parseEvaluationFrame(String(event.data));
			if (frame.kind === 'result') {
				const waiter = pending.get(frame.id);
				if (waiter) {
					pending.delete(frame.id);
					waiter.resolve(frame.result);
				}
				return;
			}
			if (frame.kind === 'failure') {
				if (frame.id !== null) {
					const waiter = pending.get(frame.id);
					if (waiter) {
						pending.delete(frame.id);
						const error: Error & { validations?: unknown } = new Error(frame.message);
						if (frame.validations) error.validations = frame.validations;
						waiter.reject(error);
					}
				}
				return;
			}
			// malformed: nothing matched; the socket stays usable.
		};
		const drop = () => {
			socket = null;
			failPending(new Error('parameter evaluation socket closed'));
		};
		socket.onclose = drop;
		socket.onerror = drop;
		return socket;
	};

	const evaluate = (inputs: BuildParameter[]): Promise<ParameterEvaluation> =>
		evaluateVersionParameters(templateId, versionId, {
			parameters: inputs,
			...(previous.length > 0 ? { previous } : {}),
		});

	return (inputs) => {
		const socketNow = ensureSocket();
		if (socketNow !== null) {
			sequence += 1;
			const id = String(sequence);
			const request = new Promise<ParameterEvaluation>((resolve, reject) => {
				pending.set(id, { resolve, reject });
			});
			try {
				socketNow.send(buildEvaluationFrame(sequence, inputs, previous));
			} catch (error) {
				pending.delete(id);
				socketUsable = false;
				socket = null;
				return Promise.reject(error) as Promise<ParameterEvaluation>;
			}
			// A CONNECTING socket may die before the open handshake; if it
			// never answers this request, reject (the coordinator just keeps
			// the previous result) and the NEXT request rebuilds or falls back.
			return request.catch((error: unknown) => {
				if (socket === null && !socketUsable) throw error;
				if (socket === null) {
					return evaluate(inputs);
				}
				throw error;
			});
		}
		return evaluate(inputs);
	};
}
