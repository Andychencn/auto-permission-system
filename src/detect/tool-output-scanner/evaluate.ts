/**
 * Output-gate entrypoint.
 *
 * Detection reuses the file-scanner core (known token formats, JWT,
 * private keys, bearer tokens, DB/URL credentials, keyword assignments,
 * entropy) and adds base64 blob decoding plus deep redaction so an
 * approved output can be forwarded safely.
 *
 * Every result reports `limitBytes`, `scannedBytes`, and `totalBytes`.
 */

import { redactText } from "#detect/sensitive-file-scanner/index.ts";
import { TOOL_OUTPUT_DEFAULT_ASK_THRESHOLD } from "./constants.ts";
import { addFinding, aggregateScore, scanLeaf, walk } from "./scan.ts";
import { clampLimit, estimateSize } from "./size.ts";
import type {
	ToolOutputReason,
	ToolOutputScanInput,
	ToolOutputScanOptions,
	ToolOutputScanResult,
	ToolOutputValue,
	WalkState,
} from "./types.ts";

function scanPlainString(text: string, state: WalkState, shouldRedact: boolean): ToolOutputValue | undefined {
	state.bytes = text.length;
	const trimmed = text.trim();
	let parsedJson: unknown;
	let hasParsedJson = false;

	if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
		try {
			parsedJson = JSON.parse(trimmed) as unknown;
			hasParsedJson = true;
		} catch (ignoredError) {
			void ignoredError;
		}
	}

	const leaf = scanLeaf(text, "output", state);
	const walkedJson = hasParsedJson ? walk(parsedJson, "output", state, 0) : undefined;

	if (!shouldRedact) {
		return undefined;
	}

	if (leaf.count > 0) {
		return redactText(leaf.processed).text;
	}

	if (hasParsedJson && state.findings.length > 0 && walkedJson !== undefined) {
		return JSON.stringify(walkedJson);
	}

	return leaf.processed;
}

export function scanToolOutput(input: ToolOutputScanInput): ToolOutputScanResult {
	const limitBytes = clampLimit(input.maxBytes);
	const askThreshold = input.askThreshold ?? TOOL_OUTPUT_DEFAULT_ASK_THRESHOLD;
	const estimate = estimateSize(input.output, limitBytes);

	if (estimate.exceeded) {
		return {
			decision: "ask",
			riskScore: 100,
			askThreshold,
			findings: [
				{
					type: "OUTPUT_TOO_LARGE",
					label: `output exceeds the ${limitBytes}-byte scan limit`,
					severity: "HIGH",
					score: 100,
				},
			],
			reason: "OUTPUT_TOO_LARGE",
			summary:
				`Tool output is ${estimate.bytes}${estimate.exact ? "" : "+"} bytes, ` +
				`above the ${limitBytes}-byte limit; skipped without scanning.`,
			redactedOutput: undefined,
			truncated: true,
			skipped: true,
			limitBytes,
			scannedBytes: 0,
			totalBytes: estimate.bytes,
			sizeExact: estimate.exact,
		};
	}

	const state: WalkState = {
		findings: [],
		nodes: 0,
		bytes: 0,
		maxBytes: limitBytes,
		truncated: false,
		decodedBytes: 0,
		seen: new WeakSet(),
	};

	const isPlainString = typeof input.output === "string";
	const redactedOutput: ToolOutputValue | undefined = isPlainString
		? scanPlainString(input.output as string, state, input.redact !== false)
		: walk(input.output, "output", state, 0);

	if (state.truncated) {
		addFinding(state, {
			type: "TRUNCATED_OUTPUT",
			label: "output exceeded scan limits",
			severity: "HIGH",
			score: 0,
			path: "output",
		});
	}

	const riskScore = aggregateScore(state.findings);
	const decision = state.truncated || riskScore >= askThreshold ? "ask" : "allow";

	let reason: ToolOutputReason = "CLEAN_OUTPUT";

	if (state.truncated) {
		reason = "TRUNCATED_OUTPUT";
	} else if (riskScore >= askThreshold) {
		reason = "SENSITIVE_OUTPUT";
	}

	const notable = [
		...new Set(
			state.findings
				.filter((finding) => finding.score > 0)
				.sort((a, b) => b.score - a.score)
				.slice(0, 5)
				.map((finding) => finding.label),
		),
	];

	const sizeNote = `${state.bytes}/${limitBytes} bytes`;

	let summary = `Tool output exceeded scan limits (${sizeNote})`;

	if (decision === "allow") {
		summary = `Tool output looks clean (${sizeNote} scanned)`;
	} else if (notable.length > 0) {
		summary = `Tool output may contain secrets: ${notable.join(", ")} (${sizeNote} scanned)`;
	}

	return {
		decision,
		riskScore,
		askThreshold,
		findings: state.findings,
		reason,
		summary,
		redactedOutput: input.redact === false ? undefined : redactedOutput,
		truncated: state.truncated,
		skipped: false,
		limitBytes,
		scannedBytes: state.bytes,
		totalBytes: estimate.bytes,
		sizeExact: estimate.exact,
	};
}

/**
 * Command output convenience: stdout (+ optional stderr) through the
 * output gate with the default 256 KiB limit.
 */
export function scanCommandOutput(
	stdout: string,
	stderr = "",
	options: ToolOutputScanOptions = {},
): ToolOutputScanResult {
	return scanToolOutput({
		output: stderr ? `${stdout}\n${stderr}` : stdout,
		...options,
	});
}

/** API response body convenience. */
export function scanApiResponse(body: unknown, options: ToolOutputScanOptions = {}): ToolOutputScanResult {
	return scanToolOutput({ output: body, ...options });
}

/** MCP tool-result convenience (content blocks and/or structuredContent). */
export function scanMcpToolResult(result: unknown, options: ToolOutputScanOptions = {}): ToolOutputScanResult {
	return scanToolOutput({ output: result, ...options });
}
