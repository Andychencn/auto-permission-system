/**
 * Assignment parsing.
 *
 * Extracts `key = value` / `key: value` pairs from a single line, with
 * bounded lookahead for block-style values on the following line:
 *
 *   PASSWORD=
 *   <value>
 *
 *   password: >
 *     <value>
 */

import { isSourceExtension } from "#detect/filename-gate/index.ts";
import { isSensitiveKey, normalizeKey } from "./keys.ts";

interface Operator {
	start: number;
	end: number;
}

function findAssignmentOperator(line: string): Operator | null {
	for (let i = 0; i < line.length; i++) {
		if (line.charCodeAt(i) !== 0x3d) {
			continue;
		}

		const previous = line[i - 1];
		const next = line[i + 1];

		if (next === "=" || next === ">") {
			i += 1;
			continue;
		}

		if (previous === "=" || previous === "!" || previous === "<" || previous === ">") {
			continue;
		}

		return { start: i, end: i + 1 };
	}

	for (let i = 0; i < line.length; i++) {
		if (line[i] !== ":") {
			continue;
		}

		if (line[i + 1] === ":" || line[i - 1] === ":") {
			continue;
		}

		if (line[i + 1] === "/" && line[i + 2] === "/") {
			continue;
		}

		return { start: i, end: i + 1 };
	}

	return null;
}

function extractSensitiveKey(left: string): string | null {
	const tokens = left.match(/[A-Za-z0-9_$.-]+/g);

	if (!tokens) {
		return null;
	}

	for (let i = tokens.length - 1; i >= 0; i--) {
		if (isSensitiveKey(normalizeKey(tokens[i]))) {
			return tokens[i];
		}
	}

	return null;
}

export interface AssignmentAnalysis {
	keyword: string;
	value: string | null;
	valueStart: number;
	valueEnd: number;
	block: boolean;
}

const BLOCK_VALUE_REGEX = /^(?:[|>][+-]?|\\)$/;

function parseAssignmentAt(
	line: string,
	operatorStart: number,
	operatorEnd: number,
	key: string,
	allowUnquoted: boolean,
): { analysis: AssignmentAnalysis; nextIndex: number } {
	const rest = line.slice(operatorEnd);
	let index = 0;

	while (index < rest.length && (rest[index] === " " || rest[index] === "\t")) {
		index++;
	}

	const valueStart = operatorEnd + index;
	const tail = rest.slice(index).trim();
	const isBlock = tail === "" || BLOCK_VALUE_REGEX.test(tail);
	const quote = rest[index];

	if (quote === '"' || quote === "'" || quote === "`") {
		let end = index + 1;

		while (end < rest.length) {
			if (rest[end] === "\\") {
				end += 2;
				continue;
			}

			if (rest[end] === quote) {
				break;
			}

			end++;
		}

		if (end >= rest.length) {
			return {
				analysis: {
					keyword: key,
					value: null,
					valueStart,
					valueEnd: valueStart,
					block: false,
				},
				nextIndex: line.length,
			};
		}

		return {
			analysis: {
				keyword: key,
				value: rest.slice(index + 1, end),
				valueStart: valueStart + 1,
				valueEnd: operatorEnd + end,
				block: false,
			},
			nextIndex: operatorEnd + end + 1,
		};
	}

	if (!allowUnquoted || isBlock) {
		return {
			analysis: {
				keyword: key,
				value: null,
				valueStart,
				valueEnd: valueStart,
				block: isBlock,
			},
			nextIndex: valueStart,
		};
	}

	let end = index;

	while (end < rest.length && !/[\s"'#;,)\]}]/.test(rest[end])) {
		end++;
	}

	if (end === index) {
		return {
			analysis: {
				keyword: key,
				value: null,
				valueStart,
				valueEnd: valueStart,
				block: false,
			},
			nextIndex: valueStart,
		};
	}

	return {
		analysis: {
			keyword: key,
			value: rest.slice(index, end),
			valueStart,
			valueEnd: valueStart + (end - index),
			block: false,
		},
		nextIndex: operatorEnd + end,
	};
}

export function analyzeAssignment(line: string, allowUnquoted: boolean): AssignmentAnalysis | null {
	const operator = findAssignmentOperator(line);

	if (!operator) {
		return null;
	}

	const key = extractSensitiveKey(line.slice(0, operator.start));

	if (!key) {
		return null;
	}

	return parseAssignmentAt(line, operator.start, operator.end, key, allowUnquoted).analysis;
}

/**
 * Scan every `key = value` / `key: value` assignment on a single line
 * (including compact single-line JSON objects with multiple fields).
 */
export function analyzeAllAssignments(line: string, allowUnquoted: boolean): AssignmentAnalysis[] {
	const results: AssignmentAnalysis[] = [];
	let segmentStart = 0;
	let cursor = 0;

	while (cursor < line.length) {
		const ch = line[cursor];

		if (ch === '"' || ch === "'" || ch === "`") {
			let end = cursor + 1;
			while (end < line.length) {
				if (line[end] === "\\") {
					end += 2;
					continue;
				}
				if (line[end] === ch) break;
				end++;
			}
			cursor = end + 1;
			continue;
		}

		if (ch === "," || ch === ";" || ch === "{" || ch === "}") {
			segmentStart = cursor + 1;
			cursor++;
			continue;
		}

		let isOperator = false;
		if (ch === "=") {
			const previous = line[cursor - 1];
			const next = line[cursor + 1];
			if (next === "=" || next === ">") {
				cursor += 2;
				continue;
			}
			if (previous !== "=" && previous !== "!" && previous !== "<" && previous !== ">") {
				isOperator = true;
			}
		} else if (ch === ":") {
			if (line[cursor + 1] !== ":" && line[cursor - 1] !== ":" && !(line[cursor + 1] === "/" && line[cursor + 2] === "/")) {
				isOperator = true;
			}
		}

		if (!isOperator) {
			cursor++;
			continue;
		}

		const left = line.slice(segmentStart, cursor);
		const key = extractSensitiveKey(left);
		const parsed = parseAssignmentAt(line, cursor, cursor + 1, key ?? "", allowUnquoted);

		if (key) {
			results.push(parsed.analysis);
		}

		const nextPos = Math.max(cursor + 1, parsed.nextIndex);
		segmentStart = nextPos;
		cursor = nextPos;
	}

	return results;
}

function leadingIndent(line: string): number {
	let count = 0;

	while (count < line.length && (line[count] === " " || line[count] === "\t")) {
		count++;
	}

	return count;
}

interface ContinuationValue {
	value: string;
	previewLine: string;
	valueStart: number;
	valueEnd: number;
	line: number;
}

function findContinuationValue(lines: string[], index: number): ContinuationValue | null {
	const baseIndent = leadingIndent(lines[index]);
	const limit = Math.min(lines.length, index + 4);

	for (let i = index + 1; i < limit; i++) {
		const candidate = lines[i];

		if (candidate.trim() === "") {
			continue;
		}

		if (leadingIndent(candidate) < baseIndent) {
			return null;
		}

		const trimmed = candidate.trim();

		if (trimmed.startsWith("- ")) {
			return null;
		}

		if (/^[A-Za-z0-9_.-]+\s*[:=]/.test(trimmed)) {
			return null;
		}

		if (trimmed.length < 4) {
			return null;
		}

		const start = candidate.indexOf(trimmed);

		return {
			value: trimmed,
			previewLine: candidate,
			valueStart: start,
			valueEnd: start + trimmed.length,
			line: i + 1,
		};
	}

	return null;
}

export { findContinuationValue };

/**
 * Extensions / names where an unquoted value is a real literal (shell,
 * Dockerfile, HCL, SQL, env/config). In code files such as .ts/.py/.go an
 * unquoted value is usually an expression (`generateToken()`), so it is
 * ignored.
 */
export function allowsUnquotedAssignment(fileName: string, extension: string): boolean {
	const lower = fileName.toLowerCase();

	if (lower === "dockerfile" || lower.startsWith("dockerfile.")) {
		return true;
	}

	const unquotedExtensions = new Set([
		".env",
		".sh",
		".bash",
		".zsh",
		".ksh",
		".fish",
		".tf",
		".tfvars",
		".hcl",
		".sql",
		".ini",
		".properties",
		".conf",
		".cfg",
		".cnf",
		".config",
		".toml",
		".yaml",
		".yml",
		".json",
		".json5",
	]);

	if (unquotedExtensions.has(extension)) {
		return true;
	}

	return !isSourceExtension(extension);
}
