/**
 * Redaction helpers.
 *
 * The scanner never returns raw secret values: previews redact the
 * matched value by span, and `redactText` replaces detected values in a
 * text blob with markers.
 */

import { analyzeAllAssignments } from "./assignment.ts";
import { isJwtToken, TOKEN_REGEX } from "./jwt.ts";
import { normalizeKey } from "./keys.ts";
import { KNOWN_SECRET_FORMATS, URL_QUERY_CREDENTIAL_REGEX } from "./patterns.ts";
import type { RedactedText } from "./types.ts";
import { looksLikeRealSecret } from "./value-analysis.ts";

const QUERY_CREDENTIAL_GLOBAL = new RegExp(URL_QUERY_CREDENTIAL_REGEX.source, "gi");
const BASE64_BLOB_REGEX = /(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])/g;

function looksLikePrintableText(decoded: string): boolean {
	if (decoded.length < 8) return false;
	for (let i = 0; i < decoded.length; i++) {
		const code = decoded.charCodeAt(i);
		if (code === 0xfffd) return false;
		if ((code < 0x20 && code !== 0x09 && code !== 0x0a && code !== 0x0d) || code === 0x7f) {
			return false;
		}
	}
	return true;
}

function containsEncodedSecret(decoded: string): boolean {
	if (/-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----/.test(decoded)) return true;
	if (/\b(?:Bearer|Basic)[ \t]+[A-Za-z0-9._~+/=-]{12,}/i.test(decoded)) return true;
	for (const format of KNOWN_SECRET_FORMATS) {
		if (format.regex.test(decoded)) return true;
	}
	for (const line of decoded.split(/\r?\n/)) {
		for (const hit of analyzeAllAssignments(line, true)) {
			if (hit.value && looksLikeRealSecret(hit.value, normalizeKey(hit.keyword))) {
				return true;
			}
		}
	}
	return false;
}

/**
 * Build a preview that redacts the exact value span. The old quote-based
 * masking leaked unquoted values from .env/YAML files.
 */
export function redactValuePreview(line: string, valueStart: number, valueEnd: number, maxLength = 220): string {
	const start = Math.max(0, Math.min(valueStart, line.length));
	const end = Math.max(start, Math.min(valueEnd, line.length));
	const head = line.slice(0, Math.min(start, maxLength));

	if (start >= maxLength) {
		return head;
	}

	const redacted = "***REDACTED***";
	const remaining = maxLength - head.length - redacted.length;
	const tail = remaining > 0 ? line.slice(end, end + remaining) : "";

	return head + redacted + tail;
}

/**
 * Replace detected secret values in a text blob with redaction markers.
 * Intended for preparing tool output for the model after user approval.
 * Never guarantees completeness; callers should still gate on findings.
 */
export function redactText(content: string): RedactedText {
	let text = content;
	let redactions = 0;

	const lines = text.split(/\r?\n/);

	for (let i = 0; i < lines.length; i++) {
		const line = lines[i];
		const hits = analyzeAllAssignments(line, true).filter(
			(hit) =>
				hit.value !== null &&
				hit.value.length > 0 &&
				hit.valueStart < hit.valueEnd &&
				looksLikeRealSecret(hit.value, normalizeKey(hit.keyword)),
		);

		if (hits.length === 0) {
			continue;
		}

		let updated = line;
		for (let j = hits.length - 1; j >= 0; j--) {
			const hit = hits[j];
			updated = `${updated.slice(0, hit.valueStart)}***REDACTED***${updated.slice(hit.valueEnd)}`;
			redactions += 1;
		}
		lines[i] = updated;
	}

	text = lines.join("\n");

	text = text.replace(TOKEN_REGEX, (token) => {
		if (!isJwtToken(token)) {
			return token;
		}

		redactions += 1;
		return "[REDACTED:JWT]";
	});

	const pemBody =
		/-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----[\s\S]{0,200000}?-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----/g;
	const pemMatches = text.match(pemBody);

	if (pemMatches) {
		redactions += pemMatches.length;
		text = text.replace(pemBody, "[REDACTED:PRIVATE_KEY]");
	}

	const pemBegin = /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----/g;
	const beginMatches = text.match(pemBegin);

	if (beginMatches) {
		redactions += beginMatches.length;
		text = text.replace(pemBegin, "[REDACTED:PRIVATE_KEY_BEGIN]");
	}

	const bearer = /\bBearer[ \t]+[A-Za-z0-9._~+/=-]{20,}/gi;
	const bearerMatches = text.match(bearer);

	if (bearerMatches) {
		redactions += bearerMatches.length;
		text = text.replace(bearer, "Bearer [REDACTED]");
	}

	const basic = /\bBasic[ \t]+[A-Za-z0-9+/=]{12,}/gi;
	const basicMatches = text.match(basic);

	if (basicMatches) {
		redactions += basicMatches.length;
		text = text.replace(basic, "Basic [REDACTED]");
	}

	const urlCredentials =
		/(\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mssql|redis|rediss|amqp|https?|ftp|sftp|ssh):\/\/[^:@\s/]{1,256}):[^@\s/]{1,256}@/gi;

	text = text.replace(urlCredentials, (_match, prefix: string) => {
		redactions += 1;
		return `${prefix}:***REDACTED***@`;
	});

	text = text.replace(QUERY_CREDENTIAL_GLOBAL, (match, value: string) => {
		redactions += 1;
		return `${match.slice(0, match.length - value.length)}***REDACTED***`;
	});

	for (const format of KNOWN_SECRET_FORMATS) {
		const flags = format.regex.flags.includes("g") ? format.regex.flags : `${format.regex.flags}g`;
		const global = new RegExp(format.regex.source, flags);
		const matches = text.match(global);

		if (!matches) {
			continue;
		}

		redactions += matches.length;
		text = text.replace(global, `[REDACTED:${format.label}]`);
	}

	text = text.replace(BASE64_BLOB_REGEX, (token) => {
		if (token.length % 4 !== 0) {
			return token;
		}
		try {
			const decoded = Buffer.from(token, "base64").toString("utf8");
			if (!looksLikePrintableText(decoded) || !containsEncodedSecret(decoded)) {
				return token;
			}
			redactions += 1;
			return "[REDACTED:BASE64_SECRET]";
		} catch {
			return token;
		}
	});

	return { text, redactions };
}
