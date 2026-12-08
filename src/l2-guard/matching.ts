/**
 * Layer 2 path matching and classification: symlink-safe canonicalization,
 * policy pattern matching, the absolute-deny tier, and the outside-project
 * boundary (ADR-012).
 *
 * Adapter-free: imports only core + node builtins + the Policy type.
 */

import { existsSync, readFileSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { getAgentDir } from "@earendil-works/pi-coding-agent";
import { matchExpandedPattern, ReadPosture } from "#core/index.ts";
import { isRootedPath, normalizeUserPath, toPosixPath } from "#core/policy/user-path.ts";
import { canonicalize } from "#shared/canonicalize.ts";
import type { Policy } from "./policy.ts";

export function expandHome(path: string): string {
	return normalizeUserPath(path);
}

export { canonicalize } from "#shared/canonicalize.ts";

const CASE_INSENSITIVE_PLATFORM = process.platform === "darwin" || process.platform === "win32";

function sameOrUnder(absPath: string, root: string): boolean {
	const a = CASE_INSENSITIVE_PLATFORM ? toPosixPath(absPath).toLowerCase() : toPosixPath(absPath);
	const r = CASE_INSENSITIVE_PLATFORM ? toPosixPath(root).toLowerCase() : toPosixPath(root);
	if (a === r) return true;
	const sep = r.endsWith("/") ? "" : "/";
	return a.startsWith(`${r}${sep}`);
}

export function matchPattern(absPath: string, pattern: string, cwd: string): boolean {
	if (normalizeUserPath(pattern) === ".") {
		const resolvedCwd = canonicalize(cwd, cwd);
		return sameOrUnder(absPath, resolvedCwd);
	}

	return matchExpandedPattern(absPath, pattern, homedir());
}

export function getAbsoluteDenyPatterns(): string[] {
	const agentDir = toPosixPath(getAgentDir());
	return [
		"~/.ssh",
		"~/.gnupg",
		"~/.aws",
		"*.pem",
		"*.key",
		`${agentDir}/auth.json`,
		`${agentDir}/models.json`,
		`${agentDir}/mcp.json`,
		`${agentDir}/extensions/**`,
	];
}

export function isAbsoluteDeny(absPath: string, cwd: string): string | null {
	for (const pattern of getAbsoluteDenyPatterns()) {
		if (matchPattern(absPath, pattern, cwd)) return pattern;
	}
	return null;
}

export function isOverridden(absPath: string, cwd: string, patterns: string[] | undefined): boolean {
	if (!patterns || patterns.length === 0) return false;
	return patterns.some((pattern) => matchPattern(absPath, pattern, cwd));
}

/**
 * The absolute-deny tier denies on its own, and it is checked before the
 * overrides: "always" is never offered for credentials. Before this, the tier
 * only chose the prompt shown after denyRead/denyWrite had already matched, so
 * `*.pem`, `*.key`, `~/.aws` and auth.json stayed readable under any policy
 * that did not list them.
 */
export function isDeniedRead(rawPath: string, cwd: string, policy: Policy): string | null {
	const absolute = canonicalize(rawPath, cwd);
	const denyReason = hasDenyReadMatch(absolute, cwd, policy);

	if (denyReason) return denyReason;
	if (isOverridden(absolute, cwd, policy.overrides?.allowRead)) return null;

	return null;
}

export function hasDenyReadMatch(absolute: string, cwd: string, policy: Policy): string | null {
	const absoluteDenyPattern = isAbsoluteDeny(absolute, cwd);
	if (absoluteDenyPattern) return `absolute-deny matched "${absoluteDenyPattern}" → ${absolute}`;

	return hasPatternDenyReadMatch(absolute, cwd, policy);
}

export function hasPatternDenyReadMatch(absolute: string, cwd: string, policy: Policy): string | null {
	for (const pattern of policy.filesystem.modelDenyRead ?? []) {
		if (matchPattern(absolute, pattern, cwd)) return `modelDenyRead matched "${pattern}" → ${absolute}`;
	}

	for (const pattern of policy.filesystem.denyRead) {
		if (matchPattern(absolute, pattern, cwd)) return `denyRead matched "${pattern}" → ${absolute}`;
	}

	return null;
}

function isScopedAllowForAsk(allowPattern: string, askPattern: string, absPath: string, cwd: string): boolean {
	const home = homedir();
	const expandedAllow = normalizeUserPath(allowPattern, home);
	const expandedAsk = normalizeUserPath(askPattern, home);
	const resolvedAllow = expandedAllow === "." ? canonicalize(cwd, cwd) : expandedAllow;
	const resolvedAsk = expandedAsk === "." ? canonicalize(cwd, cwd) : expandedAsk;

	if (isRootedPath(resolvedAsk)) {
		const askBase = resolvedAsk.endsWith("/**") ? resolvedAsk.slice(0, -3) : resolvedAsk;

		if (!isRootedPath(resolvedAllow)) return false;

		if (askBase.includes("*")) {
			const staticPrefix = askBase.split("*")[0];
			return resolvedAllow.startsWith(staticPrefix) && resolvedAllow.length > staticPrefix.length;
		}

		return sameOrUnder(resolvedAllow, askBase);
	}

	const fileName = absPath.slice(absPath.lastIndexOf("/") + 1);

	if (!isRootedPath(resolvedAllow)) {
		return matchPattern(fileName, allowPattern, cwd);
	}

	return resolvedAllow === absPath || resolvedAllow.endsWith(`/${fileName}`);
}

/** A path the user chose to be asked about, not hard-denied (ADR-019). */
export function isAskRead(rawPath: string, cwd: string, policy: Policy): string | null {
	const absolute = canonicalize(rawPath, cwd);

	if (isOverridden(absolute, cwd, policy.overrides?.allowRead)) return null;

	const allowReadPatterns = policy.filesystem.allowRead ?? [];

	for (const pattern of policy.filesystem.askRead ?? []) {
		if (!matchPattern(absolute, pattern, cwd)) continue;

		const isExplicitlyAllowed = allowReadPatterns.some(
			(allowPattern) =>
				matchPattern(absolute, allowPattern, cwd) && isScopedAllowForAsk(allowPattern, pattern, absolute, cwd),
		);

		if (isExplicitlyAllowed) continue;

		return `askRead matched "${pattern}" → ${absolute}`;
	}

	return null;
}

export function isDeniedWrite(rawPath: string, cwd: string, policy: Policy): string | null {
	const absolute = canonicalize(rawPath, cwd);
	const denyReason = hasDenyWriteMatch(absolute, cwd, policy);

	if (denyReason) return denyReason;
	if (isOverridden(absolute, cwd, policy.overrides?.allowWrite)) return null;

	for (const pattern of policy.filesystem.askWrite ?? []) {
		if (matchPattern(absolute, pattern, cwd)) return `askWrite matched "${pattern}" → ${absolute}`;
	}

	const allowed = policy.filesystem.allowWrite.some((pattern) => matchPattern(absolute, pattern, cwd));
	if (!allowed) return `not under any allowWrite root → ${absolute}`;

	return null;
}

export function hasDenyWriteMatch(absolute: string, cwd: string, policy: Policy): string | null {
	const absoluteDenyPattern = isAbsoluteDeny(absolute, cwd);
	if (absoluteDenyPattern) return `absolute-deny matched "${absoluteDenyPattern}" → ${absolute}`;

	return hasPatternDenyWriteMatch(absolute, cwd, policy);
}

export function hasPatternDenyWriteMatch(absolute: string, cwd: string, policy: Policy): string | null {
	for (const pattern of policy.filesystem.denyWrite) {
		if (matchPattern(absolute, pattern, cwd)) return `denyWrite matched "${pattern}" → ${absolute}`;
	}

	return null;
}

let piRootCache: string | null | undefined;

/** pi's own package directory (docs, examples), found from the running binary. */
export function piPackageRoot(): string | null {
	if (piRootCache !== undefined) return piRootCache;
	piRootCache = null;
	try {
		let directory = dirname(realpathSync(process.argv[1] ?? ""));
		for (let depth = 0; depth < 6; depth++) {
			const packageJsonPath = join(directory, "package.json");
			if (
				existsSync(packageJsonPath) &&
				JSON.parse(readFileSync(packageJsonPath, "utf-8")).name === "@earendil-works/pi-coding-agent"
			) {
				piRootCache = toPosixPath(directory);
				break;
			}
			directory = dirname(directory);
		}
	} catch {}
	return piRootCache;
}

const ALLOW_READ_TIERS = (policy: Policy): string[] => [
	...policy.filesystem.allowWrite,
	...(policy.filesystem.allowRead ?? []),
	...(policy.overrides?.allowRead ?? []),
];

export function notAllowedReadReason(absolute: string, cwd: string, policy: Policy): string | null {
	if (ALLOW_READ_TIERS(policy).some((pattern) => matchPattern(absolute, pattern, cwd))) return null;

	const projectRoot = canonicalize(cwd, cwd);
	if (sameOrUnder(absolute, projectRoot)) return null;

	return `not in any allow list → ${absolute}`;
}

export function outsideProjectReason(abs: string, cwd: string, policy: Policy): string | null {
	const mode = policy.filesystem.outsideProject?.read ?? ReadPosture.Allow;
	if (mode === ReadPosture.Allow) return null;
	const projectRoot = canonicalize(cwd, cwd);
	if (sameOrUnder(abs, projectRoot)) return null;
	const allowedRoots = [
		...policy.filesystem.allowWrite,
		...(policy.filesystem.outsideProject?.allowRead ?? []),
		piPackageRoot(),
	]
		.filter((root): root is string => !!root)
		.map((root) => (isRootedPath(root) ? canonicalize(root, cwd) : root));
	if (allowedRoots.some((root) => matchPattern(abs, root, cwd))) return null;
	if (isOverridden(abs, cwd, policy.overrides?.allowRead)) return null;
	return `outside the project (filesystem.outsideProject.read: ${mode}) → ${abs}`;
}
