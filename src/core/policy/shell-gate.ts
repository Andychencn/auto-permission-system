import { homedir } from "node:os";
import { deniedReadCandidates } from "./fence.ts";
import { deniedWriteCandidates } from "./write-fence.ts";
import { matchedAskCommands } from "./commands.ts";
import { expandPathEnvVars } from "./user-path.ts";
import type { FilesystemPolicy } from "./classify.ts";

const UNRESOLVED_SENSITIVE_ENV_RE =
	/(?:\$\{?env:|%)(APPDATA|LOCALAPPDATA|USERPROFILE|SystemRoot|windir|ProgramData|HOME)\b\}?%?/i;

export const SENSITIVE_SHELL_ENV_KEYS = new Set([
	"pi_coding_agent_dir",
	"pi_coding_agent_session_dir",
	"pi_session_file",
]);

/** Remove Pi agent/session location environment variables before spawning a shell subprocess. */
export function stripSensitiveShellEnv(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
	const cleaned: NodeJS.ProcessEnv = {};
	for (const [key, value] of Object.entries(env)) {
		if (value === undefined) continue;
		if (SENSITIVE_SHELL_ENV_KEYS.has(key.toLowerCase())) continue;
		cleaned[key] = value;
	}
	return cleaned;
}

const BUILTIN_CREDENTIAL_DUMP_PATTERNS: ReadonlyArray<{ pattern: RegExp; label: string }> = [
	{ pattern: /\b(?:get-childitem|gci|dir|ls|get-item|gi)\s+env:/iu, label: "environment enumeration (Env:)" },
	{
		pattern: /\breg(?:\.exe)?\s+(?:save|export)\b[^\n]*(?:\\|\b)(?:sam|security|system)\b/iu,
		label: "registry hive export",
	},
	{ pattern: /\brundll32(?:\.exe)?\b[^\n]*keymgr/iu, label: "Windows credential manager dump" },
	{
		pattern: /(?:^|[;&|\n])\s*(?:cmdkey|vaultcmd|sekurlsa|printenv)(?:\.exe)?(?:\s|$)/iu,
		label: "credential/environment dump command",
	},
	{
		pattern: /(?:^|[;&|\n])\s*(?:env|set)(?:\.exe)?\s*(?:$|[;&|\n])/iu,
		label: "environment dump command",
	},
];

export interface ShellPolicyView {
	filesystem: FilesystemPolicy;
	commands?: { allow?: string[]; ask?: string[]; deny?: string[] };
}

export type ShellGateDecision =
	| { decision: "allow" }
	| { decision: "block"; reason: string; note: string }
	| { decision: "ask"; matched: string[]; reason: string };

/**
 * Layer 1.5 pre-execution shell fence (cross-platform, pure TS):
 * 1. Hard-block credential/environment dump commands and explicit `commands.deny`;
 * 2. Hard-block commands reading or writing `denyRead / denyWrite / absoluteDenies` paths;
 * 3. Prompt only when explicitly listed in `commands.ask`;
 * 4. Auto-Accept all other commands.
 */
export function evaluateShellCommand(
	command: string,
	cwd: string,
	policy: ShellPolicyView,
	options: {
		home?: string;
		absoluteDenies?: readonly string[];
		resolvePath?: (path: string) => string;
	} = {},
): ShellGateDecision {
	const trimmed = command.trim();
	if (!trimmed) {
		return { decision: "allow" };
	}

	const home = options.home ?? homedir();
	const resolvePath = options.resolvePath ?? ((path: string) => path);

	for (const entry of BUILTIN_CREDENTIAL_DUMP_PATTERNS) {
		if (entry.pattern.test(trimmed)) {
			return {
				decision: "block",
				reason: `Command blocked by policy: ${entry.label} is not permitted.`,
				note: "shell-credential-dump",
			};
		}
	}

	const expandedPreview = expandPathEnvVars(trimmed, home, process.env);
	const unresolvedSensitive = UNRESOLVED_SENSITIVE_ENV_RE.exec(expandedPreview);
	if (unresolvedSensitive) {
		return {
			decision: "block",
			reason: `Command blocked by policy: unresolved sensitive environment path (${unresolvedSensitive[0]}) is not permitted.`,
			note: "shell-unresolved-sensitive-env",
		};
	}

	const denyCommands = policy.commands?.deny ?? [];
	if (denyCommands.length > 0) {
		const matchedDeny = matchedAskCommands(trimmed, denyCommands, cwd, home);
		if (matchedDeny.length > 0) {
			return {
				decision: "block",
				reason: `Command blocked by policy: denied command (${matchedDeny.join(", ")}).`,
				note: "shell-command-deny",
			};
		}
	}

	const absoluteDenies = options.absoluteDenies ?? [];
	const effectiveFilesystem: FilesystemPolicy = {
		...policy.filesystem,
		denyRead: [...policy.filesystem.denyRead, ...absoluteDenies],
		denyWrite: [...policy.filesystem.denyWrite, ...absoluteDenies],
	};

	const deniedReads = deniedReadCandidates(trimmed, cwd, home, effectiveFilesystem, resolvePath);
	if (deniedReads.length > 0) {
		return {
			decision: "block",
			reason: `Command blocked by policy: reading protected path is not permitted (${deniedReads[0]}).`,
			note: "shell-deny-read",
		};
	}

	const deniedWrites = deniedWriteCandidates(trimmed, cwd, home, effectiveFilesystem, resolvePath);
	if (deniedWrites.length > 0) {
		return {
			decision: "block",
			reason: `Command blocked by policy: writing protected path is not permitted (${deniedWrites[0]}).`,
			note: "shell-deny-write",
		};
	}

	const askCommands = policy.commands?.ask ?? [];
	if (askCommands.length > 0) {
		const matchedAsk = matchedAskCommands(trimmed, askCommands, cwd, home);
		if (matchedAsk.length > 0) {
			return {
				decision: "ask",
				matched: matchedAsk,
				reason: `command matched ask policy (${matchedAsk.join(", ")})`,
			};
		}
	}

	return { decision: "allow" };
}
