import { commandHead, commandSegments, shellTokens } from "./shell-command.ts";
import { somePatternMatches } from "./patterns.ts";
import { embeddedPathTokens, looksLikePath, resolveTokenPaths, type PathCandidateOptions } from "./path-tokens.ts";
import type { FilesystemPolicy } from "./classify.ts";

const WRITE_COMMANDS = new Set([
	"touch",
	"truncate",
	"rm",
	"unlink",
	"shred",
	"mkdir",
	"rmdir",
	"chmod",
	"chown",
	"chgrp",
	"unzip",
	"tee",
	"set-content",
	"sc",
	"add-content",
	"ac",
	"out-file",
	"remove-item",
	"ri",
	"del",
	"erase",
	"rd",
	"new-item",
	"ni",
	"clear-content",
	"clc",
	"rename-item",
	"rni",
]);

const COPY_COMMANDS = new Set([
	"cp",
	"mv",
	"install",
	"ln",
	"rsync",
	"scp",
	"copy-item",
	"cpi",
	"copy",
	"move-item",
	"mi",
	"move",
	"xcopy",
	"robocopy",
]);

/**
 * Heads that take the program as an inline argument. `node -e "…"` writes with
 * its own file API, so no redirect, known writer or in-place flag names the
 * target: the program text is the only evidence, and a write API next to a
 * protected path is what this rule reads (ADR-051).
 */
const INLINE_CODE_HEADS = new Set([
	"node",
	"nodejs",
	"tsx",
	"deno",
	"bun",
	"python",
	"python2",
	"python3",
	"perl",
	"ruby",
	"php",
	"lua",
	"osascript",
	"powershell",
	"pwsh",
]);

const INLINE_CODE_FLAGS = new Set(["-e", "--eval", "-p", "--print", "-c", "-r", "eval", "-command"]);

/** File-writing APIs. Reading one of these next to a path is what a reader is not. */
const WRITE_API_PATTERN =
	/\b(?:writeFile|appendFile|createWriteStream|writeSync|writelines|write_text|write_bytes|openSync|shutil\.|copyFile|renameSync|unlinkSync|rmSync|rmdirSync|mkdirSync|chmodSync|truncate|WriteAllText|WriteAllBytes|WriteAllLines|AppendAllText|AppendAllLines|StreamWriter|FileStream|Set-Content|Add-Content|Out-File)|\.write\(|\bgit\s+config\b/i;

const DIRECT_DOTNET_WRITE_PATTERN =
	/\b(?:WriteAllText|WriteAllBytes|WriteAllLines|AppendAllText|AppendAllLines|StreamWriter|FileStream)\b/i;

const GIT_CONFIG_READONLY_FLAGS = new Set([
	"--list",
	"-l",
	"--get",
	"--get-all",
	"--get-regexp",
	"--get-urlmatch",
	"--get-color",
	"--get-colorbool",
]);

const IN_PLACE_EDITORS = new Set(["sed", "perl"]);
const IN_PLACE_FLAG = /^(?:-i|--in-place)/;
const REDIRECT_PATTERN = /^(?:\d*)(?:>>?|<)(.+)$/;
const REDIRECT_OPERATOR_PATTERN = /^(?:\d*)(?:>>?|<)$/;
const DATA_DESTINATION_PATTERN = /^of=(.+)$/;
const FLAG_PREFIX_PATTERN = /^-/;
const URL_SCHEME_PATTERN = /^[a-z][a-z0-9+.-]*:\/\//i;
const WHITESPACE_CHAR_PATTERN = /\s/;

function isWriteTargetToken(token: string): boolean {
	if (looksLikePath(token)) return true;

	if (!token || FLAG_PREFIX_PATTERN.test(token) || URL_SCHEME_PATTERN.test(token)) return false;
	if (WHITESPACE_CHAR_PATTERN.test(token)) return false;

	return token.includes(".");
}

function isInlineCodeWrite(head: string, operands: readonly string[], segment: string): boolean {
	if (!INLINE_CODE_HEADS.has(head.toLowerCase())) return false;
	if (!operands.some((operand) => INLINE_CODE_FLAGS.has(operand.toLowerCase()))) return false;

	return WRITE_API_PATTERN.test(segment);
}

function writePathCandidates(
	command: string,
	workingDirectory: string,
	homeDirectory: string,
	options: PathCandidateOptions,
): string[] {
	const foundPaths = new Set<string>();

	const addPaths = (token: string): void => {
		for (const absolutePath of resolveTokenPaths(token, workingDirectory, homeDirectory, options)) {
			foundPaths.add(absolutePath);
		}
	};

	for (const segment of commandSegments(command)) {
		const tokens = shellTokens(segment);
		const { head, headIndex } = commandHead(tokens);
		const loweredHead = head.toLowerCase();
		const operands = tokens.slice(headIndex + 1);
		const pathOperands = operands.filter(isWriteTargetToken);

		for (let index = 0; index < operands.length; index++) {
			const token = operands[index];

			if (REDIRECT_OPERATOR_PATTERN.test(token)) {
				if (operands[index + 1]) addPaths(operands[index + 1]);
				index++;
				continue;
			}

			const redirectTarget = REDIRECT_PATTERN.exec(token)?.[1];
			if (redirectTarget) addPaths(redirectTarget);

			const dataDestination = DATA_DESTINATION_PATTERN.exec(token)?.[1];
			if (dataDestination) addPaths(dataDestination);
		}

		if (isInlineCodeWrite(loweredHead, operands, segment)) {
			for (const token of embeddedPathTokens(segment)) addPaths(token);
			for (const operand of operands) {
				for (const token of embeddedPathTokens(operand)) addPaths(token);
			}

			continue;
		}

		if (DIRECT_DOTNET_WRITE_PATTERN.test(segment)) {
			for (const candidate of embeddedPathTokens(segment)) addPaths(candidate);
			for (const token of tokens) {
				for (const candidate of embeddedPathTokens(token)) addPaths(candidate);
			}
		}

		if (loweredHead === "git") {
			const subcommandIndex = operands.findIndex((operand) => !FLAG_PREFIX_PATTERN.test(operand));
			if (subcommandIndex >= 0 && operands[subcommandIndex].toLowerCase() === "config") {
				const configArgs = operands.slice(subcommandIndex + 1);
				const isReadOnly = configArgs.some((arg) => GIT_CONFIG_READONLY_FLAGS.has(arg.toLowerCase()));
				if (!isReadOnly) {
					let explicitTarget: string | undefined;
					let isGlobal = false;
					for (let i = 0; i < configArgs.length; i++) {
						const arg = configArgs[i];
						const lower = arg.toLowerCase();
						if (lower === "--global") {
							isGlobal = true;
						} else if (lower === "-f" || lower === "--file") {
							explicitTarget = configArgs[i + 1];
							i++;
						} else if (lower.startsWith("--file=")) {
							explicitTarget = arg.slice("--file=".length);
						}
					}
					if (explicitTarget) {
						addPaths(explicitTarget);
					} else if (isGlobal) {
						addPaths("~/.gitconfig");
					} else {
						addPaths(".git/config");
					}
				}
			}
		}

		if (WRITE_COMMANDS.has(loweredHead)) {
			pathOperands.forEach(addPaths);
			continue;
		}

		if (IN_PLACE_EDITORS.has(loweredHead) && operands.some((token) => IN_PLACE_FLAG.test(token))) {
			pathOperands.forEach(addPaths);
			continue;
		}

		if (COPY_COMMANDS.has(loweredHead)) {
			const destination = pathOperands.pop();

			if (destination) addPaths(destination);
		}
	}

	return [...foundPaths];
}

export function deniedWriteCandidates(
	command: string,
	workingDirectory: string,
	homeDirectory: string,
	filesystem: FilesystemPolicy,
	resolvePath: (path: string) => string = (path) => path,
	options: PathCandidateOptions = {},
): string[] {
	const candidates = writePathCandidates(command, workingDirectory, homeDirectory, options).map(resolvePath);

	return [...new Set(candidates)].filter((candidatePath) =>
		somePatternMatches(candidatePath, filesystem.denyWrite, workingDirectory, homeDirectory),
	);
}

export function askWriteCandidates(
	command: string,
	workingDirectory: string,
	homeDirectory: string,
	filesystem: FilesystemPolicy,
	resolvePath: (path: string) => string = (path) => path,
	options: PathCandidateOptions = {},
): string[] {
	const askWritePatterns = filesystem.askWrite ?? [];

	if (!askWritePatterns.length) {
		return [];
	}

	const candidates = writePathCandidates(command, workingDirectory, homeDirectory, options).map(resolvePath);

	return [...new Set(candidates)].filter(
		(candidatePath) =>
			!somePatternMatches(candidatePath, filesystem.denyWrite, workingDirectory, homeDirectory) &&
			somePatternMatches(candidatePath, askWritePatterns, workingDirectory, homeDirectory),
	);
}
