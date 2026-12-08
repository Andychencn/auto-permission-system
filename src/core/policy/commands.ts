import { resolve } from "node:path";
import { commandHead, commandSegments, shellTokens } from "./shell-command.ts";
import { matchesPolicyPattern, normalizeAbs } from "./patterns.ts";
import { isRootedPath, toPosixPath } from "./user-path.ts";

function asAbsolutePath(rawToken: string, workingDirectory: string, homeDirectory: string): string | null {
	const token = toPosixPath(rawToken.trim());

	if (!token || token.startsWith("-")) {
		return null;
	}

	const posixHome = toPosixPath(homeDirectory);
	let path = token;

	if (path === "~") {
		path = posixHome;
	} else if (path.startsWith("~/")) {
		path = `${posixHome}/${path.slice(2)}`;
	} else if (!isRootedPath(path) && !path.startsWith("./") && !path.startsWith("../") && !path.includes("/")) {
		return null;
	}

	const absolute = isRootedPath(path) ? path : resolve(workingDirectory, path);

	return normalizeAbs(absolute);
}

export function matchedAskCommands(
	command: string,
	askEntries: readonly string[],
	workingDirectory: string,
	homeDirectory: string,
): string[] {
	if (!askEntries.length) {
		return [];
	}

	const matchedEntries = new Set<string>();

	for (const segment of commandSegments(command)) {
		const tokens = shellTokens(segment);
		const { head, headIndex } = commandHead(tokens);
		const loweredHead = head.toLowerCase();
		const loweredRest = tokens
			.slice(headIndex)
			.map((token) => token.toLowerCase())
			.join(" ");

		for (const entry of askEntries) {
			if (!entry) {
				continue;
			}

			const trimmed = entry.trim();
			const loweredEntry = trimmed.toLowerCase();

			if (/\s/.test(loweredEntry)) {
				const parts = loweredEntry.split(/\s+/);
				if (parts[0] === loweredHead && loweredRest.includes(loweredEntry)) {
					matchedEntries.add(trimmed);
				}
			} else if (trimmed.includes("/") || trimmed.includes("\\") || trimmed.startsWith("~")) {
				for (const rawToken of tokens.slice(headIndex + 1)) {
					const absolutePath = asAbsolutePath(rawToken, workingDirectory, homeDirectory);

					if (absolutePath && matchesPolicyPattern(absolutePath, trimmed, workingDirectory, homeDirectory)) {
						matchedEntries.add(`${head} ${rawToken}`.trim());
					}
				}
			} else if (loweredHead === loweredEntry) {
				matchedEntries.add(trimmed);
			}
		}
	}

	return [...matchedEntries];
}
