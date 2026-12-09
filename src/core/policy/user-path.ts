import { homedir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const UNICODE_SPACES = /[\u00A0\u2000-\u200A\u202F\u205F\u3000]/g;
const AT_PREFIX = "@";
const FILE_URL_PREFIX = "file://";
const HOME = "~";
const HOME_PREFIX = "~/";
const WINDOWS_DRIVE_RE = /^([A-Za-z]):(\/|$)/;
const ENV_REF_RE =
	/\$\{env:([A-Za-z_][A-Za-z0-9_]*)\}|\$env:([A-Za-z_][A-Za-z0-9_]*)|%([A-Za-z_][A-Za-z0-9_]*)%|\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$(HOME|USERPROFILE|APPDATA|LOCALAPPDATA|SystemRoot|windir|ProgramData)(?=$|[\\/])/gi;

function lookupEnvValue(name: string, homeDirectory: string, env: NodeJS.ProcessEnv): string | undefined {
	if (typeof env[name] === "string" && env[name].length > 0) {
		return env[name];
	}
	const lowered = name.toLowerCase();
	for (const [key, value] of Object.entries(env)) {
		if (key.toLowerCase() === lowered && typeof value === "string" && value.length > 0) {
			return value;
		}
	}
	if (lowered === "home" && homeDirectory) {
		return homeDirectory;
	}
	return undefined;
}

/** Expand supported shell environment variable references in a path token. */
export function expandPathEnvVars(
	rawPath: string,
	homeDirectory = homedir(),
	env: NodeJS.ProcessEnv = process.env,
): string {
	return rawPath.replace(
		ENV_REF_RE,
		(match, psBrace?: string, psSimple?: string, cmdVar?: string, shBrace?: string, shSimple?: string) => {
			const name = psBrace ?? psSimple ?? cmdVar ?? shBrace ?? shSimple;
			if (!name) return match;
			const resolved = lookupEnvValue(name, homeDirectory, env);
			return resolved !== undefined ? resolved : match;
		},
	);
}

/** Normalize path separators to POSIX forward slashes and uppercase Windows drive letters. */
export function toPosixPath(rawPath: string): string {
	let posix = rawPath.replace(/\\/g, "/");
	const drive = WINDOWS_DRIVE_RE.exec(posix);
	if (drive) {
		posix = `${drive[1].toUpperCase()}:${posix.slice(2)}`;
	}
	if (posix.length > 1 && !/^[A-Za-z]:\/$/.test(posix)) {
		posix = posix.replace(/\/+$/, "");
	}
	return posix;
}

/** True for POSIX `/...` and Windows `C:/...` absolute paths (after separator normalization). */
export function isRootedPath(rawPath: string): boolean {
	const posix = rawPath.replace(/\\/g, "/");
	return posix.startsWith("/") || /^[A-Za-z]:\//.test(posix);
}

export function normalizeUserPath(
	rawPath: string,
	homeDirectory = homedir(),
	env: NodeJS.ProcessEnv = process.env,
): string {
	const foldedPath = rawPath.replace(UNICODE_SPACES, " ");
	const unanchoredPath = foldedPath.startsWith(AT_PREFIX) ? foldedPath.slice(AT_PREFIX.length) : foldedPath;
	const posixHome = toPosixPath(homeDirectory);

	if (unanchoredPath.startsWith(FILE_URL_PREFIX)) {
		try {
			return toPosixPath(fileURLToPath(unanchoredPath));
		} catch {
			const stripped = unanchoredPath.slice(FILE_URL_PREFIX.length).replace(/\\/g, "/");
			const winMatch = /^\/?([A-Za-z]:\/.*)$/.exec(stripped);
			if (winMatch) return toPosixPath(winMatch[1]);
			if (stripped.startsWith("/")) return toPosixPath(stripped);
			return toPosixPath(unanchoredPath);
		}
	}

	const expanded = expandPathEnvVars(unanchoredPath, homeDirectory, env);
	const posix = toPosixPath(expanded);

	if (posix === HOME) return posixHome;

	if (posix.startsWith(HOME_PREFIX)) return toPosixPath(join(homeDirectory, posix.slice(HOME_PREFIX.length)));

	return posix;
}
