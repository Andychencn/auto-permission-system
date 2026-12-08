import assert from "node:assert/strict";
import {
	deniedReadCandidates,
	deniedWriteCandidates,
	evaluateShellCommand,
	isRootedPath,
	matchedAskCommands,
	matchExpandedPattern,
	matchesPolicyPattern,
	normalizeAbs,
	stripSensitiveShellEnv,
	toPosixPath,
	unknownPolicyKeys,
} from "#core/index.ts";
import { evaluateMcpCall } from "#detect/index.ts";
import { askMain, MainChoice } from "#ui/ask-flow.ts";

let pass = 0;
function check(name, fn) {
	fn();
	pass++;
}
async function checkAsync(name, fn) {
	await fn();
	pass++;
}

// F-2: Windows path & drive normalization
check("toPosixPath normalizes separators and drive letter", () => {
	assert.equal(toPosixPath("c:\\Users\\Alice\\repo\\"), "C:/Users/Alice/repo");
	assert.equal(toPosixPath("D:\\work\\a\\b.txt"), "D:/work/a/b.txt");
	assert.equal(isRootedPath("C:\\Users\\Alice"), true);
	assert.equal(isRootedPath("C:/Users/Alice"), true);
	assert.equal(isRootedPath("/etc/passwd"), true);
	assert.equal(isRootedPath("notes/a.md"), false);
});

check("normalizeAbs preserves Windows drive without leading slash", () => {
	assert.equal(normalizeAbs("c:\\Users\\Alice\\proj\\..\\proj\\.env"), "C:/Users/Alice/proj/.env");
	assert.equal(normalizeAbs("/a/b/../c"), "/a/c");
});

check("matchExpandedPattern supports Windows roots, wildcard allowWrite, and relative multi-segment globs", () => {
	const home = "C:/Users/Alice";
	const cwd = "C:/Users/Alice/work";
	assert.equal(matchesPolicyPattern("C:/Users/Alice/work/reports/out.md", ".", cwd, home), true);
	assert.equal(matchesPolicyPattern("c:/users/alice/work/reports/out.md", ".", cwd, home), process.platform === "win32" || process.platform === "darwin");
	assert.equal(matchExpandedPattern("D:/other/out.md", "*", home), true);
	assert.equal(matchExpandedPattern("C:/Users/Alice/.ssh/id_ed25519", "~/.ssh", home), true);
	assert.equal(matchExpandedPattern("C:/repo/.git/hooks/pre-commit", "**/.git/hooks", home), true);
	assert.equal(matchExpandedPattern("C:/repo/.git/config", "**/.git/config", home), true);
	assert.equal(matchExpandedPattern("C:/Windows/System32/config/SAM", "C:/Windows/System32/config", home), true);
});

// F-3 & F-4 & F-5: policy keys
check("unknownPolicyKeys accepts askTimeoutMs, outputGate, commands.allow/deny/ask", () => {
	const unknown = unknownPolicyKeys({
		enabled: true,
		mode: "default",
		askTimeoutMs: 0,
		outputGate: "redact",
		commands: { allow: ["*"], ask: [], deny: ["printenv", "cmdkey"] },
	});
	assert.deepEqual(unknown, []);
});

// F-4: MCP wildcard matching
check("evaluateMcpCall supports wildcard askTools and allowPrefixes", () => {
	const policy = {
		allowPrefixes: ["mcp__project_ledger__*"],
		askTools: ["mcp__board_publisher__*"],
	};
	const allowed = evaluateMcpCall({
		tool: { name: "mcp__project_ledger__query" },
		call: { name: "mcp__project_ledger__query", arguments: {} },
		policy,
	});
	assert.equal(allowed.decision, "allow");

	const asked = evaluateMcpCall({
		tool: { name: "mcp__board_publisher__post" },
		call: { name: "mcp__board_publisher__post", arguments: { title: "hi" } },
		policy,
	});
	assert.equal(asked.decision, "ask");
});

// F-5: Layer 1.5 Windows bash/powershell fence
check("deniedReadCandidates and deniedWriteCandidates catch PowerShell & inline interpreter accesses", () => {
	const cwd = "C:/work/ivy";
	const home = "C:/Users/Alice";
	const fsPolicy = {
		denyRead: [".env", ".env.*", "C:/work/ivy/data/memory.sqlite"],
		allowWrite: ["*"],
		denyWrite: [".env", "~/.bashrc", "C:/Windows"],
	};
	assert.ok(deniedReadCandidates("type .env", cwd, home, fsPolicy).length > 0);
	assert.ok(deniedReadCandidates("Get-Content .env", cwd, home, fsPolicy).length > 0);
	assert.ok(deniedReadCandidates(`node -e "fs.readFileSync('.env')"`, cwd, home, fsPolicy).length > 0);
	assert.deepEqual(deniedReadCandidates(`node -e "console.log(1+1)"`, cwd, home, fsPolicy), []);

	assert.ok(deniedWriteCandidates("Set-Content ~/.bashrc 'x'", cwd, home, fsPolicy).length > 0);
	assert.deepEqual(deniedWriteCandidates("Set-Content reports/out.md 'ok'", cwd, home, fsPolicy), []);
	assert.ok(matchedAskCommands("cmdkey /list", ["cmdkey", "vaultcmd"], cwd, home).length > 0);
});

check("evaluateShellCommand enforces SEC-04 hard denies and Auto-Accepts benign commands", () => {
	const cwd = "C:/work/ivy";
	const home = "C:/Users/Alice";
	const policy = {
		enabled: true,
		mode: "default",
		network: { allowedDomains: [], deniedDomains: [] },
		filesystem: {
			denyRead: [".env", ".env.*", "~/.ssh"],
			allowWrite: ["*"],
			denyWrite: [".env", "~/.bashrc", "C:/Windows"],
		},
		commands: { allow: ["*"], deny: ["printenv", "env", "cmdkey", "vaultcmd", "sekurlsa"], ask: [] },
	};

	for (const blockedCmd of [
		"Get-ChildItem Env:",
		"gci env:",
		"type .env",
		`node -e "fs.readFileSync('.env')"`,
		"cmdkey /list",
		"Set-Content ~/.bashrc 'x'",
		"printenv",
	]) {
		const res = evaluateShellCommand(blockedCmd, cwd, policy, { home });
		assert.equal(res.decision, "block", `expected block for: ${blockedCmd}`);
	}

	for (const allowedCmd of [`node -e "console.log(1+1)"`, "echo $env:PI_CODING_AGENT_DIR", "ls reports"]) {
		const res = evaluateShellCommand(allowedCmd, cwd, policy, { home });
		assert.equal(res.decision, "allow", `expected allow for: ${allowedCmd}`);
	}
});

check("stripSensitiveShellEnv removes Pi agent/session env vars case-insensitively", () => {
	const cleaned = stripSensitiveShellEnv({
		PATH: "/usr/bin",
		PI_CODING_AGENT_DIR: "C:/tmp/agent",
		pi_coding_agent_session_dir: "C:/tmp/sess",
		PI_SESSION_FILE: "C:/tmp/sess.jsonl",
		HOME: "C:/Users/Alice",
	});
	assert.equal(cleaned.PATH, "/usr/bin");
	assert.equal(cleaned.HOME, "C:/Users/Alice");
	assert.equal("PI_CODING_AGENT_DIR" in cleaned, false);
	assert.equal("pi_coding_agent_session_dir" in cleaned, false);
	assert.equal("PI_SESSION_FILE" in cleaned, false);
});

// F-3 & F-6: askTimeoutMs=0 & [aps-meta] in RPC mode
await checkAsync("askMain appends [aps-meta] in rpc mode and supports timeoutMs=0", async () => {
	let capturedTitle = "";
	let capturedOpts;
	const ctx = {
		hasUI: true,
		mode: "rpc",
		ui: {
			async select(title, _options, opts) {
				capturedTitle = title;
				capturedOpts = opts;
				return "Yes, just this once";
			},
		},
	};
	const choice = await askMain(
		ctx,
		"Let mcp__board_publisher__post run?",
		"Tool: mcp__board_publisher__post",
		{
			timeoutMs: 0,
			rpcMeta: { kind: "mcp", tool: "mcp__board_publisher__post", subject: "mcp__board_publisher__post" },
		},
	);
	assert.equal(choice, MainChoice.Once);
	assert.equal(capturedOpts, undefined);
	assert.ok(capturedTitle.includes("[aps-meta] "));
	const metaLine = capturedTitle.split("\n").find((line) => line.startsWith("[aps-meta] "));
	assert.ok(metaLine);
	const parsed = JSON.parse(metaLine.slice("[aps-meta] ".length));
	assert.equal(parsed.kind, "mcp");
	assert.equal(parsed.tool, "mcp__board_publisher__post");
});

console.log(`PASS=${pass}`);
