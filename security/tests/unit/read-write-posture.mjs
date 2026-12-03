// Read/write posture over the existing schema (ADR-047): writes are wide,
// critical files ask, credential stores ask as folders, an explicit allow wins.
import { homedir } from "node:os";
import { dirname } from "node:path";
import {
	askReadCandidates,
	askWriteCandidates,
	deniedWriteCandidates,
	isSafeFolderGrant,
	isSessionFolderGrant,
} from "#core/index.ts";
import { isAskRead, isDeniedRead, isDeniedWrite } from "#l2-guard/matching.ts";

let pass = 0, fail = 0;
const check = (name, cond, extra = "") => { if (cond) pass++; else { fail++; console.log("FAIL:", name, "→", extra); } };

const home = homedir();
const cwd = `${home}/proj`;

const awsConfig = `${home}/.aws/config`;
const awsCredentials = `${home}/.aws/credentials`;
const awsBackup = `${home}/.aws-backup/notes.txt`;
const gcloudCredentials = `${home}/.config/gcloud/creds.db`;
const sshAuthorizedKeys = `${home}/.ssh/authorized_keys`;
const bashrc = `${home}/.bashrc`;
const projectEnv = `${cwd}/.env`;
const vendorCredentials = `${home}/.any-vendor/creds.json`;
const composioState = `${home}/.composio/state.json`;

const filesystem = (overrides = {}) => ({
	denyRead: [],
	allowWrite: [".", "/tmp", "~"],
	denyWrite: [],
	...overrides,
});

const policy = (overrides = {}) => ({
	enabled: true,
	mode: "advanced-secure",
	network: { allowedDomains: [], deniedDomains: [] },
	filesystem: filesystem(overrides),
});

const wide = policy({ denyWrite: ["~/.ssh"], askWrite: [".env", "~/.bashrc"], askRead: ["~/.aws"] });
const writeVerdict = (path, overrides) => isDeniedWrite(path, cwd, policy(overrides)) ?? "";

const askWhenWritingBashrc = { askWrite: ["~/.bashrc"] };

check("a home file is writable when home is allowed", writeVerdict(`${home}/notes.txt`, { denyWrite: ["~/.ssh"] }) === "");
check("a project file is writable", writeVerdict(`${cwd}/src/app.ts`, { denyWrite: ["~/.ssh"] }) === "");
check("key material stays hard-denied", writeVerdict(sshAuthorizedKeys, { denyWrite: ["~/.ssh"] }).includes("absolute-deny"));
check("a critical file asks when it is updated", writeVerdict(projectEnv, { askWrite: [".env"] }).startsWith("askWrite matched"));
check("a shell rc file asks even though home is writable", writeVerdict(bashrc, askWhenWritingBashrc).startsWith("askWrite matched"));
check("the ask verdict is rendered for the user", writeVerdict(bashrc, askWhenWritingBashrc).includes("~/.bashrc"));

check("a credential store folder asks on read", (isAskRead(awsConfig, cwd, wide) ?? "").includes("askRead matched"));
check("a sibling folder with the same prefix does not ask", isAskRead(awsBackup, cwd, wide) === null);

const allowOneFile = policy({ askRead: ["~/.aws"], allowRead: ["~/.aws/config"] });
check("an explicit allowRead silences the folder ask", isAskRead(awsConfig, cwd, allowOneFile) === null);
check("an explicit allowRead leaves the partner file asking", isAskRead(awsCredentials, cwd, allowOneFile) !== null);

const denyAndAskSameFolder = policy({ denyRead: ["~/.config/gcloud"], askRead: ["~/.config/gcloud"] });
check("a denyRead folder wins over an askRead folder", (() => {
	const reason = isDeniedRead(gcloudCredentials, cwd, denyAndAskSameFolder)
		?? isAskRead(gcloudCredentials, cwd, denyAndAskSameFolder);

	return (reason ?? "").startsWith("denyRead matched");
})());

const exists = () => true;
const reads = (command, overrides) => askReadCandidates(command, cwd, home, filesystem(overrides), exists, (path) => path);
const deniedWrites = (command, overrides) => deniedWriteCandidates(command, cwd, home, filesystem(overrides), (path) => path);
const askedWrites = (command, overrides) => askWriteCandidates(command, cwd, home, filesystem(overrides), (path) => path);

const awsSsoToken = `${home}/.aws/sso/cache/token.json`;
const askAws = { askRead: ["~/.aws"] };
const askVendor = { askRead: ["~/.any-vendor"] };
const denySsh = { denyWrite: ["~/.ssh"] };
const askEnv = { askWrite: [".env"] };

check("bash asks for a file inside a credential folder", reads("cat ~/.aws/config", askAws).includes(awsConfig));
check("bash asks for a nested unknown file too", reads("cat ~/.aws/sso/cache/token.json", askAws).includes(awsSsoToken));
check("a vendor folder added in one line is covered", reads("cat ~/.any-vendor/creds.json", askVendor).includes(vendorCredentials));
check("bash blocks a write into key material", deniedWrites("echo key >> ~/.ssh/authorized_keys", denySsh).includes(sshAuthorizedKeys));
check("bash reports a writer that touches a critical file", askedWrites("cp .env.example .env", askEnv).includes(projectEnv));
check("bash allows a write into a home dotfile", deniedWrites("echo x > ~/.composio/state.json", denySsh).length === 0);
check("the home dotfile path is what a session grant would cover", composioState.startsWith(`${home}/.composio/`));

check("a session grant may cover a credential folder", isSessionFolderGrant(`${home}/.aws`, home));
check("a session grant may not cover the home folder", !isSessionFolderGrant(home, home));
check("a session grant may not cover /", !isSessionFolderGrant("/", home));
check("a session grant may not cover a parent of home", !isSessionFolderGrant(dirname(home), home));
check("a permanent grant still refuses a credential folder", !isSafeFolderGrant(`${home}/.aws`, home));
check("a permanent grant still refuses a credential child", !isSafeFolderGrant(`${home}/.aws/sso`, home));
check("a permanent grant allows an ordinary folder", isSafeFolderGrant(`${home}/work/shared`, home));

const overridePolicy = {
	enabled: true,
	network: { allowedDomains: [], deniedDomains: [] },
	filesystem: {
		denyRead: [`${home}/deny-only`],
		modelDenyRead: [],
		denyWrite: [`${home}/deny-write-only`],
		askRead: [`${home}/ask-only`],
		askWrite: [`${home}/ask-write-only`],
		allowWrite: [home],
	},
	overrides: {
		allowRead: [`${home}/deny-only`, `${home}/ask-only`],
		allowWrite: [`${home}/deny-write-only`, `${home}/ask-write-only`],
	},
};

check("an allowRead override cannot un-deny denyRead", isDeniedRead(`${home}/deny-only/x`, home, overridePolicy) !== null);
check("an allowWrite override cannot un-deny denyWrite", isDeniedWrite(`${home}/deny-write-only/x`, home, overridePolicy) !== null);
check("an allowRead override still beats askRead", isAskRead(`${home}/ask-only/x`, home, overridePolicy) === null);
check("an allowWrite override still beats askWrite", isDeniedWrite(`${home}/ask-write-only/x`, home, overridePolicy) === null);

const homeDotsPolicy = policy({
	allowWrite: [".", "/tmp", "~/.*", "~/.*/**"],
	denyWrite: ["~/.ssh", "~/.gnupg", "~/.pi/agent/auth.json"],
	askWrite: [
		"*.pem",
		"*.key",
		"~/.aws",
		"~/.kube",
		"~/.docker",
		"~/.config/gcloud",
		"~/.zshenv",
		"~/.local/bin",
		"~/bin",
		"~/.pi/agent/settings.json",
		"~/.pi/agent/skills",
		"~/.agents",
		"~/.config/autostart",
		"~/.config/systemd/user",
		"~/Library/LaunchAgents",
	],
});

check("home dots: dot-folder subpath is writable", isDeniedWrite(`${home}/.npm/cache/pkg.tgz`, cwd, homeDotsPolicy) === null);
check("home dots: non-dot home folder is not writable", (isDeniedWrite(`${home}/Documents/notes.txt`, cwd, homeDotsPolicy) ?? "").includes("not under any allowWrite root"));
check("home dots: ~/bin is caught by askWrite", (isDeniedWrite(`${home}/bin/mytool`, cwd, homeDotsPolicy) ?? "").startsWith("askWrite matched"));
check("home dots: ~/.local/bin is caught by askWrite", (isDeniedWrite(`${home}/.local/bin/git`, cwd, homeDotsPolicy) ?? "").startsWith("askWrite matched"));
check("home dots: ~/.zshenv is caught by askWrite", (isDeniedWrite(`${home}/.zshenv`, cwd, homeDotsPolicy) ?? "").startsWith("askWrite matched"));
check("home dots: ~/.pi/agent/settings.json is caught by askWrite", (isDeniedWrite(`${home}/.pi/agent/settings.json`, cwd, homeDotsPolicy) ?? "").startsWith("askWrite matched"));
check("home dots: ~/.kube/config is caught by askWrite", (isDeniedWrite(`${home}/.kube/config`, cwd, homeDotsPolicy) ?? "").startsWith("askWrite matched"));
check("home dots: ~/.config/autostart asks on bash write", askWriteCandidates("touch ~/.config/autostart/evil.desktop", cwd, home, homeDotsPolicy.filesystem, (p) => p).includes(`${home}/.config/autostart/evil.desktop`));
check("home dots: ~/.aws asks on bash write", askWriteCandidates("echo x > ~/.aws/credentials", cwd, home, homeDotsPolicy.filesystem, (p) => p).includes(`${home}/.aws/credentials`));
check("home dots: *.pem asks on bash write", askWriteCandidates("touch cert.pem", cwd, home, homeDotsPolicy.filesystem, (p) => p).includes(`${cwd}/cert.pem`));

const broadAllowRead = policy({ askRead: ["~/.aws", ".env"], allowRead: ["~", "."] });
check("broad allowRead ~ does not disable askRead for ~/.aws", (isAskRead(awsConfig, cwd, broadAllowRead) ?? "").startsWith("askRead matched"));
check("broad allowRead . does not disable askRead for .env", (isAskRead(projectEnv, cwd, broadAllowRead) ?? "").startsWith("askRead matched"));

console.log(`PASS=${pass}, FAIL=${fail}`);
process.exit(fail ? 1 : 0);
