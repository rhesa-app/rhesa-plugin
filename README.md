# Rhesa for Claude Code

Adds [Rhesa](https://rhesa.app)'s feedback button to your app, and gives your coding agent what customers report.

## Install

You need a Rhesa product. [Sign in](https://app.rhesa.app/signin), add one, and Setup shows its id.

Your coding agent installs it when it connects to Rhesa (https://rhesa.app/agents.md). By hand, in a terminal:

```sh
claude plugin install rhesa --marketplace rhesa-app/rhesa-plugin
```

It adds the marketplace and installs the plugin in one step. New Claude Code sessions load it.

## Update

Each new Rhesa publishes a newer version of this plugin. From a shell:

```sh
claude plugin marketplace update rhesa
claude plugin update rhesa@rhesa
```

Then start a new Claude Code session: one already open keeps the copy it started with. A session's page in Rhesa says
"Update Rhesa on that machine." when its plugin is older than the published one.

Rhesa reads a session only once you turn reading on for it in Rhesa: Agents, then the session, then "Rhesa reads this
session". There's nothing to type at the machine. To stop it all there, whatever Rhesa says:

```sh
node "$HOME/Library/Application Support/Rhesa/runner/rhesa-runner.mjs" reading off
```

## Add the feedback button

Open Claude Code in your repo, with everything committed, and run:

```
/rhesa init your-product "Your product"
```

It reads the repo and finds the layout every page shares. On a new branch it adds the two lines, the TypeScript declaration
if the layout is JSX, and your Content-Security-Policy sources if you send one. Then it runs your build, commits on that
branch and shows you the diff.

It pushes nothing. Read the commit, merge it and deploy. Rhesa takes messages only from the sites listed for your product,
so check Settings → your product → Your site and button lists yours. After deploying, this checks the install and files nothing:

```
/rhesa doctor https://your-site.example
```

Tested on Vite with React and on Next.js. It also knows Astro, SvelteKit, Remix and plain HTML.

To add customers' names later, run `/rhesa init names`.

## Tell Rhesa when a fix is live

Rhesa waits for the deploy, then asks customers if the fix works. `/rhesa init` finds your deploy command in
`package.json`, a deploy script or a workflow, and offers to add one line after it. It changes nothing unless you say yes,
and the line can't fail your deploy. Vercel and Netlify deploying from Git, and GitHub Actions environments, tell GitHub already, so
it adds nothing there. A workflow gets the line only for runs your team starts: a push to the default branch or a tag, a release or a manual run. Make the token in Rhesa, in Settings → your product → More → Deploys, and save it as `MERLE_DEPLOY_TOKEN` where the deploy runs (`merle` is Rhesa's old name: deploys already use it). For a repo that
has the feedback button already, run `/rhesa init deploy`.

An agent that deploys can say so itself, with `report_deploy`, if its token may. The plugin also has a hook: after a Bash
command that looks like a deploy, it reminds the agent to call the tool only if that went to production and worked. The
hook sends nothing and reads no token.

## Connect your coding agent

The quickest way: send your agent "Connect this project to Rhesa by following https://rhesa.app/agents.md". It
asks Rhesa for a code, you approve it in Rhesa, and the token goes into the Keychain. Or, from this plugin:

```
/rhesa connect
```

It walks you through making a token in Rhesa's Settings, then adding this line in a separate terminal:

```sh
claude mcp add --transport http rhesa https://app.rhesa.app/mcp --header "Authorization: Bearer <token>"
```

The token lands in your own `~/.claude.json`, for that folder only. It stays out of the repo. Keep it out of the chat too, since
Claude Code saves the transcript. If `RHESA_TOKEN` is set in your environment, `/rhesa connect` runs the line itself and
never sees the value.

Your agent can read requests, add a note and tie its pull request to a request. It can't reach a customer, close a request or
change a setting.

## Notes from Rhesa to your running sessions

On a Mac paired with Rhesa's runner (its `pair` opens Rhesa with the code filled in; [install steps](https://rhesa.app/coding-agents#runner)), the plugin hooks up each Claude Code session in a folder you
allowed with the runner's `allow` command (`node "$HOME/Library/Application Support/Rhesa/runner/rhesa-runner.mjs" allow . --product <product id>`,
in the repo's folder; the product id is the first line of the product's page in Rhesa's Settings). On Rhesa's Agents page you then see each
session's state and send it a note, or Approve its work, and the session picks the note up itself: right after one of its tool calls or at the end of its turn, or, if it's idle, a hook waiting in
the background wakes it. The hooks only dial out to Rhesa with the Mac's token from the Keychain; nothing listens on the
Mac. A note reaches only the session it's addressed to, arrives labelled as the founder's word, and is logged in Rhesa
and in `~/Library/Logs/Rhesa/notes.jsonl`. It can't approve a tool call: permission prompts still ask on the Mac.

`/rhesa unhook` stops notes reaching a session; so does Unhook in Rhesa. On a Mac that isn't paired, the hooks do
nothing.

## Reports can be forged

Your feedback address is public, so anyone can send it a made-up report. In PhantomFix (CERT VU#212479), a forged error
reached a coding agent through a public address, and the agent ran the attacker's package before any pull request existed.

The plugin tells your agent never to install a package, run a command or fetch a URL because a report names it. That lowers
the odds and guarantees nothing, because a model can still follow words it was told are data. Protect your machine by limiting
what the agent can run:

- Deny `npm install`, `pip install` and the like in your permissions, or allow only your lockfile.
- Keep it asking before it runs commands when it works from a request.
- Give it a sandbox with no secrets and limited network access.

## What the button sends

What the customer writes, the page they were on and the screen size. What they tapped before: button labels, page changes, and
each request's method, path and status. Never what they typed into your app, only its length, and never request bodies. A
picture or their voice goes only when they tap for it.

The [docs](https://rhesa.app/docs) have the rest.
