# Let an agent manage the NAS

An agent is a program that works for you, such as an AI assistant. It can manage the NAS over the Model Context Protocol (MCP), within limits that you set for each agent. Nothing can connect until you add an agent.

## Turn it on

Set `nas.mcp.enable = true` in the settings of the NAS and run `sudo nas-rebuild switch`. The server answers only while the NAS is unlocked, on the LAN and on each [other network](networking.md) whose `management` has `console`.

## Add an agent

1. Open the page **Agents** of the NAS in Cockpit and select **Add an agent**.
2. Enter a name, a title, and the address to which the program returns after a sign-in. The program shows that address, often one on `localhost`.
3. Choose what it may do and save.
4. Enter the address and the client ID, which the page now shows, in the program. It needs no password or secret; it must support PKCE.
5. The program opens the sign-in of the NAS. Sign in as an administrator and allow the access.

Authentik learns about a new agent after about a minute. The program works in your name from then on. When you are no longer an administrator, or your account is disabled, it can do nothing.

## What you can limit

| Setting | Meaning |
|---|---|
| It may at most | only read, also check changes without making them, or make changes |
| Tools | the operations that it has. A new agent has only **Status** |
| Ask before each use | a person has to allow each call of this tool |
| Applications, accounts | the names that it may touch. `*` is all of them |
| Changes per hour, calls per minute | the agent waits after that |
| Hours | the time of the day in which it may work |
| Minutes of a sign-in token | how long a stolen token is useful, at most an hour |

A change of the settings counts from the next call. **Turn off** stops an agent at once.

These limits hold whatever you choose:

- An agent cannot change its own settings or those of another agent, and it cannot allow its own calls.
- It cannot change an administrator, make somebody an administrator, or give access to Cockpit.
- It cannot change disks, unlock the NAS, read a password or see the password database.
- A person has to allow each edit of an application file, each new access of an account, and each update of the system.

## Allow a call

A call that needs you waits on the page **Agents** for an hour. The page shows who asks, the reasons, and everything that the agent sent. An edit of an application also lists the access that it adds. **Allow once** permits exactly this call once; the agent has to send it again. A restart of the NAS forgets the calls that wait.

## What to keep in mind

- An agent reads names of files, titles and logs that other people wrote, and such a text can try to give it orders. Give it only the tools that it needs, and keep the questions on for tools that change something.
- **Logs of an application** can hold whatever the application writes, and **Changes** covers every application and account. The server hides values with names such as `password` or `token`, but it cannot know a secret in the middle of a text.
- With **Edit an application file** allowed by you, an agent decides which image runs. Read the document before you allow it.

The page [Changes](changes.md) lists each change of an agent with its name and yours, and each call that was refused or had to wait. `journalctl -u nas-mcp.service` also has the calls that only read.
