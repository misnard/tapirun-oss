# Security

## Report a vulnerability

Use GitHub's private reporting: open the **Security** tab of
[the repository](https://github.com/misnard/tapirun-oss), then choose
**Report a vulnerability**. If the button is unavailable, keep the details private
and ask a maintainer for a secure reporting channel. Do not open a public issue.

Include:

- the Tapirun version or commit, and the platform;
- what an attacker can do, and what access they need first;
- a small example with fictional data;
- the result you expected.

Say so if the problem lets someone see another session or send a command.

Do not send invitations, credentials, agent settings, full logs, screenshots or
videos of a real app, personal data or a copy of a profile.

If you use Tapirun in a team, also tell the person who runs your controller.

## What Tapirun trusts, and what it does not

- **Your account is trusted.** So are your agent, the controller and the hosts you
  pair. Any program that runs under your account can read a profile. Use separate
  profiles for separate projects, and never share a profile folder or a worker's
  settings to give someone access.
- **Other accounts on the same machine are not kept out everywhere.** Run Tapirun
  on a machine that only you use.
  - Workers pin the controller key from a private invitation. They verify a fresh
    controller challenge before sending each request and sign it with Ed25519.
    Neither the invitation secret nor the worker secret travels over that connection.
    The controller signs replies and includes the app digest in the signed job.
    A signature does not encrypt data. Keep the SSH tunnel or HTTPS connection
    private and stop the worker before closing the tunnel.
  - Android's debug bridge accepts any local connection, so another account can
    read or control a running emulator.
- **An agent that can choose the app can run code as you.** An iOS simulator app
  runs on your Mac with your rights. Give Tapirun only to agents you already trust
  with a terminal.
- **Live is read-only.** It does not add typed text to the gestures it shows. The
  screen, the accessibility tree, the evidence and the logs can still contain
  whatever the app displays. Use fictional data, limit access to the files, and
  turn Live off for a sensitive project. Revoking access cannot erase a copy that
  someone already made.
- **The service only listens on the loopback address.** For remote access, use a
  private tunnel or an HTTPS front end that you manage. Never expose the HTTP port.
  A worker invitation expires after five minutes. A viewer needs a separate
  one-time code, then a cookie that lasts one hour at most. Do not let your
  proxies or clients log authentication headers, cookies, codes or request bodies.
- **A simulator or an emulator is not a safe sandbox for an unknown app.** Run
  builds you have not checked on a dedicated machine. Never use real accounts in a
  test.
- **The manifest detects changed or missing evidence, not a determined attacker.**
  Someone who can rewrite every file of a profile can also rewrite the checksums.
  Keep a separate copy if you need an audit trail.
- **A profile only deletes the devices it created.** If a slot is quarantined,
  check the identity of the device and its receipt before you act. Do not repeat a
  gesture if you do not know whether it happened.

## If something goes wrong

1. Turn Live off with `tapirun local live off`.
2. Close the tunnel if you use one, and detach the workers concerned.
3. Keep a copy of the profile before you change anything.
4. Compare the receipts of the controller and the worker before you run new tests.

The [profile reference](docs/self-hosting.md) explains how to restore or remove a
profile.
