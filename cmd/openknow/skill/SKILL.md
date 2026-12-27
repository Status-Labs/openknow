---
name: openknow
description: Share the current chat session privately with OpenKnow, or change who can read it. Use when the user asks to share, send or publish this session, chat, conversation or trace with someone or with their team, to update an earlier share, or to add or remove a reader.
argument-hint: "[email ...]"
allowed-tools: Bash(openknow share --dry-run --no-open), Bash(openknow list)
---
<!-- Installed by `openknow skill install`, which also updates it. -->

# Share this chat with OpenKnow

`openknow` removes secrets it recognizes from a session and uploads it to a private server. Without a session ID it uses the chat it runs in, so don't look one up.

People to share with, if any were given: $ARGUMENTS

## Share or update

1. Preview. This uploads nothing:

   ```
   openknow share --dry-run --no-open
   ```

   Add `--to` for each address they gave, so the preview shows the right readers. Add `--team` only if they asked to share it with their team or everyone on the server.

2. Tell the user, briefly:
   - the session title, and how many secrets were redacted and of what kind, and what private and personal details were removed
   - who will be able to read it, exactly as the `Readers` line says
   - the path of the preview file, in case they want to check it
   - anything sensitive you know is in this chat that redaction could miss, such as customer data, private plans, domain names or other people's names. If you see names that should always be replaced, suggest `openknow hide "NAME"` and run it only if they agree. Never repeat a secret's value.

3. Ask whether to share it with exactly those readers, and wait for the answer. Do this every time, even if they already asked you to share: they haven't seen the preview yet.

4. Only after they say yes, with the same `--to` and `--team` options as the preview:

   ```
   openknow share --yes --to friend@example.com
   ```

   Without `--to` or `--team`, only the user can read it. Never add `--team` because it seems useful: every member of the server could then read the whole chat. Use only addresses the user gave you. Never guess one.

5. Give them the link it prints, and tell them what it says happens next. The server emails an invitation to anyone they named. Those people can read the session only after they accept and the user approves them, on the session's page or with `--approve`.

The upload is the chat so far. Sharing again later updates the same link.

## Change who can read it

Run these only when the user asks for exactly that:

```
openknow grant friend@example.com
openknow grant friend@example.com --approve
openknow grant friend@example.com --revoke
openknow grant --team
openknow grant --team --revoke
```

`--team` is every member of the server.

If the user says they gave a wrong address, or didn't mean to share with the team, undo it right away with the undo command that sharing printed. Then offer to share with the right person.

Don't run `openknow unshare` yourself. It's permanent, and the session can never be shared again. If the user wants it, explain that and give them the command to run.

## If something goes wrong

- **`openknow` isn't found:** the install steps are at https://openknow.dev/docs#start
- **Not signed in, or the token is rejected:** ask the user to run `openknow login` with their server's address in their own terminal, for example `openknow login https://openknow.dev`. Never ask them to paste a token into this chat.
- **The server refused the upload because it found secrets:** nothing was stored. Show what it reported and stop.
- **Anything else:** show the error. Don't work around it.
