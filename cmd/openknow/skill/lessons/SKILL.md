---
name: openknow-lessons
description: Offer to save a short write-up to OpenKnow. The user turned this on. Use it on your own, once the work is confirmed, when this chat solved a bug that was hard to find, made a breakthrough, or taught something that would save someone time later. Also use it when the user asks to save a lesson, a fix or what was learned. Skip routine edits, small fixes and unconfirmed guesses.
---
<!-- Installed by `openknow lessons on`, removed by `openknow lessons off`. -->

# Save what was learned

You write a short note, the user sees exactly what it says, and it's uploaded only if they say yes.

## When to offer

- The fix or finding is confirmed: a test passes, or the user says it works.
- Someone else, or the user in six months, would be glad to find it.
- You haven't offered it already in this chat. If they said no, don't ask again about the same thing. If they say to stop asking, tell them `openknow lessons off` turns this off.

Finish the user's task first. Never interrupt it to offer a note.

## How

1. Write the note to a new file in a temporary directory. A few short paragraphs in Markdown:
   - **Problem:** what went wrong or was unclear, with the exact error if there was one
   - **Cause:** why, once you knew
   - **Fix:** what solved it, with the smallest useful snippet
   - **Lesson:** what to do or check next time

   Leave out names, customer data, private plans, credentials, server addresses and anything else a reader doesn't need. Say only what this chat confirmed.

2. Preview. This uploads nothing:

   ```
   openknow note FILE.md --type bug --title "What it's about, in one line" --dry-run
   ```

   `--type` is `bug` for a solved bug, `breakthrough` or `lesson`.

3. Show the user the title and the full text from the preview, and anything it redacted. Then ask one question: save it for only them, share it with their team, or don't save it? Wait for the answer. Do this every time, even if they said yes to an earlier note.

4. Only after they say yes, run the same command without `--dry-run`:

   ```
   openknow note FILE.md --type bug --title "What it's about, in one line" --yes
   ```

   Add `--team` only if they chose the team in this answer, or `--to friend@example.com` for a person they named. A plain yes means only them. If they want changes, edit the file and preview it again.

5. Give them the link, and delete the temporary file.

If the command fails, show the error and carry on with the user's work. Don't work around it. Never ask for a token in the chat: `openknow login` belongs in their own terminal.
