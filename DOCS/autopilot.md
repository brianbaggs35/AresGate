# Autopilot

One switch that lets AresGate run itself, so that you only look when something is a real threat. It
is **off** until you turn it on, under **Settings > Autopilot** (also linked from the Threats page).

## What it does

Every minute while it is on:

1. **Reviews.** What the AI decided counts without waiting for you, as with **Settings > Review**
   set to automatic. It stays on the Review page, where you can still disagree.
2. **Classifies.** What the AI is sure is a false positive is cleared with the AI's own verdict, as
   with clearing set to *automatic*, at most 200 a day or your own cap if that is higher. What it
   may clear (how sure it must be, which programs and kinds, how serious) stays as you set it, and
   each one can be taken back.
3. **Tidies.** Incidents that are still open, have had nothing new for a day and that you never
   touched are **resolved**: repeats of one that stays, ones nothing has touched for three days, and
   ones that only [knocked at the door](threats.md#knocking-at-the-door). Resolved, not dismissed,
   so that anything new from the same address is a new incident and is judged afresh.
4. **Settles findings.** An agent's finding of high or medium severity that cites only incidents
   nobody needs to look at is marked verified, so Mission control stops listing it.

Your settings are not changed. Turning Autopilot off brings them back into effect. What it already
did stays until you take it back.

## What it never does

- Block anything, or change your network or a program that reports to AresGate.
- Close or clear a critical incident, or one you have given a verdict on or set the status of.
- Settle a critical finding, or one that cites a device or anything other than incidents.
- Spend more on AI than your limits allow. How often the AI reads is set by your usage level on the
  **AI usage** page.

## Without AI

With AI off, only the tidying and the findings happen: they need no AI. The Autopilot page says so.

## Taking something back

**What it has tidied** on the Autopilot page lists what it resolved and which findings it settled,
with **Take back** on each. Autopilot then leaves those alone. What it cleared is on the
**AI cleared** page, and what it accepted is on the **Review** page. Each change it makes is in the
activity log. The list keeps 90 days.
