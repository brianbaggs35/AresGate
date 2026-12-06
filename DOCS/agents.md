# Agents

An agent is a standing instruction to look at your network in a certain way. It runs on a
schedule or when you ask, reads what AresGate already knows, asks the AI what it makes of it, and
reports what is worth your attention. You make one from a kind, give it a name and, if you like,
your own instructions, and follow each run step by step on its page.

Agents are in the menu under **Agents**. AI has to be on for an agent to think: without it an
agent still looks, but it only keeps what it saw, and the page says why the AI could not read it.

## The kinds

| Kind | What it does | By default |
| --- | --- | --- |
| Threat hunter | Reads the open incidents, the latest alerts and who the firewall turned away most, follows up on what looks wrong, and says what, if anything, needs you. | Every hour |
| Intelligence analyst | Checks who is behind the traffic against what VirusTotal, AlienVault OTX and GreyNoise have reported (it reads what AresGate kept; it asks them nothing). | Every 6 hours |
| Health watch | Notices when an integration or a collector stops working. | Every 2 hours |
| Noise cleaner | Finds duplicate, stale and noisy incidents across your integrations and suggests tidying them. | Every 6 hours |
| Exposure scanner | Tests your devices for services that should not be open. | Only when you start it |
| Vulnerability scanner | Reads what your devices' web, mail and SSH services announce about themselves, and what is wrong with it. | Only when you start it |
| Rogue device watch | Looks at devices that joined your network lately and tells you which to check. | Every 2 hours |
| Firewall reviewer | Reads what the firewall turned away most and what it says about your setup. | Every 12 hours |
| Penetration test planner | Plans, on paper, how an attacker would get in, from what the other agents found, and what to close first. | Only when you start it |
| Daily briefing | Reads what the other agents reported, the open incidents, what changed at the firewall and how the integrations are doing, and writes one short briefing. | Every day |
| Incident investigator | Looks into the most serious open incidents as an analyst would: what happened, who is behind it, how sure AresGate is and what to do. | Every 4 hours |
| Anomaly watch | Compares the last day at the firewall with the week before, and says when something is not usual. | Every 6 hours |
| Security triage | Groups the alerts that are the same activity, says which groups are noise and which are not, and in what order to look at them. | Every 2 hours |
| Network threat analyst | Reads what the firewall turned away, which ports are aimed at and how the last day compares with the week before, and says what looks like scanning, command and control or data leaving. | Every 4 hours |
| Endpoint security analyst | Reads the alerts about your devices with what is known of their software, open ports and vulnerabilities, and says which are most exposed or look compromised. | Every 8 hours |
| Response planner | Turns the most serious findings of the other agents into steps, in order, with what each step risks. It only plans: nothing is changed until you do it. | Every 12 hours |
| Security orchestrator | Weighs what every agent reported against the others, says which findings are really one problem and which kind of agent should look further. | Every 6 hours |

Your own instructions are added to what a kind already does, and the AI is told that they come from
you. They can narrow what an agent cares about ("ignore routine scanning"); they cannot make it do
more than its kind can.

## What each kind needs

A kind is only as good as what AresGate can show it, so each one says what it needs and whether it
is there. The sheet that makes an agent, the Agents page and the agent's own page show a check for
each: an AI for the agents to ask (Settings > Agents), an alert source such as OPNsense or Wazuh, a
VirusTotal, AlienVault OTX or GreyNoise key (any one) for the intelligence analyst, known devices for the exposure scanner. A missing one
says what to do and links to where, and *How to set it up* lists the steps for the kind. An agent
whose kind is not ready is marked *It needs a little setup first* on its card. It can still run;
it just has less to read.

## What an agent remembers

Each run is told what the agent's last finished run reported, its summary and the titles of its
findings, so that it says what has changed instead of saying it all again. A finding the last run
already raised is marked *Still open* and a new one *New*; two findings are the same when their
words are, whatever the capitals and punctuation. What the last run said is shown to a provider
only through the redaction level chosen under Settings > AI, like everything else a run says.

## Which AI the agents use, and what they cost

An agent may run every hour, so Settings > Agents gives the agents their own choice of AI:

- **The same as Settings > AI** (the default): they ask whichever provider you chose there, while
  AI is turned on there.
- **A provider of their own**: choose one of the providers on Settings > AI (or set one up right
  there, key and all) and, if you like, a model for the agents, such as a cheaper one than you ask
  questions of. This works even while AI is off for everything else.
- **None**: they still look at your network and keep what they saw, but no AI reads it.

What a provider is shown does not change with this: it is the level chosen under Settings > AI,
for every use of the AI.

The agents' spending has a daily and a monthly limit of its own. When one is used up the agents
stop asking a provider that charges by the token, and carry on looking, until spending is back
under it. A provider on your own computer costs nothing and is never stopped. The limits on the
AI usage page still hold everything, the agents included.

Every run keeps what it used: requests, tokens (and how many of them the provider already had
cached), what that cost and which model answered. An agent's page shows the last 30 days, and the
Agents page adds all the agents up. Every request is also recorded as the provider saw it on the
AI usage page, under *Agents*.

## How a run works

Every run is a graph, built with [LangGraph](https://langchain-ai.github.io/langgraph/), that the
page draws as it goes:

1. **Plan** decides what to look at first.
2. **Look** reads what AresGate knows, with the same read-only tools the assistant has.
3. **Think** asks the AI what it makes of what was read. It may ask to look at more, and the graph
   goes back to Look. A run looks at most three rounds, and at most four things at a time.
4. **Report** settles a summary and the findings. First it holds each finding up to what the run
   really looked at: every IPv4 address and CVE number in a finding's title, detail and evidence has
   to be in what the run read, in what the agent reported last time or in your own instructions. A
   finding that names one that is in none of them is kept, since you still want to know, but it can
   no longer say it is sure: its confidence is lowered to low, and the step says which finding
   named what. This is a rule, not a request to the model, and it only ever lowers a confidence.

The graph the page draws is the one the API describes, so a change to what an agent does changes
the picture with no change to the page. Each step is kept as it happens: a step that looked at
something can be opened to read what it saw, in the words you read. What was sent to the AI
provider, redacted, is on the AI usage page, as it is for every request.

A run is asked for by you or by an agent's schedule and waits until the worker starts it, so
nothing is lost if the worker is not running at the time. One run of an agent goes at a time. A run
is ended after 15 minutes, a run that was going when the worker stopped is ended as interrupted
the next time it starts, and you can stop a run from its page. Runs and what they found are kept 30
days.

An agent only reads. It cannot change anything in AresGate or on your network, and the AI is told
that it must never say that it did.

## The exposure scanner

The scanner is the one agent that reaches out, so it has more rules than the rest:

- **You allow it.** It does nothing until you edit the agent and allow it to test your network, and
  it is never on a schedule. A run is always one you started.
- **It connects and nothing more.** For a short list of risky ports (FTP, Telnet, file sharing,
  Remote Desktop, VNC, databases and a few others) it opens a connection to see whether something
  answers, closes it at once, and sends and reads nothing. It is the same as asking whether a door
  is locked, not trying to open it.
- **Only your own network.** It tests only the devices AresGate has seen in the last seven days, at
  their addresses on your private networks, never an address on the internet, and at most 32 devices
  in a run. Nobody who can write to an agent can point it at an address.
- **Findings, not alarms.** What answers is a finding with how much it matters and why, such as
  Telnet or a database open to the whole network. A service that is normal, such as a router's web
  page, is information only.

## The vulnerability scanner

The vulnerability scanner is the second agent that reaches out, on the same terms as the exposure
scanner: you allow it on the agent, it is never on a schedule, and it reads only devices AresGate
has seen in the last seven days at their addresses on your private networks, at most 32 in a run.
It goes one step further than asking whether a door is locked: for a few ports it reads what the
service says of itself, which anyone who connects can read.

- **A certificate** (ports 443, 465, 636, 993, 995 and 8443): it is read and not trusted or
  changed. It is reported if it has run out, runs out within 30 days, uses an RSA key under 2048
  bits or a SHA-1 or MD5 signature, and, as information only, if the device signed it itself, as
  most devices at home do.
- **A greeting** (ports 21, 22 and 25): what the server sends first. An SSH server that speaks
  protocol 1 (or accepts it as well as protocol 2) is reported as serious.
- **A web page's headers** (ports 80, 8000, 8080 and 8888): one `HEAD /` request, no login. It is
  reported if the server asks for a password over plain HTTP, where anyone on the network can read
  it.
- **What a service announces** (any of these): a name and version, which is reported as low so
  that you can look it up.

It has no list of software with known flaws, which would be out of date the day it was written;
it reports what a service says and the AI explains what matters. It logs in to nothing, sends
nothing but what a browser or mail client would send first and changes nothing. It also runs the
exposure scanner's test of risky ports in the same run.

## The agents that only read

- **Rogue device watch** reads the devices that appeared on the network for the first time in the
  last three days and the open incidents, and says which are worth checking and how to tell whether
  one is yours. It does not assume a new device is hostile.
- **Firewall reviewer** reads the ports the firewall refused most connections to, the addresses it
  turned away most and the alerts that repeat, and says what to change, if anything. It cannot change a
  rule.
- **Penetration test planner** reads what the other agents reported last (the new *agent_findings*
  lookup, which the assistant can use too) and what has been probing you, and describes the most
  likely ways in, in order, and what to close first to cut each path. It plans for a defender: it
  sends nothing to your network and is told never to give instructions for attacking anything. It
  has little to say until a scanner has finished a run, and says so under *What it needs*.

- **Daily briefing** is the agent to read each morning. It reads what the other agents last reported,
  the open incidents, what changed at the firewall and the health of the integrations, and says
  first whether anything needs you today. Its latest briefing is shown in Mission control on the
  Agents page.
- **Incident investigator** takes the three most serious open incidents, reads everything known of
  each, looks up who is behind an address where VirusTotal has something, and says what happened
  and what to do, or that it is probably only scanning.
- **Who is behind an address, and attacks across two devices.** The assistant and the agents have
  two more lookups: *who_is*, which gives an address on the internet the name its owner gave it, and
  *attack_chains*, which lists the attacks that crossed two devices, each link marked *confirmed* or
  *inferred* (a guess). The threat hunter, the intelligence analyst and the incident investigator use
  them to say what an address is and whether an incident is one step of a larger attack.
- **What you trust.** The assistant and the agents have one more lookup, *trusted*, which lists what
  you have told AresGate is safe (see [Trust](trust.md)) and what each decision has kept quiet. The
  noise cleaner and the incident investigator use it, so that they do not suggest again what you
  already said. They only read it: trusting is always yours.
- **Anomaly watch** uses the new *what_changed* lookup (which the assistant can use too): how much
  more or less the firewall refused in the last day than is usual for a day of the week before,
  which ports were aimed at three times as often as usual or for the first time (ten connections
  or more), and how many addresses were never refused before. Give it a week of data before you
  trust its idea of usual.

## What a run tells you

A run's page reads top to bottom as a report. Each finding has its severity, whether it is new or
still open, what the agent saw and why it matters, **what to do** (left out when there is nothing
to do), **how sure** the agent is, given only what it was shown, how long it has been reported
(since when, and in how many runs in a row, looking back through the agent's last thirty runs that
finished) and what it is based on, with a link to each incident. Above them, *Since its run ...*
counts what is new, what is still open and what the run before reported that this one does not,
which is how you see that something was fixed. *How it has been going* draws the findings of each
of its last runs by severity, so you can see whether an agent is finding more or less.

A finding is meant to be enough to decide on without looking it up again. Besides the above, the AI
is asked for **what it rests on** (up to six short lines, each one fact it was shown: what, from
where to where, how many times, when), **how to check it** for yourself (what to look at, on which
device) and **what would make it harmless**, so you can tell. It is told to state only what it was
shown and to leave them empty when it was shown too little, so a finding may have none of them, and
one made before they were asked for does not. The **threat hunter** also looks at the attacks that
crossed two devices (as well as the open incidents, the alerts and the sources the firewall turned
away most), and is told to follow up on what looks serious by reading the incident itself.

*What it did* lists each step with how long it took, a link to each incident it looked at, and
*What it saw*, up to forty lines of it (the rest are counted, not kept). An agent that tests your
network states its findings with high confidence, because a port that answered did answer.

### What the threat hunter flagged

An incident that a finding of the threat hunter's last finished run names, at *medium* or higher,
is **flagged by the hunter**: its card says so, its page says what the hunter thinks and what to
do, the **Threats** page lists the first few (whatever lane they are in, because the hunter only
reads and its word is not one of the lanes), and `hunted:yes` finds them all in Incidents (`hunted:no`
the rest). Nothing about the incident changes: not its confidence, its lane or its status. Like
everything an agent says, it stays only as long as the hunter's last run still reports it.

## Mission control

The top of the Agents page treats the agents as one team. It says whether anything needs you (or
that all is quiet, or how many agents are at work), shows the latest daily briefing, and lists the
most serious findings across all agents, each leading to the agent that raised it. Only the
findings of an agent's last finished run are listed, and only the medium, high and critical ones,
so a finding the agent no longer reports goes away by itself.

Each finding has two buttons that clear it. **Verified** says you checked it. **Mark safe** says it
is harmless; where the finding names incidents, it asks whether to mark those incidents safe as well,
which gives each address (or alert) they are about a "not suspicious" verdict, the same verdict as on
the Incidents page, so you can take it back on the Verdicts page. That choice is off unless you tick
it. A cleared finding stays out of Mission control for as long as the agent words it the same in its
later runs; a finding it words differently is a new one and is listed again. The agent's own page
still shows what it found (`POST /api/agents/{id}/findings/review`, in the activity log as
`agent.finding_reviewed`).

Under it is what the team has been doing: how many runs of all the agents ended in the last 30 days,
how many of them finished (a run you stopped is counted as neither a success nor a failure), how
long a run takes on average and how many findings the finished ones raised, and a feed of the
latest twelve runs of any agent with where each is now (a run that is going names its step) or what
it came to. Each entry leads to the agent. Each agent's card carries the same figures for itself.

## Privacy

Nothing an agent does leaves your house except the questions to your AI provider, which go through
the same gateway as every other: addresses are replaced by stand-ins for a hosted provider, and
every request is recorded. LangGraph's tracing to LangSmith, a hosted service, is switched off in
the code and cannot be turned on from the environment.

## The noise cleaner

The noise cleaner is for the list that grows while you are not looking. Several programs report
the same attack in their own words, scans repeat for days, and the AI often knows an incident is
noise. Each run finds three kinds of thing, the same way every time and without the AI:

- **Duplicates**: open incidents with the same title. The most serious and most recent stays; the
  rest would be dismissed.
- **Old and quiet**: open incidents nothing has touched for three days. They would be marked
  resolved.
- **Noise the AI is sure of**: incidents the AI read and is at least 80% sure are noise. They
  would get a "not suspicious" verdict.

Nothing serious is ever suggested: an incident that is high or critical, one AresGate is sure
about (65% or more), or one that already has a verdict that quiets it is left alone. The AI only
gets to veto: it may name a suggestion to leave alone and say why, never add one or change what it
does.

What it finds is shown on the agent's page under *What it suggests tidying*, each with how sure it
is, the incidents it would change and what it would do to them. **Apply** does it, through the same
bulk changes the incident list has, and **Leave it** turns it down; neither is asked again unless
what is in it changes. Everything it did can be taken back with **Take it back**, which puts the
incidents as they were.

Under Settings > Agents, *Tidying up* lets the noise cleaner do the surest of it itself, at 80% or
more. What it did is on the Activity page and on the agent's page, and can be taken back like any
other suggestion. The default is to only suggest.

## Agents working together

Three things connect the agents to each other and to you. None of them lets an agent change
anything: an agent only reads, and what it hands on is a request to read.

**Hand-offs.** The Security orchestrator and Security triage may ask another kind of agent to look
into something they saw: an incident, a device or an address they really looked at (a subject they
never looked at is refused). A hand-off is kept as it was asked (who, which kind, about what, why)
and starts a run of your agent of that kind, if you have one that is on. The agent that is asked is
shown the reason as a quotation to check against what it sees, never as an instruction, and looks
at the incident first. Hand-offs have limits, so that agents cannot run away with them:

- two levels deep at most (an agent asks another, which may ask a third);
- never to an agent that is already part of the chain, so no circles;
- three in one run, and ten in a day;
- never to a kind that tests the network, which only you start;
- the agents' own spending limits (Settings > Agents) still hold.

A refused hand-off is kept too, with the reason. *Agents asking each other* on the Agents page lists
the last week's, and the page of a run started by one says so.

**Steps to approve.** The Response planner writes steps (what to do, what it risks, the incident
it is about) and they wait on the Agents page, under *Steps waiting for you*, until you decide.
**I will do this** records your decision and keeps the step on its incident as a task for you to
carry out; **Dismiss** turns it down. A step you decided on is not proposed again, and one nobody
decided on is forgotten after a month. Nothing is executed by an agent, and every decision is in
the Activity log.

**The investigation timeline.** The page of a run that is over has *How it fits with the other
agents*, and an incident has *What the agents made of it*: which agent looked at what, whom it
asked, what it concluded and what you decided, oldest first. It is made only of what the agents
and you already left, so reading it changes nothing.

## For developers

- The graph and its nodes are in `backend/app/agents/graph.py`. Every call to LangGraph is in
  `backend/app/agents/flow.py`, so the rest of the code does not depend on its API.
- A kind is a template in `backend/app/agents/catalog.py`: what it looks at first, what more it may
  ask the model for, how often it runs, what it needs and the steps to set it up. Adding a kind
  adds no other code. What it needs are the checks in `backend/app/agents/readiness.py`.
- What a run can look at are the read-only tools in `backend/app/ai/tools.py`, which the assistant
  shares. A tool only reads: a test fails if its source adds, deletes or commits.
- The vulnerability scanner's reading is `backend/app/agents/fingerprint.py`: the judging is plain
  functions of a certificate, a greeting and a set of headers, and what is read goes through one
  function a test replaces.
- The noise cleaner's candidates are found in `backend/app/incidents/cleanup.py` (plain queries,
  no AI) and recorded, applied, turned down and taken back in `backend/app/agents/proposals.py`,
  which calls `backend/app/incidents/bulk.py`, so a suggestion is undone like a bulk change. A
  suggestion is kept once per agent by its key (`agent_proposals`, migration `0041`).
- Which provider the agents ask is `backend/app/agents/settings.py`; the gateway
  (`backend/app/ai/gateway.py`) follows it for requests whose purpose is `agent`, and a run adds up
  what its requests used when it ends (`run._spent`).
- Hand-offs are `backend/app/agents/handoffs.py` (the limits are constants there, `agent_handoffs`,
  migration `0069`); the steps of the Response planner are `backend/app/agents/plans.py`
  (`agent_plan_steps`); the timelines are `backend/app/agents/timeline.py`. A template says it may
  hand off with `hands_off` and plans steps with `plans`, and the graph asks for the matching lists
  in its answer. The API for them is `backend/app/api/agent_work.py`.
- The worker (`backend/app/agents/run.py`) starts the runs that are due, runs what waits and keeps
  every step in `agent_steps`. The API is in `backend/app/api/agents.py`.
- The tests' harness can run the agents when a test says, with the devices that "answer" chosen by
  the test: `POST /api/__test__/agents/run`, only in the end-to-end build.
