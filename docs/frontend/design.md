# Dashboard Design

Covers navigation, wireframes, chart choices and visual conventions for the SOC dashboard (textbook tasks O01 to O08 and section 15.4). Owner: Okba.

## Navigation

| Group | Page | Question it answers | Task |
| --- | --- | --- | --- |
| Monitor | Overview | Is anything wrong right now? | O02 |
| | Live monitoring | What is arriving this second? | O03 |
| | Network traffic | How much, over which protocols, from whom? | O02 |
| Investigate | Security alerts | Which alert do I need? | O05 |
| | Incident details | What happened, why was it flagged, what do I do? | O05, O06 |
| | Attack analysis | Which attacks, how often, when? | O04 |
| Detection engine | Model performance | How good is the model, and how is it running? | O07 |
| | Explainability | What drives the model? | O06 |
| Platform | System status | Are all parts running, and how fast? | O03 |

## Wireframes

Overview:

```
[ data-source strip: sample data / replay ]
Overview                                   [15 min|1 hour|6 hours|24 hours]
+-- flow tape: one tick per flow, newest right --------------------------+
+------------------------------------------------------------------------+
Flows monitored | Benign | Malicious | Open alerts | Detection time
Benign and malicious over time          | Open alerts by severity
Attack families                         | Latest alerts (open an incident)
                                        | Backend and model
```

Incident details:

```
Back to alerts
<Attack> from <source>
severity, status, detection time
[ Unlock actions ]  or  note + [Acknowledge] [Resolve] [False positive]
Why it was flagged (signed contributions) | Detection facts
Network flow                              | History
```

## Visual conventions

**Color means threat.** Benign traffic is always neutral gray. Attacks and severity share one vermilion ramp. Blue marks things you can act on, neutral measurements, and evidence against an attack in explanation charts. Nothing else is colored.

**Severity is four signal bars**, one to four, with the level written beside them or available as a label. It never depends on color alone.

**The flow tape** is the signature element. Benign flows are short ticks and attacks are full height, so a burst is visible before any number is read. A burst of five or more attacks of one class carries its name.

**Type.** Headings and figures use Bahnschrift, a DIN face that ships with Windows, falling back to DIN Alternate and then Source Sans. Body text is Source Sans, bundled with Streamlit. No font is downloaded, so the dashboard works on an isolated lab network.

| Token | Light | Dark |
| --- | --- | --- |
| Page | `#f7f9fa` | `#1b242f` |
| Text | `#17212b` | `#e6ecf2` |
| Secondary text | `#566472` | `#a3b1c0` |
| Benign | `#8898a8` | `#66788c` |
| Attack | `#b53a2e` | `#e06a57` |
| Severity, low to critical | `#e79a8d` `#d4695a` `#b53a2e` `#7d1a15` | `#8f4d46` `#b8574b` `#e06a57` `#ff957f` |
| Chart blue | `#0f73a8` | `#3f9fd0` |

The severity ramps and the attack/blue pair were checked for color-blind separation and contrast in both themes. Values live in `components/theme.py`, `assets/styles.css` and `.streamlit/config.toml`; change all three together.

## Chart choices

| Data | Form | Reason |
| --- | --- | --- |
| Benign and malicious over time | Stacked columns | Shows total volume and the attack share together |
| Attack families, protocols, classes | Ranked bars | Easier to compare than a pie |
| Attack frequency | Family by time heatmap | Seven families stay readable without seven colors |
| Incidents | Timeline, one mark per alert | Position is time, size and strength are severity |
| Confusion matrix | Heatmap, share of true class | The diagonal reads directly as recall |
| Explanations | Signed bars | Direction shows for or against the attack |

Charts have a table beside them or show their values directly, so nothing depends on hovering.

## Rules the interface keeps

- Data that is not live says so on every page (sample data or replay).
- Benchmark results and live figures sit in separate tabs. Live figures are never called accuracy, because live traffic has no ground truth.
- If a request fails, the last good figures stay on screen with their time.
- Text from the backend is escaped everywhere, including chart labels.
- Status changes send the operator's key to the backend each time. The backend decides; hiding a button is not access control.
- The dashboard does not compute its own detection statistics. It only sums, divides or converts figures the backend returned.
