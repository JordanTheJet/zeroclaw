# ZeroClaw v0.10 review evidence

[Registry PR #13283](https://github.com/zeroclaw-labs/zeroclaw/pull/13283) · [Delivery checklist #13258](https://github.com/zeroclaw-labs/zeroclaw/issues/13258)

## Switch a default while Research streams at [21d75e1505](https://github.com/zeroclaw-labs/zeroclaw/commit/21d75e15052628478ba4c9f39ffb6ccf1361e312)

The same command took 3.11 seconds to return a busy refusal on the registry-only binary and succeeded in 0.13 seconds on the live-switch build. Each time includes a second Support turn. The original stream stayed open past three seconds.

[![Observed CLI and RPC events for one live edit](live/live-switch.gif)](live/README.md)

[Side-by-side comparison](live/registry-comparison.png) · [Events and timestamps](live/live.json) · [Both controls and the replay kit](live/README.md) · [Five additional session checks](runtime/README.md)

## V5 registry at [db50b7e45b](https://github.com/zeroclaw-labs/zeroclaw/commit/db50b7e45b47c420a5d1bba4b655f264f064a49c)

The editor saves a named model and shows when the daemon needs a reload. In one Research chat, selecting the saved model explicitly sends the next prompt to a second local endpoint. Both agent defaults remain unchanged.

[![ZeroCode edit and explicit session selection](zerocode/zerocode.gif)](zerocode/README.md)

| Question | Evidence |
| --- | --- |
| What did the operator see? | [20 terminal captures at two sizes](zerocode/README.md) · [MP4 recording of the replay](zerocode/zerocode.mp4) · [Reproduce](zerocode/replay/README.md) |
| Which models received requests? | [Chat and provider log](zerocode/requests.png) · [Request order](zerocode/requests.json) |
| Does upgrading preserve operators’ settings? | [Migration and rollback transcript](upgrade/registry-clean.txt) · [Run the check](upgrade/README.md) |
| Can the dashboard save a model and recover a stale draft? | [Gateway and React test](web/README.md) · [HTTP results](web/result.json) |
| What did the original dashboard look like? | [NiuBlibing’s 18 desktop and mobile browser captures](https://github.com/NiuBlibing/zeroclaw/blob/df640ebba7e4865d029b425ec96d3c2137305723/pr12453/README.md#evidence-by-requested-workflow) from the earlier Web revision `cf6a0473f3`. Current browser layout remains unverified. |

All endpoints and data used in these tests were synthetic. The animations use recorded terminal cells or measured test events with pauses for readability. The checked-in product source and test data live in separate branches.
