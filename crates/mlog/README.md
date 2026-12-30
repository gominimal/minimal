# mlog

`mlog` writes the JSON file log of `minimald` and `minvmd`. Its `otel`
module is the opt-in OpenTelemetry export and the local spool for `min`,
`minimald` and `minvmd`. The switches, the endpoints, the spool and what a
user sees are in `docs/reference/telemetry.md`. This page records where each
process starts spans and how a trace crosses from one process to the next.

## Where spans start

Each process calls `mlog::otel::init(<service>)` before it installs its
tracing subscriber, then adds `span_layer()` and `log_layer()`. Both return
`None` when telemetry is off. The service names are `minimal-cli`,
`minimald` and `minvmd`.

| Process | Spans | Parent |
|---|---|---|
| `min` | `cmd` per invocation, with `client.connect` and `client.rpc` under it | A valid inherited `TRACEPARENT`, else a new trace |
| `minimald` | `rpc` per request, and `exec`, `attach`, `forward`, `git_receive` per channel | The `TRACEPARENT` in the channel environment, or in the `direct-tcpip` originator address for a forward |
| `minimald` actors | `sessions.manager.message`, `session.message` per mailbox message | The sender's ids, carried in the message |
| `minimald` long-lived tasks | `session.actor`, `session.host`, `binding`, `net.relay`, `session.env`, `sessions.manager`, `store`, `maintenance` | None. Each is a root with a `follows_from` link to the span that spawned it (`minimald::traced`) |
| `minimald` checkouts | `checkouts.update`, `checkouts.update_remote`, `checkouts.checkout_of` | The request's span |
| `minvmd` | A root per process, with `supervisor.start`, `net.switch.start` and `vm.boot` under it for `run`, then a `supervisor.serve` root. `vm.stop` and `guest.shutdown` for `stop` | An inherited `TRACEPARENT`, adopted only while `minvmd` exports |
| Guest `minimald` | `guest.ready` | The `TRACEPARENT` on the kernel command line, which names `vm.boot` |

The exporter sends a span only when it ends. A span that stays open for a
process's whole life reaches the collector late or never, and its children
appear without a parent until then. For that reason long-lived tasks are
roots, and the `minvmd run` supervisor ends `supervisor.start` when the VM is
ready and continues in a new `supervisor.serve` root. Give a new long-lived
task the same shape.

## How a trace crosses processes

| From | To | Carrier |
|---|---|---|
| A shell or CI | `min` | `TRACEPARENT` in the environment |
| `min` | `minimald` | `TRACEPARENT` in the channel environment, or the `direct-tcpip` originator address for a forward |
| `min` | `minvmd` and its children | `TRACEPARENT` in the environment |
| `minvmd` | Guest `minimald` | `TRACEPARENT` on the kernel command line |
| Guest `minimald` | `minvmd` | Finished records over vsock port 7353, described in `crates/minvmd/README.md` |
| `minimald` | A box | `TRACEPARENT` in the box environment when the daemon's telemetry is on (`minimald_rpc::taskenv::trace_env`) |

A host `min` whose telemetry is off sends `MINIMAL_OTEL=off` with each
request and no `TRACEPARENT`. A daemon whose telemetry is on gives such a
request's spans an unsampled parent, and passes `MINIMAL_OTEL=off` into a
box instead of a `TRACEPARENT`. A `min` inside a box adopts a valid
inherited `TRACEPARENT` and forwards it to its daemon whether or not it
exports itself. `minvmd` and the guest daemon adopt an inherited context only
while they export.
