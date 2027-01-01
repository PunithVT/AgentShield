# Monitoring Bufferstop

`--otlp-endpoint URL` sends a copy of each audit log entry as an OpenTelemetry log record.
Bufferstop adds `/v1/logs` to the URL and sends JSON. The URL must use `https://`, unless it is on
this machine.

If your monitoring system wants a key, put it in `OTEL_EXPORTER_OTLP_HEADERS` as `name=value`, with
commas between several and special characters in values as `%XX`:

```bash
export OTEL_EXPORTER_OTLP_HEADERS='Authorization=Bearer%20your-key'
```

## What is sent

| Field | Content |
| --- | --- |
| Event name | `bufferstop.decision` |
| Severity | `WARN` if the call was blocked, needs approval, or would be in watch mode. Otherwise `INFO` |
| Body | The decision, the tool and the reason |
| `gen_ai.tool.name` | The tool |
| `bufferstop.action` | `allow`, `deny` or `require_approval` |
| `bufferstop.rule` | The rule that decided, such as `data_flow` |
| `gen_ai.agent.name` | The agent, if its gateway has a name |
| `bufferstop.session` | One run of a gateway |
| `bufferstop.session_labels` | What the session had handled before: `untrusted`, `private` |
| `bufferstop.argument_names` | Names only. Values are never sent |
| `bufferstop.log.seq`, `bufferstop.log.hash` | The entry's number and hash |
| `bufferstop.mode` | `watch`, only from a gateway with `--watch` and a log file |

## Worth an alert

| What | Why |
| --- | --- |
| `bufferstop.rule` is `data_flow` | Data was about to leave after untrusted content and private data |
| `bufferstop.rule` is `secrets_in_arguments` | The agent tried to send a secret |
| `bufferstop.rule` is `check_failed` | Bufferstop could not do a check, so it blocked the call |
| `bufferstop.rule` is `stopped` | Someone pressed stop, and the agent is still trying |
| A gap in `bufferstop.log.seq` | Entries were skipped, or removed from the log before they were sent |

## Check the log against the copy

Take the newest `bufferstop.log.seq` and `bufferstop.log.hash` from your monitoring system:

```bash
bufferstop --verify-log bufferstop-audit.jsonl --checkpoint SEQ:HASH
```

This also finds entries that were removed from the end of the log.

## Example with an OpenTelemetry Collector

```yaml
receivers:
  otlp:
    protocols:
      http:
        endpoint: 127.0.0.1:4318
exporters:
  debug:
    verbosity: detailed   # Prints each record. Replace it with your system's exporter.
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [debug]
```
