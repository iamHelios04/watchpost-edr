# Layer 4 behavioral analysis

Watchpost compares an endpoint's current activity with a reviewed historical snapshot of the same endpoint. For example, if a server normally connects to one peer per active minute, a minute containing six distinct peers can produce a finding. The report identifies the reference dataset, the learned threshold, the observed count, the triggering event and the evidence for each distinct peer. A legitimate rollout can also produce this pattern.

## Compare two snapshots

Use stopped or consistently restored encrypted Layer 2 registry stores. Both must use the same storage key, tenant and endpoint. Run under the account that owns the private directories. The reference can be a prefix of the current snapshot. Each input supports up to 4,096 records. Refer to the [receiver restore procedure](layer2-private-lan.md) before analyzing a copy.

1. Select and review a reference interval with a known workload, collection configuration and change history. Exclude incident intervals. Record who approved the dataset and for which endpoint.
2. Build the receiver and describe the verified reference. Protect the reference digest in the approval record. Hashing identifies the selected bytes. The operator establishes whether those observations are appropriate training data.
3. Compare the current snapshot against that recorded digest. Identical retries and records already in the reference are excluded. Conflicting bytes for an event ID fail the run. Every new event must have a later UTC receipt time than the reference cutoff. For sessions spanning both sets, its monotonic capture time must also advance beyond the reference maximum.

```sh
make build-receiver
umask 077
build/helios-labreceiver -behavior-tenant "$TENANT_UUID" -endpoint-id "$ENDPOINT_UUID" \
  -storage-key "$RECEIVER_KEY_FILE" -state "$REFERENCE_ROOT"

build/helios-labreceiver -behavior-tenant "$TENANT_UUID" -endpoint-id "$ENDPOINT_UUID" \
  -storage-key "$RECEIVER_KEY_FILE" -state "$CURRENT_ROOT" \
  -baseline-state "$REFERENCE_ROOT" -baseline-sha256 "$APPROVED_DIGEST" > behavior.json
```

Use a fresh private output file and check the exit status. The analysis opens no network listener, applies no enforcement and leaves encrypted records unchanged. Keep reports under the same access policy as the endpoint's telemetry. An empty holdout produces no scored events.

## Models in WP-BEH-1

| Signal | Learned reference | Finding and evidence |
| --- | --- | --- |
| Executable familiarity | Number of distinct UTC days on which each clean absolute exec filename was seen | A filename seen on fewer than two reference days is flagged. A single-day burst contributes one day of support. The exec event provides the evidence. |
| Network-service familiarity | Distinct reference days for a numeric peer IP and port in successful stream-connect events | A service seen on fewer than two reference days is flagged. IPv4-mapped addresses are normalized. The connect record identifies the peer. |
| Destination fanout | Count distinct peer IPs per session and aligned monotonic minute. For each active reference UTC day, take its peak minute. Use upper median peak plus the greater of three or three times the upper median absolute deviation. | A minute exceeding the threshold is flagged once. The trigger is the first observation that crosses it. One evidence ID per distinct destination explains the final count. Capture-time ties use event ID for reproducible attribution. |

The first two models count eligible observations. Fanout counts active minute buckets. Only events within 30 days of the reference cutoff contribute to learning. Each source family needs at least 24 eligible historical observations across three active UTC days. Fanout also needs daily peaks on three days. A feature whose latest historical observation is more than 30 days behind the candidate abstains. A minute with network observations in both history and holdout is excluded from fanout scoring. Empty minutes are unknown.

The report includes counts of usable history, scored observations, abstentions by reason, missing executable paths and unusual observations. For any model with at least 20 scored units, 25% or more flagged raises a drift review indicator. Investigate sensor coverage, deployment changes and possible incidents before approving a new reference. Current observations never retrain the model automatically. Sustained poisoning across multiple reference days remains possible.

## Measure incremental value

The same holdout goes through all Layer 3 rules regardless of model readiness. The report contains both result sets. To assess a reviewed dataset, create a private JSON label file with the report's exact `model_version`, `baseline` and `current` descriptors plus a `labels` object mapping every holdout event ID to `positive` or `negative`. Establish ground truth independently of the model predictions.

```sh
python3 -B tools/evaluate_behavior.py behavior.json labels.json
```

The evaluator counts distinct trigger events. A multi-event rule is attributed to its final evidence event. Supporting witnesses alone do not receive predictions. The output includes true positives, false positives, true negatives, false negatives, precision and recall for rules, behavior and their union. Undefined rates are null. Mismatched datasets or incomplete labels fail the evaluation.

## Recorded lab results

The [loopback integration fixture](../../tests/integration/layer4_snapshot.py) trains on 48 synthetic events across three days and independently labels ten later events. It writes through mutual TLS to the encrypted receiver, scores a cumulative snapshot, checks the approved digest, verifies byte-identical repeat reports, and exercises the label evaluator. The fixture covers ordinary work, an approved rollout, unusual launches, destination fanout and activity indistinguishable from ordinary work.

| Detector | True positives | False positives | False negatives | True negatives |
| --- | ---: | ---: | ---: | ---: |
| Layer 3 rules | 1 | 0 | 6 | 3 |
| Layer 4 models | 6 | 1 | 1 | 2 |
| Combined | 6 | 1 | 1 | 2 |

Reproduce with `make verify build-receiver` and `python3 -B tests/integration/layer4_snapshot.py`. The [Go tests](../../internal/behavior/behavior_test.go) cover sparse and stale references, drift, concentrated training bursts, cross-tenant inputs, dataset conflicts, temporal leakage, replay, ambiguous minute boundaries and model thresholds. See [performance measurements](../../PERFORMANCE.md) for local timing.

The models characterize only this endpoint and the telemetry present in its snapshots. They do not identify intent. Gaps, clock changes, renamed programs, incomplete profiles and changes in active workloads affect interpretation. Production validation needs independent labels from representative endpoints, an agreed false-alert budget and repeated evaluation after workload drift. Continuous scoring and fleet-level learning are outside this offline implementation.
