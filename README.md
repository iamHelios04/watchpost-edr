# HELIOS

Private engineering workspace for a commercial endpoint security and runtime governance product. **Design review only.** No executable, sensor, supported platform or distribution license exists yet.

The first experiment asks whether a small Linux agent can report successful image replacements accurately, account for loss and stop cleanly on the lab host. It will emit local JSON only. No prevention or external service is in scope.

## Start here

1. Read [session instructions](AGENTS.md) and [current status](PROGRESS.md).
2. Start with the [production design review](docs/architecture/review.md), [host inspection and proposed dependencies](docs/development/environment.md), [compatibility matrix](COMPATIBILITY.md) and [milestones](ROADMAP.md).
3. Review [architecture](ARCHITECTURE.md), [requirements](REQUIREMENTS.md), [sensor contract](docs/architecture/sensor.md), [event contract](docs/architecture/events.md) and [coverage registry](docs/architecture/coverage.md).
4. Check [security practices](SECURITY.md), [threat model](THREAT_MODEL.md), [dependency review](THIRD_PARTY_NOTICES.md) and [limitations](KNOWN_LIMITATIONS.md).
5. Compare the [first Linux sensor design](docs/architecture/linux-exec.md) with the [test plan](TEST_PLAN.md) and [measurement protocol](PERFORMANCE.md). See [change history](CHANGELOG.md).

The owner must approve the plan before implementation. Installation and privileged operations require separate explicit authorization. Keep this repository private.
