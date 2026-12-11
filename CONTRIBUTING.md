# Contributing

Fixes, and results against Brokers this has not been run with, are
welcome. For anything larger, open an issue first.

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

The library has no dependencies and is meant to stay that way: the apps
that use it are a few hundred kilobytes. A change that adds one states
what it costs in an app's binary.

A message the library builds or reads is checked against the USP
protobuf definitions, and a test pins its bytes or its fields.

Write only about firmware whose source is public or behaviour reachable
through a standard interface. Do not describe a vendor's firmware
internals, and do not include an operator's name, a serial number, an
address or a credential anywhere.

Pull requests are squash-merged, so the title becomes the commit
subject: `type(area): summary`.
