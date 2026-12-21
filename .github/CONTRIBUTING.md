# Contributing

Thanks for your interest in Pluggable PQ Signatures. The project is a work in progress, so its
interfaces may still change.

## Before you start

- Report security vulnerabilities privately, as [SECURITY.md](../SECURITY.md) explains, never in
  an issue.
- For a bug, open an issue with the version or commit and the steps to reproduce it.
- For a new feature or signature scheme, open an issue first to agree on the design. A new scheme
  follows [Adding a scheme](../README.md#adding-a-scheme).

## Making a change

1. Fork the repository and branch from `main`.
2. Keep the change focused, and add or update tests for what it changes.
3. Format and test:

   ```sh
   cargo +nightly fmt --all
   cargo test -p pq-signatures -p pallet-pq-account -p pallet-pq-transaction \
     -p precompile-pq-account -p precompile-pq-verifier -p precompile-pq-transaction
   cargo test -p pallet-pq-account --features runtime-benchmarks
   ```

4. If the change affects weights, regenerate them as the README's [Weights](../README.md#weights)
   section explains.
5. Open a pull request against `main` and fill in the template.

## License

By contributing, you agree that your contributions are licensed under the
[Apache License, Version 2.0](../LICENSE).
