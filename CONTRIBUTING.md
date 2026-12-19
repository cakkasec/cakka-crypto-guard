# Contributing

Contributions to documentation, discovery accuracy, privacy controls and test coverage are welcome.

1. Open a public issue with a synthetic or redacted example, unless it concerns a vulnerability (see SECURITY.md).
2. Keep changes narrowly scoped and discuss new collectors before adding them.
3. Use a virtual environment and install the project with `python -m pip install -e .`.
4. Run `python -m unittest discover -s tests -v`.
5. Add regression tests, document limitations, and never commit customer data or secret material.

By submitting a contribution, you agree to license it under the project's Apache-2.0 licence and confirm you have the right to contribute it. Treat other contributors respectfully. Changes that introduce telemetry, uncontrolled network discovery, hidden data collection or secret extraction are outside the project's intended design.
