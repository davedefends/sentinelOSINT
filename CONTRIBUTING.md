# Contributing to SentinelOSINT

Thank you for contributing to **SentinelOSINT**!

## Design Principles
1. **Zero External Dependencies**: Core backend and frontend features should run with Python 3.9+ standard library and vanilla HTML/CSS/JS so anyone can clone and launch with a single command.
2. **Local-First & Safe by Default**: Indicators are defanged by default in the UI, static file triage never uploads artifact bytes externally, and API keys stay strictly inside the local `sentinel.db`.
3. **Graceful Degradation**: Every external threat feed or OSINT lookup must use timeouts and fail cleanly without breaking other feeds or views.

## Development Workflow

```bash
# Run the test suite
python3 -m unittest discover -s tests -v

# Start the local server in foreground mode
python3 server.py --host 127.0.0.1 --port 8443
```

## Pull Request Checklist
- Keep `sentinel.db`, `sentinel.log`, and `sentinel.pid` untracked (covered by `.gitignore`).
- Add unit or HTTP API tests in `tests/test_core.py` for new collectors, parsers, or endpoints.
- Verify `python3 -m unittest discover -s tests -v` passes cleanly before opening a PR.
