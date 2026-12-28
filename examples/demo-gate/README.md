# CI gate demo

Shows the M6 exit criterion end to end: a pull request whose lockfile pulls in a
hijacked release is blocked, and the same project with the previous release passes.

Nothing here is real malware. The fixtures live in a private scope
(`@packsentinel-demo`) on a throwaway local registry, and the "hijacked" release
only imitates the shape of a real attack: an install hook that serializes the
environment and posts it to `collector.invalid`. The `.invalid` domain is reserved
and never resolves. PackSentinel reads the files and never installs or runs them.

| Fixture | What it is | Expected |
|---|---|---|
| `@packsentinel-demo/greet@1.0.0` | Harmless, depends on text-utils | allow |
| `@packsentinel-demo/text-utils@1.0.0` | Harmless string helper | allow |
| `@packsentinel-demo/text-utils@1.0.1` | Same code plus a new `postinstall` that harvests the environment | block |

`lockfiles/clean` installs text-utils 1.0.0. `lockfiles/hijack` installs 1.0.1.

## Run it

```bash
docker compose -f compose.yaml -f compose.demo.yaml up -d --build
python examples/demo-gate/publish.py          # publish fixtures to http://localhost:4873

uv run packsentinel scan examples/demo-gate/lockfiles/clean/package-lock.json \
  --registry-host localhost                   # exit 0
uv run packsentinel scan examples/demo-gate/lockfiles/hijack/package-lock.json \
  --registry-host localhost                   # exit 2, blocked
```

`--registry-host localhost` tells the CLI that tarballs resolved from the local
registry count as registry packages. Otherwise they are reported as unverifiable.

## Add the sandbox

`compose.sandbox.yaml` adds a sandbox worker that installs and imports risky versions in
an isolated container with fake credentials and a sinkhole as its only network peer:

```bash
docker compose -f compose.yaml -f compose.demo.yaml -f compose.sandbox.yaml up -d --build
python examples/demo-gate/publish.py
curl -X POST http://localhost:8000/api/v1/packages/npm/@packsentinel-demo/text-utils/1.0.1/analyze
```

A minute later the report for text-utils 1.0.1 shows `dyn.honeytoken_exfil`: its
`postinstall` sent a planted fake token to the sinkhole. Version 1.0.0 has no install
script and a low score, so it is not sandboxed.

This overlay is for development only. The sandbox worker drives the host's Docker daemon
through its socket, and it may use runc instead of gVisor, but only for the
`@packsentinel-demo` fixtures. Never point it at real malware.

## How the demo registry is fenced off

- The worker fetches only packages in `PACKSENTINEL_DEV_REGISTRY_SCOPE`
  (default `@packsentinel-demo`) from `PACKSENTINEL_DEV_REGISTRY_URL`. Everything
  else still comes from registry.npmjs.org over HTTPS.
- That registry client accepts exactly its own scheme, host and port, so plain HTTP
  never reaches any other host, including tarball URLs taken from its metadata.
- The API and workers refuse to start in production with a dev registry set.
- Verdaccio has no uplinks, so it never proxies the public registry.

## Reproducible lockfiles

`publish.py` builds tarballs with fixed timestamps and owners, so their integrity
hashes never change. CI runs `publish.py --lockfiles-only` and fails if the
committed lockfiles differ.

## The demo app

`app/` stands in for a real project that depends on the fixtures. The
`PackSentinel gate (demo app)` workflow runs the action on every pull request that
changes `app/`: it posts the result as a comment and fails the check on block. A pull
request that bumps `@packsentinel-demo/text-utils` to 1.0.1 is blocked.
