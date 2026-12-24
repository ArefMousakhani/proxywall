# Windows proof of concept (experiment, not the product)

Finds out, on a GitHub Actions `windows-latest` runner, whether Wintun capture plus a Windows Filtering
Platform kill switch can keep ProxyWall's promise: "to the daemon, or nowhere". Nothing here is installed,
shipped or imported by ProxyWall, and there is no proxy protocol: the relay connects directly.

**Do not run it on a computer you care about.** It installs a service, takes over the default route and
adds persistent filters that block the network. `python cleanup.py` removes them.

| File | Content |
| --- | --- |
| `rewrite.py` | packet rewriting and NAT, pure Python |
| `test_rewrite.py` | its tests, on any system: `python3 poc/windows/test_rewrite.py` |
| `winapi.py` | ctypes bindings: Wintun, WFP, services, IP Helper |
| `service.py` | the service: packet loop, relay, DNS answerer, control pipe, helper child |
| `run.py` | runs the proofs and writes the results |
| `cleanup.py` | removes the filters, the service and the firewall rule |

The workflow `.github/workflows/windows-poc.yml` runs on pushes to the branch `windows`. It commits a log
and a JSON summary to the branch `ci-results`:

```sh
git fetch origin ci-results
git ls-tree --name-only FETCH_HEAD
```

`wintun.dll` (WireGuard LLC, its own licence) is downloaded by the job and checked against a pinned hash.
